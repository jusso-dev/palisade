//! Tests of the process-lineage tracker.

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_policy::containment::{Applied, Inherit};
use palisade_policy::model::ContainmentProfileRef;
use proptest::prelude::*;

use super::*;

const BOOT: BootId = BootId(7);

fn prof(n: u8) -> ContainmentProfileRef {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e{n:02x}")
        .parse()
        .map(ContainmentProfileRef)
        .unwrap()
}

fn key(pid: u32, created: i64) -> ProcessKey {
    ProcessKey {
        pid,
        created: UtcTime(created),
    }
}

fn start(k: ProcessKey, parent: Option<ProcessRef>, image: &str) -> ProcessStart {
    ProcessStart {
        parent,
        ..ProcessStart::new(k, image)
    }
}

fn root(k: ProcessKey, image: &str) -> ProcessStart {
    start(k, None, image)
}

fn child(k: ProcessKey, parent: ProcessKey, image: &str) -> ProcessStart {
    start(k, Some(ProcessRef::Key(parent)), image)
}

fn contain(mut s: ProcessStart, profile: ContainmentProfileRef, inherit: Inherit) -> ProcessStart {
    s.direct.push(Applied { profile, inherit });
    s
}

fn tracker() -> LineageTracker {
    LineageTracker::new(BOOT, LineageConfig::default())
}

#[test]
fn descendants_inherit_through_every_level() {
    // Acceptance: powershell -> cmd -> curl.exe all carry the profile.
    let mut t = tracker();
    let (explorer, ps, cmd, curl) = (key(4, 1), key(10, 2), key(11, 3), key(12, 4));
    t.start(root(explorer, "explorer.exe"), UtcTime(1));
    t.start(
        contain(
            child(ps, explorer, "powershell.exe"),
            prof(1),
            Inherit::Descendants,
        ),
        UtcTime(2),
    );
    t.start(child(cmd, ps, "cmd.exe"), UtcTime(3));
    let out = t.start(child(curl, cmd, "curl.exe"), UtcTime(4));
    assert_eq!(out.profiles, [prof(1)]);
    assert!(t.profiles(explorer).is_empty());
    let e = t.entry(curl).unwrap();
    assert_eq!(e.containment_root(prof(1)), Some((ps, 2)));
    assert_eq!(t.ancestry(curl), [cmd, ps, explorer]);
}

#[test]
fn children_inheritance_stops_after_one_level_and_none_at_the_root() {
    let mut t = tracker();
    let (a, b, c) = (key(1, 1), key(2, 2), key(3, 3));
    t.start(
        contain(
            contain(root(a, "a.exe"), prof(1), Inherit::Children),
            prof(2),
            Inherit::None,
        ),
        UtcTime(1),
    );
    assert_eq!(t.profiles(a), [prof(1), prof(2)]);
    assert_eq!(
        t.start(child(b, a, "b.exe"), UtcTime(2)).profiles,
        [prof(1)]
    );
    assert!(
        t.start(child(c, b, "c.exe"), UtcTime(3))
            .profiles
            .is_empty()
    );
}

#[test]
fn a_direct_descendants_profile_outranks_an_inherited_children_one() {
    let mut t = tracker();
    let (a, b, c) = (key(1, 1), key(2, 2), key(3, 3));
    t.start(
        contain(root(a, "a"), prof(1), Inherit::Children),
        UtcTime(1),
    );
    t.start(
        contain(child(b, a, "b"), prof(1), Inherit::Descendants),
        UtcTime(2),
    );
    assert_eq!(t.start(child(c, b, "c"), UtcTime(3)).profiles, [prof(1)]);
    assert_eq!(t.entry(c).unwrap().containment_root(prof(1)), Some((b, 1)));
}

#[test]
fn pid_reuse_does_not_inherit_from_the_dead_process() {
    let mut t = tracker();
    let old = key(100, 1_000);
    t.start(
        contain(root(old, "evil.exe"), prof(1), Inherit::Descendants),
        UtcTime(1_000),
    );
    t.exit(old, UtcTime(2_000));
    let reused = key(100, 3_000);
    t.start(root(reused, "benign.exe"), UtcTime(3_000));
    // A start event that names the parent only by PID resolves to the
    // process alive at the child's creation time: the new one.
    let kid = key(200, 4_000);
    let out = t.start(
        start(kid, Some(ProcessRef::Pid(100)), "kid.exe"),
        UtcTime(4_000),
    );
    assert!(out.profiles.is_empty());
    assert_eq!(t.entry(kid).unwrap().parent, Some(reused));
    // A child created before the old one exited resolves to it.
    assert_eq!(t.resolve(ProcessRef::Pid(100), UtcTime(1_500)), Some(old));
    assert_eq!(t.resolve(ProcessRef::Pid(100), UtcTime(2_500)), None);
    assert_eq!(t.resolve(ProcessRef::Pid(100), UtcTime(999)), None);
}

#[test]
fn keys_from_another_boot_are_never_matched() {
    let mut t = tracker();
    let k = key(5, 5);
    t.start(root(k, "x"), UtcTime(5));
    assert!(
        t.get(LineageKey {
            boot: BOOT,
            process: k
        })
        .is_some()
    );
    assert!(
        t.get(LineageKey {
            boot: BootId(8),
            process: k
        })
        .is_none()
    );
}

#[test]
fn parent_spoofing_applies_both_lineages_and_reports_a_mismatch() {
    // Acceptance: a contained process creates a child under explorer.exe.
    let mut t = tracker();
    let (explorer, contained, spoofed) = (key(4, 1), key(10, 2), key(20, 3));
    t.start(
        contain(
            root(explorer, "explorer.exe"),
            prof(2),
            Inherit::Descendants,
        ),
        UtcTime(1),
    );
    t.start(
        contain(
            root(contained, "powershell.exe"),
            prof(1),
            Inherit::Descendants,
        ),
        UtcTime(2),
    );
    let mut s = child(spoofed, explorer, "payload.exe");
    s.creator = Some(ProcessRef::Key(contained));
    let out = t.start(s, UtcTime(3));
    assert_eq!(
        out.profiles,
        [prof(1), prof(2)],
        "the union of both lineages"
    );
    assert_eq!(
        out.events,
        [LineageEvent::ParentMismatch {
            child: spoofed,
            declared: Some(explorer),
            creator: Some(contained),
        }]
    );
    assert_eq!(t.entry(spoofed).unwrap().creator, Some(contained));
    assert_eq!(t.metrics().parent_mismatches, 1);
    // A creator equal to the parent is not a mismatch.
    let mut s = child(key(21, 4), explorer, "ok.exe");
    s.creator = Some(ProcessRef::Key(explorer));
    assert!(t.start(s, UtcTime(4)).events.is_empty());
}

#[test]
fn brokered_launches_follow_the_requester_when_enabled() {
    // Acceptance: `wmic process call create` from a contained process.
    let run = |follow: bool| {
        let mut t = LineageTracker::new(
            BOOT,
            LineageConfig {
                follow_brokered_launches: follow,
                ..LineageConfig::default()
            },
        );
        let (svc, wmi_host, ps, kid) = (key(600, 1), key(700, 2), key(10, 3), key(30, 4));
        t.start(root(svc, "services.exe"), UtcTime(1));
        t.start(child(wmi_host, svc, "wmiprvse.exe"), UtcTime(2));
        t.start(
            contain(root(ps, "powershell.exe"), prof(1), Inherit::Descendants),
            UtcTime(3),
        );
        let mut s = child(kid, wmi_host, "notepad.exe");
        s.brokered = Some(BrokeredLaunch {
            broker: Broker::Wmi,
            requester: ProcessRef::Pid(10),
        });
        (t.start(s, UtcTime(4)), t)
    };
    let (out, t) = run(true);
    assert_eq!(out.profiles, [prof(1)]);
    assert!(matches!(
        out.events[..],
        [LineageEvent::BrokeredLaunch {
            broker: Broker::Wmi,
            ..
        }]
    ));
    assert_eq!(t.metrics().brokered_followed, 1);
    let (out, _) = run(false);
    assert!(out.profiles.is_empty());
    assert!(out.events.is_empty());
}

#[test]
fn every_broker_kind_is_followed() {
    for broker in [
        Broker::Wmi,
        Broker::TaskScheduler,
        Broker::ServiceManager,
        Broker::ComServer,
        Broker::Shell,
        Broker::SecondaryLogon,
    ] {
        let mut t = tracker();
        let (b, r, k) = (key(1, 1), key(2, 2), key(3, 3));
        t.start(root(b, "broker"), UtcTime(1));
        t.start(
            contain(root(r, "req"), prof(1), Inherit::Descendants),
            UtcTime(2),
        );
        let mut s = child(k, b, "kid");
        s.brokered = Some(BrokeredLaunch {
            broker,
            requester: ProcessRef::Key(r),
        });
        assert_eq!(t.start(s, UtcTime(3)).profiles, [prof(1)], "{broker:?}");
    }
}

#[test]
fn break_inheritance_drops_the_profile_and_is_audited() {
    let mut t = tracker();
    let (inst, upd, upd_child) = (key(1, 1), key(2, 2), key(3, 3));
    t.start(
        contain(
            contain(root(inst, "installer.exe"), prof(1), Inherit::Descendants),
            prof(2),
            Inherit::Descendants,
        ),
        UtcTime(1),
    );
    let mut s = child(upd, inst, "updater.exe");
    s.uninherited = vec![prof(1)];
    let out = t.start(s, UtcTime(2));
    assert_eq!(out.profiles, [prof(2)]);
    assert_eq!(
        out.events,
        [LineageEvent::InheritanceBroken {
            child: upd,
            profiles: vec![prof(1)],
        }]
    );
    assert_eq!(
        t.start(child(upd_child, upd, "x"), UtcTime(3)).profiles,
        [prof(2)]
    );
    assert_eq!(t.metrics().inheritance_broken, 1);
}

#[test]
fn unknown_lineage_is_contained_when_configured() {
    let mut t = LineageTracker::new(
        BOOT,
        LineageConfig {
            unknown_lineage_profiles: vec![prof(9)],
            ..LineageConfig::default()
        },
    );
    let orphan = key(50, 5);
    let out = t.start(
        start(orphan, Some(ProcessRef::Pid(49)), "orphan.exe"),
        UtcTime(5),
    );
    assert_eq!(out.profiles, [prof(9)]);
    assert_eq!(t.entry(orphan).unwrap().lineage, Lineage::Unknown);
    assert!(matches!(
        out.events[..],
        [LineageEvent::UnknownLineage { .. }]
    ));
    // A process with no parent at all is a root, not unknown.
    let r = key(4, 1);
    assert!(t.start(root(r, "system"), UtcTime(6)).profiles.is_empty());
    assert_eq!(t.entry(r).unwrap().lineage, Lineage::Root);
    // A process never seen is treated as unknown.
    assert_eq!(t.profiles(key(999, 1)), [prof(9)]);
    let ignore = tracker();
    assert!(ignore.profiles(key(999, 1)).is_empty());
}

#[test]
fn duplicate_starts_are_ignored() {
    let mut t = tracker();
    let k = key(1, 1);
    t.start(
        contain(root(k, "a"), prof(1), Inherit::Descendants),
        UtcTime(1),
    );
    let out = t.start(root(k, "a"), UtcTime(2));
    assert_eq!(out.profiles, [prof(1)]);
    assert_eq!(t.metrics().duplicate_starts, 1);
    assert_eq!(t.len(), 1);
}

#[test]
fn exited_entries_are_evicted_after_ten_minutes() {
    let mut t = tracker();
    let (a, b) = (key(1, 0), key(2, 0));
    t.start(root(a, "a"), UtcTime(0));
    t.start(root(b, "b"), UtcTime(0));
    t.exit(a, UtcTime(1_000_000));
    assert_eq!(
        t.sweep(UtcTime(1_000_000 + DEFAULT_EXITED_TTL_MICROS - 1)),
        0
    );
    assert_eq!(t.sweep(UtcTime(1_000_000 + DEFAULT_EXITED_TTL_MICROS)), 1);
    assert!(t.entry(a).is_none());
    assert!(t.entry(b).is_some(), "live entries are never aged out");
    assert_eq!(t.metrics().evicted_expired, 1);
}

#[test]
fn a_full_table_evicts_exited_entries_before_live_ones() {
    let mut t = LineageTracker::new(
        BOOT,
        LineageConfig {
            capacity: 3,
            ..LineageConfig::default()
        },
    );
    for pid in 1..=3 {
        t.start(root(key(pid, i64::from(pid)), "x"), UtcTime(10));
    }
    t.exit(key(2, 2), UtcTime(11));
    t.start(root(key(4, 4), "x"), UtcTime(12));
    assert!(t.entry(key(2, 2)).is_none());
    assert_eq!(t.len(), 3);
    t.start(root(key(5, 5), "x"), UtcTime(13));
    assert!(
        t.entry(key(1, 1)).is_none(),
        "the oldest live entry goes next"
    );
    let m = t.metrics();
    assert_eq!((m.evicted_capacity_exited, m.evicted_capacity_live), (1, 1));
    assert_eq!((m.entries, m.live), (3, 3));
}

#[test]
fn a_child_keeps_its_containment_after_its_ancestors_are_evicted() {
    let mut t = LineageTracker::new(
        BOOT,
        LineageConfig {
            capacity: 2,
            ..LineageConfig::default()
        },
    );
    let (a, b, c) = (key(1, 1), key(2, 2), key(3, 3));
    t.start(
        contain(root(a, "a"), prof(1), Inherit::Descendants),
        UtcTime(1),
    );
    t.start(child(b, a, "b"), UtcTime(2));
    t.exit(a, UtcTime(3));
    t.start(child(c, b, "c"), UtcTime(4));
    assert!(t.entry(a).is_none());
    assert_eq!(t.profiles(c), [prof(1)]);
}

#[test]
fn the_table_survives_a_restart() {
    let mut t = tracker();
    let (a, b, gone) = (key(1, 1), key(2, 2), key(3, 3));
    t.start(
        contain(root(a, "ps"), prof(1), Inherit::Descendants),
        UtcTime(1),
    );
    t.start(child(b, a, "cmd"), UtcTime(2));
    t.start(child(gone, a, "x"), UtcTime(3));
    let text = t.persist().unwrap();
    // After the restart: `gone` has exited, a new child of `b` appeared
    // while the agent was down, and an unrelated process has no parent
    // in the table.
    let (late, stray) = (key(4, 4), key(5, 5));
    let snapshot = vec![
        root(a, "ps"),
        child(b, a, "cmd"),
        child(late, b, "curl"),
        start(stray, Some(ProcessRef::Pid(77)), "stray"),
    ];
    let config = LineageConfig {
        unknown_lineage_profiles: vec![prof(9)],
        ..LineageConfig::default()
    };
    let (r, events) = LineageTracker::restore(
        BOOT,
        config.clone(),
        Some(&text),
        snapshot.clone(),
        UtcTime(10),
    );
    assert_eq!(r.profiles(b), [prof(1)]);
    assert_eq!(r.profiles(late), [prof(1)]);
    assert_eq!(r.profiles(stray), [prof(9)]);
    assert_eq!(r.entry(gone).unwrap().exited_at, Some(10));
    assert!(matches!(events[..], [LineageEvent::UnknownLineage { child, .. }] if child == stray));
    // From another boot, or unreadable, the store is discarded and the
    // snapshot rebuilt: `a`, a root, keeps nothing it was not given.
    for store in [Some(text.as_str()), Some("{not json")] {
        let boot = if store == Some("{not json") {
            BOOT
        } else {
            BootId(8)
        };
        let (r, _) =
            LineageTracker::restore(boot, config.clone(), store, snapshot.clone(), UtcTime(10));
        assert!(r.profiles(a).is_empty());
        assert_eq!(r.entry(late).unwrap().lineage, Lineage::Known);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Whatever the order of starts and exits, the table never exceeds
    /// its capacity, its indexes agree with its entries, and a child's
    /// profiles include its live parent's descendants profiles.
    #[test]
    fn the_table_stays_bounded_and_consistent(
        ops in proptest::collection::vec((0u32..40, any::<bool>(), proptest::option::of(0u32..40), any::<bool>()), 1..300),
        capacity in 1usize..30,
    ) {
        let mut t = LineageTracker::new(BOOT, LineageConfig { capacity, exited_ttl: 50, ..LineageConfig::default() });
        let mut clock = 0i64;
        for (pid, is_start, parent, contained) in ops {
            clock += 1;
            if is_start {
                let k = key(pid + 1, clock);
                let mut s = start(k, parent.map(|p| ProcessRef::Pid(p + 1)), "x");
                if contained {
                    s.direct.push(Applied { profile: prof(1), inherit: Inherit::Descendants });
                }
                let parent_key = s.parent.and_then(|r| t.resolve(r, k.created));
                let parent_has = parent_key.is_some_and(|p| t.profiles(p).contains(&prof(1)));
                let out = t.start(s, UtcTime(clock));
                if parent_has {
                    prop_assert!(out.profiles.contains(&prof(1)));
                }
            } else if let Some((&k, _)) = t.entries.iter().find(|(k, e)| k.pid == pid + 1 && e.exited_at.is_none()) {
                t.exit(k, UtcTime(clock));
            }
            prop_assert!(t.len() <= capacity);
            prop_assert_eq!(t.live.len() + t.exited.len(), t.entries.len());
            for (_, k) in &t.live {
                prop_assert!(t.entries.get(k).is_some_and(|e| e.exited_at.is_none()));
            }
        }
    }

    /// A process ID reused any number of times never resolves to a
    /// process that had exited before the query time.
    #[test]
    fn pid_resolution_is_reuse_safe(lifetimes in proptest::collection::vec(1i64..50, 1..20), probe in 0i64..1_000) {
        let mut t = tracker();
        let mut at = 0i64;
        let mut spans = Vec::new();
        for life in lifetimes {
            let k = key(42, at);
            t.start(root(k, "x"), UtcTime(at));
            t.exit(k, UtcTime(at + life));
            spans.push((at, at + life));
            at += life + 1;
        }
        let got = t.resolve(ProcessRef::Pid(42), UtcTime(probe));
        let expected = spans.iter().rev().find(|(s, e)| *s <= probe && probe <= *e).map(|(s, _)| key(42, *s));
        prop_assert_eq!(got, expected);
    }
}
