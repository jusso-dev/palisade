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

/// Tests of the elevation lineage service (#154).
mod elevation {
    use std::collections::BTreeMap;

    use palisade_core::platform::{ProcessKey, UtcTime};
    use palisade_policy::child_process::ImageFacts;
    use palisade_policy::elevation_hardening::{
        ChildInheritance, ChildOutcome, CompiledInheritance, ElevationAction, InheritanceMode,
    };

    use super::super::expiry::{ExpiryAction, ExpiryState, ExpiryTimer, ExpiryWarning};
    use super::super::indirect::{
        Attribution, BrokeredStart, IndirectCorrelator, IndirectHint, IndirectVector,
        NON_ATTRIBUTABLE_VECTORS,
    };
    use super::super::staging::{StagedFile, StagingError, StagingFs, StagingManager};
    use super::super::tree::{DEFAULT_EXITED_CAPACITY, ProcessTree, StartOutcome, TreeConfig};

    const SEC: i64 = 1_000_000;

    fn key(pid: u32, created: i64) -> ProcessKey {
        ProcessKey {
            pid,
            created: UtcTime(created),
        }
    }

    fn inherit_all() -> CompiledInheritance {
        CompiledInheritance::compile(
            &ChildInheritance {
                mode: InheritanceMode::InheritAll,
                ..ChildInheritance::default()
            },
            ElevationAction::Installer,
        )
        .unwrap()
    }

    #[test]
    fn tree_defaults() {
        let t = ProcessTree::default();
        assert_eq!(t.config().exited_capacity, DEFAULT_EXITED_CAPACITY);
        assert_eq!(
            ProcessTree::new(TreeConfig { exited_capacity: 0 })
                .config()
                .exited_capacity,
            1
        );
    }

    #[test]
    fn inheriting_children_join_the_elevation() {
        let mut t = ProcessTree::default();
        let root = key(100, 10);
        assert_eq!(
            t.start(root, None, r"C:\setup.exe"),
            StartOutcome::Recorded { parent: None }
        );
        assert_eq!(t.start(root, None, "x"), StartOutcome::Duplicate);
        assert!(t.elevate(root, "elev-1"));
        assert!(!t.elevate(key(9, 9), "elev-x"));
        let policy = inherit_all();

        let child = key(200, 20);
        t.start(child, Some(100), r"C:\tmp\action.exe");
        let launch = t
            .child_launch(child, ImageFacts::from_path(r"C:\tmp\action.exe"))
            .unwrap();
        assert_eq!(launch.parent_elevation_id, "elev-1");
        assert_eq!(launch.depth, 1);
        let d = policy.decide(&launch);
        assert_eq!(d.outcome, ChildOutcome::Inherit);
        assert!(t.apply(child, &d));
        assert_eq!(t.get(child).unwrap().membership.as_ref().unwrap().depth, 1);

        // A shell from the installer is re-evaluated and does not join.
        let shell = key(300, 30);
        t.start(shell, Some(200), "cmd.exe");
        let launch = t
            .child_launch(shell, ImageFacts::from_path("cmd.exe"))
            .unwrap();
        assert_eq!(launch.depth, 2);
        let d = policy.decide(&launch);
        assert_eq!(d.outcome, ChildOutcome::Reevaluate);
        assert!(!t.apply(shell, &d));
        assert!(t.get(shell).unwrap().membership.is_none());
        // Its children have no elevated parent.
        let grandchild = key(301, 31);
        t.start(grandchild, Some(300), "x.exe");
        assert!(t.child_launch(grandchild, ImageFacts::default()).is_none());

        // Deepest first, so children end before parents.
        assert_eq!(t.members("elev-1"), vec![child, root]);
        assert!(t.tree_live("elev-1"));
        t.exit(child, UtcTime(40));
        t.exit(root, UtcTime(41));
        assert!(!t.tree_live("elev-1"));
    }

    #[test]
    fn apply_edge_cases() {
        let mut t = ProcessTree::default();
        let policy = inherit_all();
        let orphan = key(5, 5);
        t.start(orphan, None, "a.exe");
        let inherit = policy.decide(&palisade_policy::elevation_hardening::ChildLaunch {
            depth: 1,
            child: ImageFacts::from_path("a.exe"),
            ..Default::default()
        });
        assert_eq!(inherit.outcome, ChildOutcome::Inherit);
        // No elevated parent.
        assert!(!t.apply(orphan, &inherit));
        // Unknown key.
        assert!(!t.apply(key(6, 6), &inherit));
        assert!(t.elevated_parent(key(6, 6)).is_none());
        // An exited process cannot be elevated.
        t.exit(orphan, UtcTime(9));
        assert!(!t.elevate(orphan, "e"));
        // Exiting twice or an unknown key is a no-op.
        t.exit(orphan, UtcTime(10));
        t.exit(key(7, 7), UtcTime(10));
        assert_eq!(t.get(orphan).unwrap().exited_at, Some(UtcTime(9)));
    }

    #[test]
    fn pid_reuse_never_makes_an_unrelated_child() {
        let mut t = ProcessTree::default();
        let elevated = key(100, 10);
        t.start(elevated, None, "app.exe");
        t.elevate(elevated, "elev-1");
        t.exit(elevated, UtcTime(50));
        // PID 100 is reused by an unrelated process.
        let reused = key(100, 60);
        t.start(reused, None, "other.exe");
        let child = key(200, 70);
        assert_eq!(
            t.start(child, Some(100), "cmd.exe"),
            StartOutcome::Recorded {
                parent: Some(reused)
            }
        );
        assert!(t.elevated_parent(child).is_none());
        // A late start event for a child of the elevated process, created
        // while it ran, still resolves to it.
        let late = key(201, 40);
        assert_eq!(
            t.start(late, Some(100), "helper.exe"),
            StartOutcome::Recorded {
                parent: Some(elevated)
            }
        );
        assert!(t.elevated_parent(late).is_some());
        // Between the exit and the reuse, PID 100 resolves to nothing.
        assert_eq!(t.resolve(100, UtcTime(55)), None);
        assert_eq!(t.resolve(100, UtcTime(5)), None);
        t.start(key(202, 56), Some(100), "x");
        assert_eq!(t.metrics().unresolved_parents, 1);
    }

    #[test]
    fn exited_lru_evicts_least_recently_used() {
        let mut t = ProcessTree::new(TreeConfig { exited_capacity: 2 });
        for pid in 1..=3 {
            t.start(key(pid, i64::from(pid)), None, "a");
        }
        t.exit(key(1, 1), UtcTime(100));
        t.exit(key(2, 2), UtcTime(100));
        // Touching 1 makes 2 the least recently used.
        assert_eq!(t.resolve_and_touch(1, UtcTime(50)), Some(key(1, 1)));
        // A live process is not in the LRU; touching it is a no-op.
        assert_eq!(t.resolve_and_touch(3, UtcTime(50)), Some(key(3, 3)));
        assert_eq!(t.resolve_and_touch(9, UtcTime(50)), None);
        t.exit(key(3, 3), UtcTime(100));
        assert!(t.get(key(2, 2)).is_none());
        assert!(t.get(key(1, 1)).is_some());
        let m = t.metrics();
        assert_eq!((m.nodes, m.exited, m.evicted), (2, 2, 1));
    }

    #[test]
    fn indirect_launches_are_attributed() {
        let mut t = ProcessTree::default();
        let app = key(100, 0);
        t.start(app, None, "app.exe");
        t.elevate(app, "elev-1");
        let mut c = IndirectCorrelator::default();

        // schtasks /create, then the scheduler's svchost runs it twice.
        assert!(c.observe(
            &mut t,
            IndirectHint::TaskRegistered {
                requester_pid: 100,
                task_name: r"\Updater".into(),
                at: UtcTime(SEC),
            }
        ));
        for (pid, at) in [(300, 2 * SEC), (301, 3_600 * SEC)] {
            let child = key(pid, at);
            t.start(child, None, "payload.exe");
            let a = c
                .correlate(&BrokeredStart {
                    child,
                    vector: IndirectVector::ScheduledTask,
                    task_name: Some(r"\UPDATER".into()),
                    clsid: None,
                })
                .unwrap();
            assert_eq!(
                a,
                Attribution {
                    requester: app,
                    vector: IndirectVector::ScheduledTask
                }
            );
            assert_eq!(t.attribute(child, a).as_deref(), Some("elev-1"));
        }
        // A task run without a name, or before registration, is not matched.
        let early = BrokeredStart {
            child: key(302, 0),
            vector: IndirectVector::ScheduledTask,
            task_name: Some(r"\Updater".into()),
            clsid: None,
        };
        assert!(c.correlate(&early).is_none());
        assert!(
            c.correlate(&BrokeredStart {
                task_name: None,
                ..early
            })
            .is_none()
        );

        // wmic process call create.
        c.observe(
            &mut t,
            IndirectHint::WmiProcessCreate {
                requester_pid: 100,
                created_pid: 400,
                at: UtcTime(5 * SEC),
            },
        );
        let wmi = BrokeredStart {
            child: key(400, 5 * SEC - 1),
            vector: IndirectVector::WmiProcessCreate,
            task_name: None,
            clsid: None,
        };
        assert_eq!(c.correlate(&wmi).unwrap().requester, app);
        // Used up.
        assert!(c.correlate(&wmi).is_none());

        // COM out-of-process server started by DcomLaunch.
        c.observe(
            &mut t,
            IndirectHint::ComActivation {
                requester_pid: 100,
                clsid: "{ABC}".into(),
                at: UtcTime(10 * SEC),
            },
        );
        let com = |created: i64, clsid: Option<&str>| BrokeredStart {
            child: key(500, created),
            vector: IndirectVector::ComOutOfProc,
            task_name: None,
            clsid: clsid.map(str::to_owned),
        };
        assert!(c.correlate(&com(11 * SEC, None)).is_none());
        assert!(c.correlate(&com(9 * SEC, Some("{abc}"))).is_none());
        assert!(c.correlate(&com(41 * SEC, Some("{abc}"))).is_none());
        assert_eq!(
            c.correlate(&com(11 * SEC, Some("{abc}"))).unwrap().vector,
            IndirectVector::ComOutOfProc
        );
        // Attribution to a non-elevated requester returns no elevation, and
        // an unknown child records nothing.
        let plain = key(600, 0);
        t.start(plain, None, "plain.exe");
        let a = Attribution {
            requester: plain,
            vector: IndirectVector::ComOutOfProc,
        };
        assert_eq!(t.attribute(key(601, 0), a), None);
        assert!(!NON_ATTRIBUTABLE_VECTORS.is_empty());
    }

    #[test]
    fn correlator_bounds() {
        let mut t = ProcessTree::default();
        t.start(key(1, 0), None, "a");
        let mut c = IndirectCorrelator::new(10 * SEC, 0);
        // Unresolvable requester.
        assert!(!c.observe(
            &mut t,
            IndirectHint::WmiProcessCreate {
                requester_pid: 99,
                created_pid: 2,
                at: UtcTime(0),
            }
        ));
        assert_eq!(c.unresolved(), 1);
        // Capacity 1: the oldest hint goes.
        for created_pid in [2, 3] {
            c.observe(
                &mut t,
                IndirectHint::WmiProcessCreate {
                    requester_pid: 1,
                    created_pid,
                    at: UtcTime(0),
                },
            );
        }
        assert_eq!(c.pending(), 1);
        c.observe(
            &mut t,
            IndirectHint::TaskRegistered {
                requester_pid: 1,
                task_name: "t".into(),
                at: UtcTime(0),
            },
        );
        let mut c2 = IndirectCorrelator::new(10 * SEC, 8);
        for hint in [
            IndirectHint::WmiProcessCreate {
                requester_pid: 1,
                created_pid: 2,
                at: UtcTime(0),
            },
            IndirectHint::TaskRegistered {
                requester_pid: 1,
                task_name: "t".into(),
                at: UtcTime(0),
            },
        ] {
            c2.observe(&mut t, hint);
        }
        assert_eq!(c2.sweep(UtcTime(5 * SEC)), 0);
        // Only the WMI hint expires; task registrations persist.
        assert_eq!(c2.sweep(UtcTime(11 * SEC)), 1);
        assert_eq!(c2.pending(), 1);
    }

    #[derive(Default)]
    struct FakeFs {
        files: BTreeMap<String, String>,
        dirs: BTreeMap<String, Vec<String>>,
        fail_create: bool,
        fail_copy: bool,
        fail_hash: bool,
        fail_remove: bool,
        tamper: bool,
        removed: Vec<String>,
    }

    impl StagingFs for FakeFs {
        fn create_protected_dir(&mut self, dir: &str, sids: &[&str]) -> Result<(), String> {
            if self.fail_create {
                return Err("create".into());
            }
            self.dirs
                .insert(dir.into(), sids.iter().map(|s| (*s).to_owned()).collect());
            Ok(())
        }
        fn copy(&mut self, from: &str, to: &str) -> Result<(), String> {
            if self.fail_copy {
                return Err("copy".into());
            }
            let mut content = self.files.get(from).cloned().ok_or("missing")?;
            if self.tamper {
                content.push('!');
            }
            self.files.insert(to.into(), content);
            Ok(())
        }
        fn sha256(&mut self, path: &str) -> Result<String, String> {
            if self.fail_hash {
                return Err("hash".into());
            }
            Ok(format!("h:{}", self.files[path]))
        }
        fn remove_dir_all(&mut self, dir: &str) -> Result<(), String> {
            if self.fail_remove {
                return Err("remove".into());
            }
            self.dirs.remove(dir);
            self.files.retain(|k, _| !k.starts_with(dir));
            self.removed.push(dir.into());
            Ok(())
        }
    }

    fn files() -> Vec<StagedFile> {
        vec![
            StagedFile {
                source: r"C:\Users\u\Downloads\app.exe".into(),
                file_name: "app.exe".into(),
                sha256: "H:APP".into(),
            },
            StagedFile {
                source: r"C:\Users\u\Downloads\app.dll".into(),
                file_name: "app.dll".into(),
                sha256: "h:dll".into(),
            },
        ]
    }

    fn fs() -> FakeFs {
        let mut fs = FakeFs::default();
        fs.files
            .insert(r"C:\Users\u\Downloads\app.exe".into(), "app".into());
        fs.files
            .insert(r"C:\Users\u\Downloads\app.dll".into(), "dll".into());
        fs
    }

    const DIR: &str = r"C:\ProgramData\Palisade\staging\elev-1";

    #[test]
    fn staging_copies_verifies_and_cleans_up() {
        let mut fs = fs();
        let mut m = StagingManager::new(r"C:\ProgramData");
        let launch = m.stage(&mut fs, "elev-1", &files()).unwrap();
        assert_eq!(launch.dir, DIR);
        assert_eq!(launch.image, format!(r"{DIR}\app.exe"));
        assert_eq!(fs.dirs[DIR], vec!["S-1-5-32-544", "S-1-5-18"]);
        assert!(fs.files.contains_key(&format!(r"{DIR}\app.dll")));
        assert_eq!(m.staged_dir("elev-1"), Some(DIR));
        assert_eq!(
            m.stage(&mut fs, "elev-1", &files()),
            Err(StagingError::AlreadyStaged("elev-1".into()))
        );
        assert_eq!(m.cleanup(&mut fs, "elev-1"), Ok(true));
        assert!(fs.dirs.is_empty());
        assert_eq!(m.cleanup(&mut fs, "elev-1"), Ok(false));
        assert_eq!(m.staged_dir("elev-1"), None);
    }

    #[test]
    fn staging_failures_leave_nothing() {
        let mut m = StagingManager::new(r"C:\ProgramData");
        let mut f = fs();
        f.tamper = true;
        let e = m.stage(&mut f, "elev-1", &files()).unwrap_err();
        assert!(matches!(e, StagingError::HashMismatch { .. }));
        assert_eq!(f.removed, vec![DIR.to_owned()]);
        assert!(m.staged_dir("elev-1").is_none());
        for set in [
            |f: &mut FakeFs| f.fail_copy = true,
            |f: &mut FakeFs| f.fail_hash = true,
        ] {
            let mut f = fs();
            set(&mut f);
            assert!(matches!(
                m.stage(&mut f, "elev-1", &files()),
                Err(StagingError::Io(_))
            ));
            assert!(f.dirs.is_empty());
        }
        let mut f = fs();
        f.fail_create = true;
        assert_eq!(
            m.stage(&mut f, "elev-1", &files()),
            Err(StagingError::Io("create".into()))
        );
        assert_eq!(
            m.stage(&mut fs(), "elev-1", &[]),
            Err(StagingError::NoFiles)
        );
        assert!(matches!(
            m.stage(&mut fs(), "../x", &files()),
            Err(StagingError::Path(_))
        ));
        for bad in ["", ".", "..", r"..\x", "a/b", "c:x", "x.", "x "] {
            let mut fl = files();
            fl[1].file_name = bad.into();
            assert_eq!(
                m.stage(&mut fs(), "elev-1", &fl),
                Err(StagingError::InvalidFileName(bad.into()))
            );
        }
        // A failed cleanup keeps the record for a retry.
        let mut f = fs();
        m.stage(&mut f, "elev-2", &files()).unwrap();
        f.fail_remove = true;
        assert!(m.cleanup(&mut f, "elev-2").is_err());
        assert!(m.staged_dir("elev-2").is_some());
        for e in [
            StagingError::Path(
                palisade_policy::elevation_hardening::StagingPathError::InvalidRoot("x".into()),
            ),
            StagingError::NoFiles,
            StagingError::InvalidFileName("x".into()),
            StagingError::AlreadyStaged("x".into()),
            StagingError::Io("x".into()),
            StagingError::HashMismatch {
                file_name: "a".into(),
                expected: "b".into(),
                actual: "c".into(),
            },
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn expiry_warns_then_terminates() {
        let end = UtcTime(1_000 * SEC);
        let mut t = ExpiryTimer::new("elev-1", end, &[60, 300, 0, 60], true);
        assert_eq!(t.elevation_id(), "elev-1");
        assert_eq!(t.next_deadline(), Some(UtcTime(700 * SEC)));
        assert_eq!(t.poll(UtcTime(0)), ExpiryAction::None);
        assert_eq!(
            t.poll(UtcTime(700 * SEC)),
            ExpiryAction::Warn(ExpiryWarning { seconds_left: 300 })
        );
        assert_eq!(t.poll(UtcTime(701 * SEC)), ExpiryAction::None);
        assert_eq!(t.next_deadline(), Some(UtcTime(940 * SEC)));
        assert_eq!(
            t.poll(UtcTime(950 * SEC)),
            ExpiryAction::Warn(ExpiryWarning { seconds_left: 60 })
        );
        assert_eq!(t.next_deadline(), Some(end));
        assert_eq!(t.poll(end), ExpiryAction::TerminateTree);
        assert_eq!(t.state(), ExpiryState::Terminating);
        assert_eq!(t.next_deadline(), None);
        assert_eq!(t.poll(end), ExpiryAction::None);
        assert!(t.tree_exited());
        assert!(!t.tree_exited());
        assert_eq!(t.state(), ExpiryState::Done);
    }

    #[test]
    fn expiry_skips_missed_warnings_and_can_only_expire() {
        let end = UtcTime(1_000 * SEC);
        let mut t = ExpiryTimer::new("e", end, &[300, 60], true);
        // Asleep through the first warning: only the nearest shows.
        assert_eq!(
            t.poll(UtcTime(960 * SEC)),
            ExpiryAction::Warn(ExpiryWarning { seconds_left: 60 })
        );
        assert_eq!(t.state(), ExpiryState::Active { next_warning: 2 });
        let mut t = ExpiryTimer::new("e", end, &[u64::MAX], false);
        assert_eq!(
            t.next_deadline(),
            Some(UtcTime(end.0.saturating_sub(i64::MAX)))
        );
        assert_eq!(t.poll(end), ExpiryAction::Expire);
        assert_eq!(t.state(), ExpiryState::Expired);
        assert!(t.tree_exited());
    }
}
