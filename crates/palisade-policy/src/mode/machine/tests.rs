//! Tests of the mode state machine (#36): transition table, time boxes, clock rollback, and proptests.

use proptest::prelude::*;

use super::*;
use crate::mode::strictness;

const ALL: [Mode; 5] = [
    Mode::Disabled,
    Mode::Monitor,
    Mode::Audit,
    Mode::Learning,
    Mode::Enforce,
];
const DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug)]
struct SimClock {
    wall: i64,
    monotonic: u64,
}

impl SimClock {
    const fn start() -> Self {
        Self {
            wall: 1_800_000_000,
            monotonic: 1_000,
        }
    }
    fn advance(&mut self, secs: u64) {
        self.monotonic += secs;
        self.wall += i64::try_from(secs).unwrap();
    }
}

impl Clock for SimClock {
    fn now(&self) -> Now {
        Now {
            wall_secs: self.wall,
            monotonic_secs: self.monotonic,
        }
    }
}

fn full(to: Mode, now: Now, secs: i64) -> Request {
    Request {
        reason: Some("pilot".to_owned()),
        ticket: Some("CHG-1".to_owned()),
        expires_at: Some(now.wall_secs + secs),
        ..Request::new(to, "admin")
    }
}

fn minimal(from: Mode, to: Mode, now: Now) -> Request {
    if needs_time_box(from, to) {
        full(to, now, DAY)
    } else {
        Request::new(to, "admin")
    }
}

fn boxed(from: Mode, to: Mode, secs: i64, g: &Governance) -> (SimClock, ModeMachine) {
    let clock = SimClock::start();
    let mut m = ModeMachine::new(from);
    m.transition(&full(to, clock.now(), secs), g, clock.now())
        .unwrap();
    (clock, m)
}

const LEGAL: [(Mode, &[Mode]); 5] = [
    (
        Mode::Disabled,
        &[Mode::Monitor, Mode::Audit, Mode::Learning, Mode::Enforce],
    ),
    (
        Mode::Monitor,
        &[Mode::Audit, Mode::Learning, Mode::Enforce, Mode::Disabled],
    ),
    (
        Mode::Audit,
        &[Mode::Learning, Mode::Enforce, Mode::Monitor, Mode::Disabled],
    ),
    (
        Mode::Learning,
        &[Mode::Audit, Mode::Enforce, Mode::Disabled],
    ),
    (
        Mode::Enforce,
        &[Mode::Audit, Mode::Learning, Mode::Monitor, Mode::Disabled],
    ),
];

#[test]
fn transition_table_and_governance_rules() {
    let now = SimClock::start().now();
    let gov = Governance {
        may_disable_enforcement: true,
        ..Governance::default()
    };
    for (from, targets) in LEGAL {
        for to in ALL {
            let legal = targets.contains(&to);
            assert_eq!(is_legal(from, to), legal, "{from:?} -> {to:?}");
            let mut m = ModeMachine::new(from);
            let res = m.transition(&minimal(from, to, now), &gov, now);
            if legal {
                let c = res.unwrap();
                assert_eq!((c.len(), c[0].old, c[0].new, m.stored()), (1, from, to, to));
            } else {
                assert_eq!(
                    res,
                    Err(if from == to {
                        TransitionError::SameMode
                    } else {
                        TransitionError::Illegal { from, to }
                    })
                );
                assert_eq!(m, ModeMachine::new(from));
            }
        }
    }

    let strict = Governance {
        require_ticket: true,
        may_disable_enforcement: true,
        ..Governance::default()
    };
    for to in [Mode::Audit, Mode::Learning, Mode::Monitor, Mode::Disabled] {
        let ok = full(to, now, DAY);
        for (req, err) in [
            (
                Request {
                    reason: None,
                    ..ok.clone()
                },
                TransitionError::ReasonRequired,
            ),
            (
                Request {
                    reason: Some("  ".to_owned()),
                    ..ok.clone()
                },
                TransitionError::ReasonRequired,
            ),
            (
                Request {
                    ticket: None,
                    ..ok.clone()
                },
                TransitionError::TicketRequired,
            ),
            (
                Request {
                    expires_at: None,
                    ..ok.clone()
                },
                TransitionError::ExpiryRequired,
            ),
            (
                Request {
                    expires_at: Some(now.wall_secs),
                    ..ok.clone()
                },
                TransitionError::ExpiryInPast,
            ),
            (
                Request {
                    expires_at: Some(now.wall_secs + MAX_TIME_BOX_SECS + 1),
                    ..ok.clone()
                },
                TransitionError::ExpiryTooFar,
            ),
            (
                Request {
                    expires_at: None,
                    permanent: true,
                    ..ok.clone()
                },
                TransitionError::PermanentNotAllowed,
            ),
        ] {
            let mut m = ModeMachine::new(Mode::Enforce);
            assert_eq!(m.transition(&req, &strict, now), Err(err), "{to:?}");
            assert_eq!(m, ModeMachine::new(Mode::Enforce));
        }
        ModeMachine::new(Mode::Enforce)
            .transition(
                &Request {
                    ticket: None,
                    ..ok.clone()
                },
                &Governance {
                    require_ticket: false,
                    ..strict
                },
                now,
            )
            .unwrap();
        let mut m = ModeMachine::new(Mode::Enforce);
        let c = m
            .transition(&full(to, now, MAX_TIME_BOX_SECS), &strict, now)
            .unwrap();
        let b = m.time_box().unwrap();
        assert_eq!(
            (c[0].expires_at, b.prior, b.budget_secs),
            (
                Some(now.wall_secs + MAX_TIME_BOX_SECS),
                Mode::Enforce,
                MAX_TIME_BOX_SECS.unsigned_abs()
            )
        );
    }

    let mut m = ModeMachine::new(Mode::Enforce);
    assert_eq!(
        m.transition(
            &full(Mode::Disabled, now, DAY),
            &Governance {
                may_weaken_permanently: true,
                ..Governance::default()
            },
            now
        ),
        Err(TransitionError::DisablePermissionRequired)
    );
    assert_eq!(m, ModeMachine::new(Mode::Enforce));
    for from in [Mode::Monitor, Mode::Audit, Mode::Learning] {
        let mut m = ModeMachine::new(from);
        assert_eq!(
            m.transition(
                &Request::new(Mode::Disabled, "admin"),
                &Governance::default(),
                now
            ),
            Err(TransitionError::ReasonRequired)
        );
        m.transition(&full(Mode::Disabled, now, DAY), &Governance::default(), now)
            .unwrap();
        assert_eq!(m.time_box().unwrap().prior, from);
    }

    let elevated = Governance {
        may_disable_enforcement: true,
        may_weaken_permanently: true,
        ..Governance::default()
    };
    let perm = |to| Request {
        reason: Some("steady state".to_owned()),
        permanent: true,
        ..Request::new(to, "admin")
    };
    let mut m = ModeMachine::new(Mode::Enforce);
    let c = m.transition(&perm(Mode::Audit), &elevated, now).unwrap();
    let tb = m.time_box().cloned();
    assert_eq!(
        (c[0].expires_at, tb, m.current(now).0),
        (None, None, Mode::Audit)
    );
    for to in [Mode::Learning, Mode::Monitor, Mode::Disabled] {
        assert_eq!(
            ModeMachine::new(Mode::Enforce).transition(&perm(to), &elevated, now),
            Err(TransitionError::PermanentNotAllowed)
        );
    }
    assert_eq!(
        ModeMachine::new(Mode::Enforce).transition(
            &Request {
                expires_at: Some(now.wall_secs + DAY),
                ..perm(Mode::Audit)
            },
            &elevated,
            now
        ),
        Err(TransitionError::PermanentNotAllowed)
    );
    assert_eq!(
        ModeMachine::new(Mode::Audit).transition(
            &full(Mode::Enforce, now, DAY),
            &Governance::default(),
            now
        ),
        Err(TransitionError::TimeBoxNotAllowed)
    );
}

#[test]
fn setting_the_wall_clock_back_does_not_extend_a_time_box() {
    let g = Governance::default();
    let (mut clock, mut m) = boxed(Mode::Enforce, Mode::Monitor, 3_600, &g);
    for _ in 0..5 {
        clock.advance(600);
        clock.wall -= 365 * DAY;
    }
    assert_eq!(
        (clock.monotonic - 1_000, m.current(clock.now())),
        (3_000, (Mode::Monitor, None))
    );
    clock.advance(600);
    assert_eq!(
        (m.tick(clock.now()).unwrap().new, m.current(clock.now())),
        (Mode::Enforce, (Mode::Enforce, None))
    );
}

#[test]
fn an_observed_expiry_is_final_even_if_the_clock_is_set_back() {
    let g = Governance::default();
    let (mut clock, mut m) = boxed(Mode::Enforce, Mode::Audit, 3_600, &g);
    clock.monotonic += 60;
    clock.wall += 2 * 3_600;
    let (mode, ch) = m.current(clock.now());
    let ch = ch.unwrap();
    assert_eq!(
        (mode, ch.old, ch.new, ch.cause, m),
        (
            Mode::Enforce,
            Mode::Audit,
            Mode::Enforce,
            Cause::Expired,
            ModeMachine::new(Mode::Enforce)
        )
    );
    clock.wall -= 3 * 3_600;
    clock.monotonic += 1;
    assert_eq!(
        (m.current(clock.now()), m.tick(clock.now()), m.time_box()),
        ((Mode::Enforce, None), None, None)
    );
}

#[test]
fn time_box_clocks_in_box_changes_and_readiness_gate() {
    let g = Governance::default();
    // Exact wall expiry, forward jump, and monotonic restart.
    let (mut clock, mut m) = boxed(Mode::Enforce, Mode::Audit, 3_600, &g);
    clock.advance(3_599);
    assert_eq!(
        (m.current(clock.now()), m.tick(clock.now())),
        ((Mode::Audit, None), None)
    );
    clock.advance(1);
    let (mode, ch) = m.current(clock.now());
    let ch = ch.unwrap();
    assert_eq!(
        (mode, ch.old, ch.new, ch.cause, ch.actor, m),
        (
            Mode::Enforce,
            Mode::Audit,
            Mode::Enforce,
            Cause::Expired,
            None,
            ModeMachine::new(Mode::Enforce)
        )
    );

    let (mut clock, mut m) = boxed(Mode::Enforce, Mode::Learning, 7 * DAY, &g);
    clock.wall += 8 * DAY;
    let (mode, ch) = m.current(clock.now());
    assert_eq!((mode, ch.unwrap().cause), (Mode::Enforce, Cause::Expired));

    let (clock, mut m) = boxed(Mode::Enforce, Mode::Audit, DAY, &g);
    let (mode, ch) = m.current(Now {
        wall_secs: clock.wall + 60,
        monotonic_secs: 5,
    });
    assert_eq!((mode, ch.unwrap().cause), (Mode::Enforce, Cause::Expired));

    // In-box changes, expiry-before-request ordering, actor/learning flags, and readiness gate.
    let (mut clock, mut m) = boxed(Mode::Enforce, Mode::Audit, DAY, &g);
    assert_eq!(
        m.transition(&Request::new(Mode::Monitor, "admin"), &g, clock.now()),
        Err(TransitionError::ReasonRequired)
    );
    assert_eq!(
        m.transition(&full(Mode::Monitor, clock.now(), DAY), &g, clock.now()),
        Err(TransitionError::TimeBoxNotAllowed)
    );
    let mon = Request {
        reason: Some("quieter".to_owned()),
        ..Request::new(Mode::Monitor, "admin")
    };
    assert_eq!(
        (
            m.transition(&mon, &g, clock.now()).unwrap()[0].expires_at,
            m.time_box().unwrap().prior
        ),
        (Some(clock.wall + DAY), Mode::Enforce)
    );
    clock.advance(86_400);
    assert_eq!(
        m.transition(&Request::new(Mode::Audit, "admin"), &g, clock.now()),
        Err(TransitionError::ReasonRequired)
    );
    let (mode, ch) = m.current(clock.now());
    assert_eq!((mode, ch.unwrap().cause), (Mode::Enforce, Cause::Expired));

    let (clock, mut m) = boxed(Mode::Enforce, Mode::Audit, DAY, &g);
    m.transition(&Request::new(Mode::Enforce, "admin"), &g, clock.now())
        .unwrap();
    assert_eq!(m, ModeMachine::new(Mode::Enforce));

    let (mut clock, mut m) = boxed(Mode::Audit, Mode::Disabled, 60, &g);
    clock.advance(61);
    let pairs: Vec<_> = m
        .transition(&Request::new(Mode::Learning, "admin"), &g, clock.now())
        .unwrap()
        .iter()
        .map(|c| (c.old, c.new, c.cause))
        .collect();
    assert_eq!(
        pairs,
        [
            (Mode::Disabled, Mode::Audit, Cause::Expired),
            (Mode::Audit, Mode::Learning, Cause::Requested)
        ]
    );

    let mut m = ModeMachine::new(Mode::Audit);
    assert_eq!(
        m.transition(&Request::new(Mode::Enforce, "  "), &g, clock.now()),
        Err(TransitionError::ActorRequired)
    );
    assert_eq!(m, ModeMachine::new(Mode::Audit));
    assert!(
        ModeMachine::new(Mode::Learning)
            .transition(&Request::new(Mode::Enforce, "admin"), &g, clock.now())
            .unwrap()[0]
            .learning_ended
    );
    assert!(
        !ModeMachine::new(Mode::Audit)
            .transition(&Request::new(Mode::Enforce, "admin"), &g, clock.now())
            .unwrap()[0]
            .learning_ended
    );

    let gated = Governance {
        readiness_ack_required: true,
        ..g
    };
    let to_enforce = Request::new(Mode::Enforce, "admin");
    let acked = Request {
        readiness_ack: true,
        reason: Some("Pilot devices have a staffed rollback window".into()),
        ..to_enforce.clone()
    };
    for from in [Mode::Disabled, Mode::Monitor, Mode::Audit, Mode::Learning] {
        let mut m = ModeMachine::new(from);
        assert_eq!(
            m.transition(&to_enforce, &gated, clock.now()),
            Err(TransitionError::ReadinessAckRequired),
            "{from:?}"
        );
        assert_eq!(m, ModeMachine::new(from));
        assert!(
            m.transition(&acked, &gated, clock.now()).unwrap()[0].readiness_acked
                && m.stored() == Mode::Enforce
        );
        assert!(
            !ModeMachine::new(from)
                .transition(&acked, &g, clock.now())
                .unwrap()[0]
                .readiness_acked
        );
    }
    ModeMachine::new(Mode::Monitor)
        .transition(&Request::new(Mode::Audit, "admin"), &gated, clock.now())
        .unwrap();
    let (clock, mut m) = boxed(Mode::Enforce, Mode::Audit, DAY, &gated);
    assert!(
        !m.transition(&to_enforce, &gated, clock.now()).unwrap()[0].readiness_acked
            && m.time_box().is_none()
    );
    let (mut clock, mut m) = boxed(Mode::Enforce, Mode::Audit, 60, &gated);
    clock.advance(60);
    assert_eq!(m.current(clock.now()).0, Mode::Enforce);
}

#[derive(Clone, Debug)]
enum Step {
    Advance(u64),
    SetWall(i64),
    Restart(u64),
    Request {
        to: Mode,
        reason: bool,
        ticket: bool,
        expires_in: Option<i64>,
        permanent: bool,
        ack: bool,
    },
    Tick,
}

fn step() -> impl Strategy<Value = Step> {
    let mode = proptest::sample::select(ALL.to_vec());
    prop_oneof![
        (0u64..200_000).prop_map(Step::Advance),
        (-40 * DAY..40 * DAY).prop_map(Step::SetWall),
        (0u64..100).prop_map(Step::Restart),
        (
            mode,
            any::<bool>(),
            any::<bool>(),
            proptest::option::of(-DAY..40 * DAY),
            proptest::bool::weighted(0.1),
            any::<bool>()
        )
            .prop_map(
                |(to, reason, ticket, expires_in, permanent, ack)| Step::Request {
                    to,
                    reason,
                    ticket,
                    expires_in,
                    permanent,
                    ack
                }
            ),
        Just(Step::Tick),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn no_history_reaches_an_illegal_state(
        start in proptest::sample::select(ALL.to_vec()),
        steps in proptest::collection::vec(step(), 1..40),
        governance in any::<[bool; 4]>().prop_map(|[t, p, d, a]| Governance {
            require_ticket: t, may_weaken_permanently: p, may_disable_enforcement: d, readiness_ack_required: a,
        }),
    ) {
        let mut clock = SimClock::start();
        let mut m = ModeMachine::new(start);
        for step in steps {
            let before = m;
            let changes = match step {
                Step::Advance(s) => { clock.advance(s); Vec::new() }
                Step::SetWall(d) => { clock.wall += d; Vec::new() }
                Step::Restart(at) => { clock.monotonic = at; Vec::new() }
                Step::Tick => m.tick(clock.now()).into_iter().collect(),
                Step::Request { to, reason, ticket, expires_in, permanent, ack } => {
                    let restores = m.time_box().is_some_and(|b| b.prior == Mode::Enforce);
                    let request = Request {
                        to, actor: "admin".to_owned(),
                        reason: reason.then(|| "why".to_owned()),
                        ticket: ticket.then(|| "CHG-9".to_owned()),
                        expires_at: expires_in.map(|s| clock.wall + s),
                        permanent, readiness_ack: ack,
                    };
                    match m.transition(&request, &governance, clock.now()) {
                        Ok(changes) => {
                            let last = changes.last().unwrap();
                            prop_assert_eq!((last.new, last.cause), (to, Cause::Requested));
                            if last.old == Mode::Enforce && to == Mode::Disabled { prop_assert!(governance.may_disable_enforcement); }
                            if needs_time_box(last.old, to) { prop_assert!(reason && (!governance.require_ticket || ticket)); }
                            let gated = to == Mode::Enforce && governance.readiness_ack_required && !restores;
                            prop_assert!(!gated || (ack && reason));
                            prop_assert_eq!(last.readiness_acked, gated);
                            changes
                        }
                        Err(_) => { prop_assert_eq!(m, before); Vec::new() }
                    }
                }
            };
            let mut previous = before.stored();
            for c in &changes {
                prop_assert_eq!(c.old, previous);
                prop_assert!(is_legal(c.old, c.new), "{:?} -> {:?}", c.old, c.new);
                previous = c.new;
            }
            prop_assert_eq!(previous, m.stored());
            if let Some(b) = m.time_box() {
                prop_assert!(strictness(m.stored()) < strictness(b.prior) && b.budget_secs <= MAX_TIME_BOX_SECS.unsigned_abs());
                let late = Now { wall_secs: i64::MIN, monotonic_secs: b.started_monotonic + b.budget_secs };
                let mut probe = m;
                prop_assert_eq!((probe.current(late).0, probe.time_box(), probe.stored()), (b.prior, None, b.prior));
                prop_assert_eq!(probe.current(Now { wall_secs: i64::MIN, monotonic_secs: b.started_monotonic }), (b.prior, None));
            } else if before.stored() == Mode::Enforce && m.stored() != Mode::Enforce {
                prop_assert_eq!(m.stored(), Mode::Audit);
                prop_assert!(governance.may_weaken_permanently);
            }
            if m.stored() == Mode::Disabled && previous != before.stored() { prop_assert!(m.time_box().is_some()); }
        }
    }
}
