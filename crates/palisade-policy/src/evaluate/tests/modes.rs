//! Tests of modes applied to decisions (#36): `Evaluator::evaluate_in`.

use super::*;
use crate::mode::{Connectivity, SessionKind};
use crate::model::{ControlLevel, EnforcementOverride, Mode, Notify, ScriptKind};

const RELAXED: [Mode; 3] = [Mode::Monitor, Mode::Audit, Mode::Learning];

fn decide_in_ctx(
    p: &ValidatedPolicy,
    state: &DeviceState,
    context: &EvaluationContext,
    object_type: ObjectType,
) -> Option<Decision> {
    let (variables, facts) = (PathVariables::new(), facts());
    Evaluator::new(p).unwrap().evaluate_in(
        &Subject {
            object_type,
            facts: &facts,
            variables: &variables,
            context,
        },
        state,
        TRACE,
    )
}
fn decide_in(p: &ValidatedPolicy, state: &DeviceState, t: ObjectType) -> Option<Decision> {
    decide_in_ctx(p, state, &EvaluationContext::new(), t)
}
fn exe_in(p: &ValidatedPolicy, state: &DeviceState) -> Decision {
    decide_in(p, state, ObjectType::Executable).unwrap()
}
fn state_of(p: &ValidatedPolicy) -> DeviceState {
    DeviceState::of(&p.document().policy)
}
fn in_mode(p: &ValidatedPolicy, mode: Mode) -> Decision {
    exe_in(
        p,
        &DeviceState {
            mode,
            ..state_of(p)
        },
    )
}
fn in_sess(p: &ValidatedPolicy, kind: SessionKind) -> Decision {
    exe_in(
        p,
        &DeviceState {
            session: Some(kind),
            ..state_of(p)
        },
    )
}

fn kill() -> Value {
    json!({"type": "deny", "kill_running": true, "allow_request": true})
}
fn contained() -> Value {
    json!({"type": "allow_contained", "profile_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e80"})
}
fn ovr(r: Value, v: &str) -> Value {
    with(r, "enforcement_override", v.into())
}
fn blocklists(ordinary: Vec<Value>, mandatory: Vec<Value>) -> ValidatedPolicy {
    dw_sets(vec![
        (1, "blocklist", false, false, ordinary),
        (2, "blocklist", true, false, mandatory),
    ])
}
fn audit_set(mode: Mode, set0: Vec<Value>, set1: Vec<Value>) -> ValidatedPolicy {
    let mut doc = document(
        "deny_wins",
        json!({}),
        vec![
            (1, "blocklist", false, false, set0),
            (3, "mixed", false, false, set1),
        ],
    );
    doc.rule_sets[0].mode_override = Some(mode);
    validated(doc)
}

#[test]
fn relaxed_modes_allowed_objects_and_learning_candidates() {
    let policy = blocklists(vec![rule(1, hash_a(), kill())], vec![]);
    let enforced = in_mode(&policy, Mode::Enforce);
    assert_eq!(
        (enforced.outcome(), enforced.mode()),
        (Outcome::Blocked, Mode::Enforce)
    );
    assert!(enforced.directives().kill_running);
    for mode in RELAXED {
        let d = in_mode(&policy, mode);
        assert_eq!(
            (
                d.outcome(),
                d.would_have_been(),
                d.reason_code(),
                d.mode(),
                winner(&d)
            ),
            (
                Outcome::AllowedAudit,
                Outcome::Blocked,
                ReasonCode::AuditModeWouldBlock,
                mode,
                Some(1)
            ),
            "{mode:?}"
        );
        assert!(!d.directives().kill_running && !d.learning_candidate());
        assert_eq!(
            (
                d.directives().request,
                d.effects().notify,
                d.effects().log,
                d.effects().severity
            ),
            (
                None,
                Notify::None,
                enforced.effects().log,
                enforced.effects().severity
            )
        );
    }

    let v = serde_json::to_value(in_mode(&policy, Mode::Learning)).unwrap();
    assert_eq!(
        (
            &v["outcome"],
            &v["would_have_been"],
            &v["mode"],
            &v["learning_candidate"],
            &v["reason_code"],
            &v["directives"]["kill_running"]
        ),
        (
            &json!("allowed_audit"),
            &json!("blocked"),
            &json!("learning"),
            &json!(false),
            &json!("audit_mode_would_block"),
            &json!(false)
        )
    );

    let allow_p = dw_sets(vec![(
        1,
        "allowlist",
        false,
        false,
        vec![rule(1, hash_a(), contained())],
    )]);
    let enforced_a = in_mode(&allow_p, Mode::Enforce);
    for mode in RELAXED {
        let d = in_mode(&allow_p, mode);
        assert_eq!(
            (d.outcome(), d.would_have_been(), d.mode(), d.directives()),
            (
                Outcome::Allowed,
                Outcome::Allowed,
                mode,
                enforced_a.directives()
            )
        );
    }

    let miss = blocklists(vec![rule(1, hash_b(), deny())], vec![]);
    let e_miss = in_mode(&miss, Mode::Enforce);
    assert_eq!(
        (e_miss.outcome(), e_miss.learning_candidate()),
        (Outcome::Blocked, false)
    );
    for mode in RELAXED {
        let d = in_mode(&miss, mode);
        assert_eq!(
            (
                d.outcome(),
                d.would_have_been(),
                d.matched_rule(),
                d.learning_candidate()
            ),
            (
                Outcome::AllowedAudit,
                Outcome::Blocked,
                None,
                mode == Mode::Learning
            ),
            "{mode:?}"
        );
    }
    assert!(
        !in_mode(
            &blocklists(vec![rule(1, hash_a(), deny())], vec![]),
            Mode::Learning
        )
        .learning_candidate()
    );
}

#[test]
fn a_mandatory_deny_blocks_in_every_mode_and_session() {
    // Mandatory deny blocks in every mode, session, and connectivity (#125).
    let policy = dw_sets(vec![
        mixed(vec![
            rule(1, hash_a(), allow()),
            rule(3, hash_a(), trust()),
            rule(6, hash_a(), audit()),
            ovr(rule(4, hash_a(), deny()), "never_enforce"),
        ]),
        (
            2,
            "blocklist",
            true,
            false,
            vec![
                rule(2, hash_a(), json!({"type": "deny", "kill_running": true})),
                rule(5, folder(), deny()),
            ],
        ),
    ]);
    // T-engine-05: preserve the other mandatory hit for exemption screening
    // as well as the ordinary overridden rules, annotations and deny effects.
    let expected = decide(&policy);
    assert_eq!(numbers(expected.mandatory_overridden()), vec![5]);
    assert_eq!(numbers(expected.overridden()), vec![1, 3, 4, 5]);
    assert_eq!(numbers(expected.annotations()), vec![6]);
    assert!(expected.directives().kill_running);
    for mode in [Mode::Monitor, Mode::Audit, Mode::Learning, Mode::Enforce] {
        for session in [
            None,
            Some(SessionKind::Audit),
            Some(SessionKind::FullBypass),
        ] {
            for connectivity in [Connectivity::Connected, Connectivity::Disconnected] {
                let d = exe_in(
                    &policy,
                    &DeviceState {
                        mode,
                        connectivity,
                        session,
                        lockdown: false,
                    },
                );
                assert_eq!(d, expected, "{mode:?} {session:?} {connectivity:?}");
                assert_eq!(
                    (d.outcome(), d.reason_code(), d.mode(), winner(&d)),
                    (
                        Outcome::Blocked,
                        ReasonCode::MandatoryDeny,
                        Mode::Enforce,
                        Some(2)
                    ),
                    "{mode:?} {session:?}"
                );
            }
        }
    }
}

#[test]
fn disabled_lockdown_mandatory_and_overrides() {
    let mand = blocklists(vec![], vec![rule(2, hash_a(), deny())]);
    let disabled = DeviceState {
        mode: Mode::Disabled,
        ..state_of(&mand)
    };
    assert_eq!(decide_in(&mand, &disabled, ObjectType::Executable), None);
    assert_eq!(
        exe_in(
            &mand,
            &DeviceState {
                lockdown: true,
                ..disabled
            }
        )
        .reason_code(),
        ReasonCode::MandatoryDeny
    );

    // Lockdown overrides weaker settings; restoring brings prior modes back.
    let mut doc = document(
        "deny_wins",
        json!({}),
        vec![(
            1,
            "blocklist",
            false,
            false,
            vec![ovr(rule(1, hash_a(), deny()), "never_enforce")],
        )],
    );
    doc.policy.mode = Mode::Monitor;
    doc.rule_sets[0].mode_override = Some(Mode::Monitor);
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::Executable, Mode::Monitor);
    let lp = validated(doc);
    let state = DeviceState {
        session: Some(SessionKind::FullBypass),
        lockdown: true,
        ..state_of(&lp)
    };
    let (dl, dr) = (
        exe_in(&lp, &state),
        exe_in(
            &lp,
            &DeviceState {
                lockdown: false,
                ..state
            },
        ),
    );
    assert_eq!(
        (dl.outcome(), winner(&dl), dr.outcome(), dr.mode()),
        (
            Outcome::Blocked,
            Some(1),
            Outcome::AllowedAudit,
            Mode::Monitor
        )
    );

    // always_enforce blocks in relaxed modes and Audit session, yields to FullBypass.
    let ae = blocklists(
        vec![ovr(rule(1, hash_a(), deny()), "always_enforce")],
        vec![],
    );
    for mode in RELAXED {
        let d = in_mode(&ae, mode);
        assert_eq!(
            (d.outcome(), d.mode()),
            (Outcome::Blocked, Mode::Enforce),
            "{mode:?}"
        );
    }
    assert_eq!(in_sess(&ae, SessionKind::Audit).outcome(), Outcome::Blocked);
    let d = in_sess(&ae, SessionKind::FullBypass);
    assert_eq!(
        (d.outcome(), d.reason_code(), d.would_have_been()),
        (
            Outcome::AllowedOverride,
            ReasonCode::OverrideSession,
            Outcome::Blocked
        )
    );

    // Audit session relaxes ordinary & implicit denies; no-op when already in Audit.
    for tree in [hash_a(), hash_b()] {
        let p = blocklists(vec![rule(1, tree, deny())], vec![]);
        let d = in_sess(&p, SessionKind::Audit);
        assert_eq!(
            (d.outcome(), d.reason_code(), d.mode()),
            (
                Outcome::AllowedOverride,
                ReasonCode::OverrideSession,
                Mode::Audit
            )
        );
        assert_eq!(
            exe_in(
                &p,
                &DeviceState {
                    mode: Mode::Audit,
                    session: Some(SessionKind::Audit),
                    ..state_of(&p)
                }
            )
            .outcome(),
            Outcome::AllowedAudit
        );
    }

    // never_enforce only reports (implicit deny still blocks without an allow).
    let ne = blocklists(
        vec![ovr(rule(1, hash_a(), kill()), "never_enforce")],
        vec![],
    );
    let d = in_mode(&ne, Mode::Enforce);
    assert_eq!(
        (d.reason_code(), numbers(d.overridden())),
        (ReasonCode::ImplicitDenyUnknown, vec![1])
    );
    let d = in_mode(
        &dw(vec![
            ovr(rule(1, hash_a(), kill()), "never_enforce"),
            rule(2, publisher(), allow()),
        ]),
        Mode::Enforce,
    );
    assert_eq!(
        (d.outcome(), winner(&d), d.directives().kill_running),
        (Outcome::AllowedAudit, Some(1), false)
    );
}

#[test]
fn per_set_overrides_sessions_type_and_offline_modes() {
    let p1 = audit_set(
        Mode::Audit,
        vec![rule(1, hash_a(), deny())],
        vec![rule(2, publisher(), deny())],
    );
    let d = in_mode(&p1, Mode::Enforce);
    assert_eq!(
        (
            winner(&decide(&p1)),
            d.outcome(),
            winner(&d),
            numbers(d.overridden()),
            d.mode()
        ),
        (Some(1), Outcome::Blocked, Some(2), vec![1], Mode::Enforce)
    );

    let p2 = audit_set(Mode::Audit, vec![rule(1, hash_a(), deny())], vec![]);
    let d = in_mode(&p2, Mode::Enforce);
    assert_eq!(
        (d.outcome(), d.reason_code(), numbers(d.overridden())),
        (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown, vec![1])
    );

    let p3 = audit_set(
        Mode::Audit,
        vec![rule(1, hash_a(), deny())],
        vec![rule(2, hash_a(), contained())],
    );
    let d = in_mode(&p3, Mode::Enforce);
    assert_eq!(
        (d.outcome(), d.would_have_been(), winner(&d), d.mode()),
        (
            Outcome::AllowedAudit,
            Outcome::Blocked,
            Some(1),
            Mode::Audit
        )
    );
    assert!(d.directives().containment.is_some());

    let pm = audit_set(Mode::Monitor, vec![rule(1, hash_a(), deny())], vec![]);
    let d = exe_in(&pm, &state_of(&pm));
    assert_eq!(
        (d.outcome(), d.reason_code()),
        (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown)
    );
    for kind in [SessionKind::Audit, SessionKind::FullBypass] {
        let d = in_sess(&pm, kind);
        assert_eq!(
            (
                d.outcome(),
                d.reason_code(),
                d.mode(),
                d.matched_rule(),
                numbers(d.overridden())
            ),
            (
                Outcome::AllowedOverride,
                ReasonCode::OverrideSession,
                Mode::Audit,
                None,
                vec![1]
            ),
            "{kind:?}"
        );
    }

    let ps = audit_set(
        Mode::Monitor,
        vec![rule(1, hash_a(), deny())],
        vec![
            ovr(rule(2, publisher(), deny()), "always_enforce"),
            rule(3, folder(), allow()),
        ],
    );
    let (db, da, df) = (
        exe_in(&ps, &state_of(&ps)),
        in_sess(&ps, SessionKind::Audit),
        in_sess(&ps, SessionKind::FullBypass),
    );
    assert_eq!(
        (db.outcome(), winner(&db), da.outcome(), winner(&da)),
        (Outcome::Blocked, Some(2), Outcome::Blocked, Some(2))
    );
    assert_eq!(
        (
            df.outcome(),
            winner(&df),
            df.mode(),
            numbers(df.overridden())
        ),
        (Outcome::AllowedOverride, Some(2), Mode::Audit, vec![1, 3])
    );

    let pt = audit_set(
        Mode::Audit,
        vec![rule(1, hash_a(), deny())],
        vec![rule(2, publisher(), allow()), rule(3, hash_a(), trust())],
    );
    let d = in_mode(&pt, Mode::Enforce);
    assert_eq!(
        (d.outcome(), trust_ids(&d), numbers(d.overridden())),
        (Outcome::AllowedAudit, vec![3], vec![2])
    );

    // Relaxed attribute deny keeps attribute audits (#329).
    let narrow = crit("path.file_name", "equals", "tool.exe");
    let mut doc = document(
        "deny_wins",
        json!({}),
        vec![
            mixed(vec![
                rule(1, hash_a(), allow()),
                attribute(3, narrow.clone(), audit()),
            ]),
            (
                2,
                "blocklist",
                false,
                false,
                vec![attribute(2, narrow, deny())],
            ),
        ],
    );
    doc.rule_sets[1].mode_override = Some(Mode::Audit);
    let d = in_mode(&validated(doc), Mode::Enforce);
    assert_eq!(
        (
            d.outcome(),
            winner(&d),
            numbers(d.overridden()),
            numbers(d.annotations())
        ),
        (Outcome::AllowedAudit, Some(2), vec![1], vec![3])
    );

    // Per-type mode, control levels, and mode_disconnected.
    let mut doc = document(
        "deny_wins",
        json!({}),
        vec![(
            1,
            "blocklist",
            false,
            false,
            vec![rule(1, hash_a(), deny())],
        )],
    );
    doc.rule_sets[0].rules[0].object_types = vec![];
    let ps_t = ObjectType::Script(ScriptKind::Powershell);
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ps_t, Mode::Audit);
    doc.policy.settings.dll_control = ControlLevel::Off;
    let p = validated(doc);
    let s = state_of(&p);
    let lib = decide_in(&p, &s, ObjectType::Library).unwrap();
    assert_eq!(
        (
            decide_in(&p, &s, ObjectType::Executable).unwrap().outcome(),
            decide_in(&p, &s, ps_t).unwrap().outcome(),
            lib.outcome(),
            lib.mode()
        ),
        (
            Outcome::Blocked,
            Outcome::AllowedAudit,
            Outcome::AllowedAudit,
            Mode::Monitor
        )
    );

    let mut doc = document(
        "deny_wins",
        json!({}),
        vec![(
            1,
            "blocklist",
            false,
            false,
            vec![rule(1, hash_a(), deny())],
        )],
    );
    doc.policy.mode = Mode::Audit;
    doc.policy.mode_options.mode_disconnected = Some(Mode::Enforce);
    let p = validated(doc);
    let connected = state_of(&p);
    assert_eq!(
        (
            exe_in(&p, &connected).outcome(),
            exe_in(
                &p,
                &DeviceState {
                    connectivity: Connectivity::Disconnected,
                    ..connected
                }
            )
            .outcome()
        ),
        (Outcome::AllowedAudit, Outcome::Blocked)
    );
}

fn state() -> impl Strategy<Value = DeviceState> {
    (
        proptest::sample::select(vec![
            Mode::Disabled,
            Mode::Monitor,
            Mode::Audit,
            Mode::Learning,
            Mode::Enforce,
        ]),
        any::<bool>(),
        proptest::sample::select(vec![
            None,
            Some(SessionKind::Audit),
            Some(SessionKind::FullBypass),
        ]),
        proptest::bool::weighted(0.2),
    )
        .prop_map(|(mode, offline, session, lockdown)| DeviceState {
            mode,
            connectivity: if offline {
                Connectivity::Disconnected
            } else {
                Connectivity::Connected
            },
            session,
            lockdown,
        })
}

fn decide_both(
    policy: &ValidatedPolicy,
    state: &DeviceState,
    t: ObjectType,
) -> (Decision, Option<Decision>) {
    (
        decide_with(policy, &facts(), t),
        decide_in(policy, state, t),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn modes_only_relax_and_never_touch_the_mandatory_tier(
        doc in crate::model::arbitrary::document(),
        picks in picks(),
        state in state(),
        t in object_type(),
    ) {
        let mut doc = doc;
        let matching = anchor(&mut doc, &picks);
        let policy = doc.clone().validate().unwrap();
        let (enforce, d) = decide_both(&policy, &state, t);
        if state.mode == Mode::Disabled && !state.lockdown {
            prop_assert!(d.is_none());
            return Ok(());
        }
        let d = d.unwrap();
        prop_assert_eq!(d.would_have_been(), enforce.outcome());
        if !enforce.outcome().stops() {
            prop_assert_eq!(&d, &enforce.clone().in_mode(d.mode()).with_learning(d.learning_candidate()));
        }
        match d.outcome() {
            Outcome::Blocked | Outcome::PendingUser => prop_assert_eq!(d.mode(), Mode::Enforce),
            Outcome::AllowedAudit | Outcome::AllowedOverride => {
                prop_assert!(d.would_have_been().stops());
                prop_assert_ne!(d.mode(), Mode::Enforce);
                if d.outcome() == Outcome::AllowedAudit {
                    prop_assert_eq!(d.matched_rule(), enforce.matched_rule());
                }
                if d.outcome() == Outcome::AllowedOverride {
                    let base = DeviceState { session: None, ..state };
                    let without = decide_in(&policy, &base, t).unwrap();
                    prop_assert!(without.outcome().stops());
                    prop_assert_eq!(d.matched_rule(), without.matched_rule());
                }
                for g in &d.directives().trust_sources {
                    prop_assert!(!d.overridden().contains(&g.rule));
                }
            }
            Outcome::Allowed | Outcome::Ignored => {}
        }
        if d.outcome() == Outcome::AllowedOverride {
            prop_assert!(state.session.is_some());
        }
        if state.session.is_some() {
            let base = DeviceState { session: None, ..state };
            let without = decide_in(&policy, &base, t).unwrap();
            if !without.outcome().stops() {
                prop_assert_eq!(&without.clone().in_mode(d.mode()), &d.clone().in_mode(d.mode()));
            }
        }
        if d.learning_candidate() {
            prop_assert_eq!(d.mode(), Mode::Learning);
            prop_assert_eq!(d.matched_rule(), None);
        }
        if applies(&doc, &matching, t, |s, _| s.mandatory) {
            prop_assert_eq!(d.outcome(), Outcome::Blocked);
            prop_assert_eq!(d.reason_code(), ReasonCode::MandatoryDeny);
        }
        if state.lockdown {
            prop_assert_eq!(&d, &enforce);
        }
        let other = shuffled(&doc, picks.len() as u64).validate().unwrap();
        prop_assert_eq!(decide_in(&other, &state, t), Some(d));
    }

    #[test]
    fn enforce_mode_is_the_enforce_decision(
        doc in crate::model::arbitrary::document(),
        picks in picks(),
        t in object_type(),
    ) {
        let mut doc = doc;
        anchor(&mut doc, &picks);
        doc.policy.mode = Mode::Enforce;
        doc.policy.mode_options = crate::model::ModeOptions::default();
        doc.policy.settings.script_control = ControlLevel::Enforce;
        doc.policy.settings.script_control_by_kind.clear();
        doc.policy.settings.dll_control = ControlLevel::Enforce;
        doc.policy.settings.driver_control = ControlLevel::Enforce;
        for set in &mut doc.rule_sets {
            set.mode_override = None;
            for r in &mut set.rules {
                if r.enforcement_override == EnforcementOverride::NeverEnforce {
                    r.enforcement_override = EnforcementOverride::Inherit;
                }
            }
        }
        let policy = doc.validate().unwrap();
        let (enforce, d) = decide_both(&policy, &state_of(&policy), t);
        prop_assert_eq!(d, Some(enforce));
    }
}

#[test]
fn each_mode_reports_the_decisions_the_issue_lists() {
    use crate::mode::events::{EventFidelity, Report, fidelity};
    let report = |d: &Decision| fidelity(Some(d)).report;
    assert_eq!(
        fidelity(None),
        EventFidelity {
            report: Report::None,
            learning_candidate: false
        }
    );

    let blocklist = blocklists(vec![rule(1, hash_a(), deny())], vec![]);
    for mode in [Mode::Enforce, Mode::Monitor, Mode::Audit, Mode::Learning] {
        assert_eq!(
            report(&in_mode(&blocklist, mode)),
            Report::Event,
            "{mode:?}"
        );
    }

    let allowlist = |r: Value| dw_sets(vec![(1, "allowlist", false, false, vec![r])]);
    let summary = allowlist(rule(1, hash_a(), allow()));
    for (mode, r) in [
        (Mode::Enforce, Report::Summary),
        (Mode::Monitor, Report::Summary),
        (Mode::Audit, Report::Event),
        (Mode::Learning, Report::Event),
    ] {
        assert_eq!(report(&in_mode(&summary, mode)), r, "{mode:?}");
    }
    let loud = allowlist(with(
        rule(1, hash_a(), allow()),
        "effects",
        json!({"log": "always"}),
    ));
    assert_eq!(
        (
            report(&in_mode(&loud, Mode::Enforce)),
            report(&in_mode(&loud, Mode::Monitor))
        ),
        (Report::Event, Report::Summary)
    );
    let quiet = allowlist(with(
        rule(1, hash_a(), allow()),
        "effects",
        json!({"log": "never"}),
    ));
    assert_eq!(
        (
            report(&in_mode(&quiet, Mode::Enforce)),
            report(&in_mode(&quiet, Mode::Monitor)),
            report(&in_mode(&quiet, Mode::Audit))
        ),
        (Report::None, Report::None, Report::Event)
    );

    let unknown = blocklists(vec![rule(1, hash_b(), deny())], vec![]);
    for mode in [Mode::Enforce, Mode::Monitor, Mode::Audit, Mode::Learning] {
        assert_eq!(
            fidelity(Some(&in_mode(&unknown, mode))).learning_candidate,
            mode == Mode::Learning,
            "{mode:?}"
        );
    }

    let mut doc = document("deny_wins", json!({}), vec![]);
    doc.policy.unknown =
        serde_json::from_value(json!({"default": "prompt", "effects": {"log": "sampled"}}))
            .unwrap();
    let prompt = validated(doc);
    let mut ctx = EvaluationContext::new();
    ctx.session.session_type = Some(crate::context::SessionType::Console);
    let prompted = |mode: Mode| {
        decide_in_ctx(
            &prompt,
            &DeviceState {
                mode,
                ..state_of(&prompt)
            },
            &ctx,
            ObjectType::Executable,
        )
        .unwrap()
    };
    let pending = prompted(Mode::Enforce);
    assert_eq!(
        (pending.outcome(), report(&pending)),
        (Outcome::PendingUser, Report::Sampled)
    );
    for mode in RELAXED {
        assert_eq!(report(&prompted(mode)), Report::Event, "{mode:?}");
    }

    let d = in_sess(&blocklist, SessionKind::Audit);
    assert_eq!(
        (d.outcome(), report(&d)),
        (Outcome::AllowedOverride, Report::Event)
    );
}
