//! Tests of effective-mode resolution and protection status (#36).

use super::*;
use crate::model::{PolicyDocument, PolicySettings};

const MODES: [Mode; 5] = [
    Mode::Disabled,
    Mode::Monitor,
    Mode::Audit,
    Mode::Learning,
    Mode::Enforce,
];
const ENABLED: [Mode; 4] = [Mode::Monitor, Mode::Audit, Mode::Learning, Mode::Enforce];
const OPT_MODES: [Option<Mode>; 5] = [
    None,
    Some(Mode::Monitor),
    Some(Mode::Audit),
    Some(Mode::Learning),
    Some(Mode::Enforce),
];
const LEVELS: [ControlLevel; 3] = [
    ControlLevel::Off,
    ControlLevel::Audit,
    ControlLevel::Enforce,
];
const OVERRIDES: [EnforcementOverride; 3] = [
    EnforcementOverride::Inherit,
    EnforcementOverride::AlwaysEnforce,
    EnforcementOverride::NeverEnforce,
];
const SESSIONS: [Option<SessionKind>; 3] = [
    None,
    Some(SessionKind::Audit),
    Some(SessionKind::FullBypass),
];
const T: ObjectType = ObjectType::Script(ScriptKind::Powershell);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decider {
    None,
    Ordinary,
    Mandatory,
}

fn document() -> PolicyDocument {
    PolicyDocument::from_json(&serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Modes", "revision": 1, "mode": "enforce"},
        "rule_sets": [{
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60", "name": "Blocklist", "kind": "blocklist",
            "rules": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61", "name": "Rule",
                "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
                "action": {"type": "deny"},
            }],
        }],
    }).to_string()).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn spec(
    device: Mode,
    disc: bool,
    offline: Option<Mode>,
    by_type: Option<Mode>,
    level: ControlLevel,
    decider: Decider,
    set_mode: Option<Mode>,
    enf: EnforcementOverride,
    sess: Option<SessionKind>,
    lockdown: bool,
) -> (Mode, bool) {
    let rank = |m| match m {
        Mode::Disabled => 0,
        Mode::Monitor => 1,
        Mode::Audit | Mode::Learning => 2,
        Mode::Enforce => 3,
    };
    let at_most = |a, cap| if rank(a) > rank(cap) { cap } else { a };
    if lockdown {
        return (Mode::Enforce, false);
    }
    if device == Mode::Disabled {
        return (Mode::Disabled, false);
    }
    if decider == Decider::Mandatory {
        return (Mode::Enforce, false);
    }
    let base = by_type.unwrap_or(device);
    let mut mode = match (disc, offline) {
        (true, Some(o)) if rank(o) > rank(base) => o,
        _ => base,
    };
    mode = match level {
        ControlLevel::Enforce => mode,
        ControlLevel::Audit => at_most(mode, Mode::Audit),
        ControlLevel::Off => at_most(mode, Mode::Monitor),
    };
    let (set_mode, enf) = if decider == Decider::None {
        (None, EnforcementOverride::Inherit)
    } else {
        (set_mode, enf)
    };
    if let Some(m) = set_mode {
        mode = m;
    }
    match enf {
        EnforcementOverride::AlwaysEnforce => mode = Mode::Enforce,
        EnforcementOverride::NeverEnforce => mode = at_most(mode, Mode::Audit),
        EnforcementOverride::Inherit => {}
    }
    match sess {
        None => (mode, false),
        Some(SessionKind::Audit) if enf == EnforcementOverride::AlwaysEnforce => (mode, false),
        Some(_) => (at_most(mode, Mode::Audit), mode == Mode::Enforce),
    }
}

fn check_invariants(
    got: EffectiveMode,
    device: Mode,
    decider: Decider,
    enf: EnforcementOverride,
    sess: Option<SessionKind>,
    lockdown: bool,
) {
    if lockdown {
        assert_eq!(got.mode, Mode::Enforce);
        return;
    }
    if device == Mode::Disabled {
        assert_eq!(got.mode, Mode::Disabled);
        return;
    }
    assert_ne!(got.mode, Mode::Disabled);
    if decider == Decider::Mandatory {
        assert_eq!(got.mode, Mode::Enforce);
    }
    if decider == Decider::Ordinary
        && enf == EnforcementOverride::AlwaysEnforce
        && sess != Some(SessionKind::FullBypass)
    {
        assert_eq!(got.mode, Mode::Enforce);
    }
    if decider == Decider::Ordinary && enf == EnforcementOverride::NeverEnforce {
        assert_ne!(got.mode, Mode::Enforce);
    }
    if got.by_session {
        assert!(sess.is_some() && got.mode != Mode::Enforce);
    }
}

#[test]
fn every_combination_matches_the_spec() {
    let base = document();
    let mut cases = 0u32;
    for device in MODES {
        for disc in [false, true] {
            for offline in OPT_MODES {
                for by_type in OPT_MODES {
                    for level in LEVELS {
                        let mut doc = base.clone();
                        doc.policy.mode_options.mode_disconnected = offline;
                        if let Some(m) = by_type {
                            doc.policy.mode_options.mode_by_type.insert(T, m);
                        }
                        doc.policy.settings = PolicySettings {
                            script_control: level,
                            ..PolicySettings::default()
                        };
                        for decider in [Decider::None, Decider::Ordinary, Decider::Mandatory] {
                            for set_mode in OPT_MODES {
                                for enf in OVERRIDES {
                                    let mut doc = doc.clone();
                                    let s = &mut doc.rule_sets[0];
                                    s.mandatory = decider == Decider::Mandatory;
                                    s.mode_override = set_mode;
                                    s.rules[0].enforcement_override = enf;
                                    let s = &doc.rule_sets[0];
                                    let rule = (decider != Decider::None).then(|| (s, &s.rules[0]));
                                    for session in SESSIONS {
                                        for lockdown in [false, true] {
                                            let state = DeviceState {
                                                mode: device,
                                                connectivity: if disc {
                                                    Connectivity::Disconnected
                                                } else {
                                                    Connectivity::Connected
                                                },
                                                session,
                                                lockdown,
                                            };
                                            let got = resolve(&doc.policy, T, rule, &state);
                                            assert_eq!(
                                                (got.mode, got.by_session),
                                                spec(
                                                    device, disc, offline, by_type, level, decider,
                                                    set_mode, enf, session, lockdown
                                                )
                                            );
                                            check_invariants(
                                                got, device, decider, enf, session, lockdown,
                                            );
                                            cases += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 5 * 2 * 5 * 5 * 3 * 3 * 5 * 3 * 3 * 2);
}

#[test]
fn monotonicity_lockdown_controls_connectivity_and_status() {
    let doc = document();
    let set = &doc.rule_sets[0];
    for device in ENABLED {
        for offline in ENABLED {
            let mut p = doc.policy.clone();
            p.mode_options.mode_disconnected = Some(offline);
            let st = |connectivity, session| DeviceState {
                mode: device,
                connectivity,
                session,
                lockdown: false,
            };
            for rule in [None, Some((set, &set.rules[0]))] {
                let conn = resolve(&p, T, rule, &st(Connectivity::Connected, None));
                assert!(
                    strictness(resolve(&p, T, rule, &st(Connectivity::Disconnected, None)).mode)
                        >= strictness(conn.mode)
                );
                for sess in [SessionKind::Audit, SessionKind::FullBypass] {
                    assert!(
                        strictness(
                            resolve(&p, T, rule, &st(Connectivity::Connected, Some(sess))).mode
                        ) <= strictness(conn.mode)
                    );
                }
            }
        }
    }

    // Lockdown overrides everything (including Disabled) and clearing restores prior modes.
    let mut doc = document();
    doc.policy.mode = Mode::Audit;
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::Library, Mode::Monitor);
    let mut st = DeviceState {
        session: Some(SessionKind::Audit),
        ..DeviceState::of(&doc.policy)
    };
    let before: Vec<_> = ObjectType::ALL
        .into_iter()
        .map(|t| object_mode(&doc.policy, &st, t))
        .collect();
    st.lockdown = true;
    for t in ObjectType::ALL {
        assert_eq!(
            (
                object_mode(&doc.policy, &st, t),
                resolve(&doc.policy, t, None, &st).mode
            ),
            (Mode::Enforce, Mode::Enforce)
        );
    }
    assert_eq!(
        ProtectionStatus::of(&doc.policy, &st),
        ProtectionStatus::Lockdown
    );
    st.lockdown = false;
    assert_eq!(
        ObjectType::ALL
            .into_iter()
            .map(|t| object_mode(&doc.policy, &st, t))
            .collect::<Vec<_>>(),
        before
    );
    assert_eq!(
        ProtectionStatus::of(&doc.policy, &st),
        ProtectionStatus::OverrideActive
    );
    let dis = DeviceState {
        mode: Mode::Disabled,
        lockdown: true,
        ..DeviceState::of(&doc.policy)
    };
    assert_eq!(
        (
            device_mode(&doc.policy, &dis),
            device_mode(
                &doc.policy,
                &DeviceState {
                    lockdown: false,
                    ..dis
                }
            )
        ),
        (Mode::Enforce, Mode::Disabled)
    );

    // Control levels and connectivity timeout.
    let mut doc = document();
    doc.policy.settings.script_control = ControlLevel::Audit;
    doc.policy
        .settings
        .script_control_by_kind
        .insert(ScriptKind::Batch, ControlLevel::Off);
    doc.policy.settings.dll_control = ControlLevel::Off;
    doc.policy.settings.driver_control = ControlLevel::Audit;
    let p = &doc.policy;
    for (ty, want) in [
        (T, ControlLevel::Audit),
        (ObjectType::Script(ScriptKind::Batch), ControlLevel::Off),
        (ObjectType::Library, ControlLevel::Off),
        (ObjectType::Driver, ControlLevel::Audit),
        (ObjectType::Executable, ControlLevel::Enforce),
    ] {
        assert_eq!(control_level(p, ty), want);
    }
    let s = DeviceState::of(p);
    assert_eq!(
        (
            object_mode(p, &s, ObjectType::Library),
            object_mode(p, &s, ObjectType::Driver)
        ),
        (Mode::Monitor, Mode::Audit)
    );
    let after = p
        .mode_options
        .disconnected_after(p.settings.poll_interval_secs);
    assert_eq!(
        (
            after,
            Connectivity::since_check_in(2_699, after),
            Connectivity::since_check_in(2_700, after)
        ),
        (2_700, Connectivity::Connected, Connectivity::Disconnected)
    );
    let mut opts = p.mode_options.clone();
    opts.disconnected_after_secs = Some(600);
    assert_eq!(opts.disconnected_after(900), 600);

    // ProtectionStatus and Essential Eight types.
    let status = |d: &PolicyDocument| ProtectionStatus::of(&d.policy, &DeviceState::of(&d.policy));
    let mut doc = document();
    assert_eq!(status(&doc), ProtectionStatus::ProtectedEnforce);
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::PackagedApp, Mode::Audit);
    assert_eq!(status(&doc), ProtectionStatus::ProtectedEnforce);
    doc.policy.mode_options.mode_by_type.insert(T, Mode::Audit);
    assert_eq!(status(&doc), ProtectionStatus::ProtectedPartial);
    doc.policy.mode_options.mode_by_type.clear();
    doc.policy.settings.dll_control = ControlLevel::Off;
    assert_eq!(status(&doc), ProtectionStatus::ProtectedPartial);

    let mut doc = document();
    doc.policy.mode = Mode::Audit;
    for t in essential_eight_types() {
        doc.policy
            .mode_options
            .mode_by_type
            .insert(t, Mode::Enforce);
    }
    assert_eq!(status(&doc), ProtectionStatus::ProtectedEnforce);
    for (mode, want) in [
        (Mode::Audit, ProtectionStatus::Audit),
        (Mode::Learning, ProtectionStatus::Learning),
        (Mode::Monitor, ProtectionStatus::Monitor),
        (Mode::Disabled, ProtectionStatus::Disabled),
    ] {
        let mut d = document();
        d.policy.mode = mode;
        assert_eq!(status(&d), want);
    }
    let mut doc = document();
    doc.policy.mode = Mode::Audit;
    doc.policy.mode_options.mode_disconnected = Some(Mode::Enforce);
    assert_eq!(
        ProtectionStatus::of(
            &doc.policy,
            &DeviceState {
                connectivity: Connectivity::Disconnected,
                ..DeviceState::of(&doc.policy)
            }
        ),
        ProtectionStatus::ProtectedEnforce
    );
    assert_eq!(
        serde_json::to_value(ProtectionStatus::ProtectedPartial).unwrap(),
        "protected_partial"
    );
    let e8 = essential_eight_types();
    assert!(
        e8.contains(&ObjectType::Executable)
            && e8.contains(&ObjectType::Driver)
            && e8.contains(&ObjectType::Script(ScriptKind::Other))
    );
    assert!(
        !e8.contains(&ObjectType::PackagedApp)
            && !e8.contains(&ObjectType::Command)
            && !e8.contains(&ObjectType::ComObject)
    );
}
