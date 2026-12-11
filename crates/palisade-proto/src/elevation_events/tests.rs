#![allow(clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use super::*;

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef-tenant-key";
const HASH: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";

fn process(path: &str) -> ProcessInfo {
    ProcessInfo {
        pid: Some(4242),
        create_time: Some("2026-12-01T10:00:00Z".to_owned()),
        path: path.to_owned(),
        sha256: Some(HASH.to_owned()),
        signer: Some("Example Tools Pty Ltd".to_owned()),
        product: Some("Example Editor".to_owned()),
        version: Some("1.2.3".to_owned()),
        original_filename: Some("editor.exe".to_owned()),
        cmdline_redacted: Some("editor.exe --open [REDACTED]".to_owned()),
    }
}

fn decision(outcome: DecisionOutcome, elevation_id: &str) -> ElevationEvent {
    let mut ev = ElevationEvent::new(EventKind::Decision, "2026-12-01T10:00:00Z", "dev-1");
    ev.outcome = Some(outcome);
    if outcome == DecisionOutcome::DeElevated {
        ev.de_elevation = Some(DeElevationMode::DropAdmin);
    }
    ev.device.hostname = Some("WS-0001".to_owned());
    ev.user = UserInfo {
        sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
        name: Some("alice".to_owned()),
        upn: Some("alice@example.test".to_owned()),
        is_admin: Some(false),
    };
    ev.session = SessionInfo {
        id: Some("2".to_owned()),
        session_type: Some("rdp".to_owned()),
        client_host: Some("JUMP-01".to_owned()),
        client_ip: Some("10.0.0.5".to_owned()),
    };
    ev.process = Some(process(r"C:\Program Files\Example\editor.exe"));
    ev.parent = vec![process(r"C:\Windows\explorer.exe")];
    ev.target_type = Some(TargetType::Process);
    ev.launch_source = Some(LaunchSource::Direct);
    ev.rule = Some(RuleRef {
        id: "rule-1".to_owned(),
        name: Some("Editor".to_owned()),
        policy_id: Some("pol-1".to_owned()),
        policy_version: Some(7),
    });
    ev.token_profile = Some(TokenProfileRef {
        id: "tp-1".to_owned(),
        hash: None,
    });
    ev.authoriser_sid = Some("S-1-5-21-1-2-3-500".to_owned());
    ev.children_policy = Some(ChildrenPolicy::Inherit);
    ev.elevation_id = Some(elevation_id.to_owned());
    ev.justification = Some("Install the approved plug-in".to_owned());
    ev
}

#[test]
fn kinds_have_unique_names_and_ids_inside_their_category_range() {
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for &k in EventKind::ALL {
        assert!(names.insert(k.as_str()), "duplicate name {}", k.as_str());
        assert!(
            k.as_str().starts_with("elevation.") || k.as_str().starts_with("privilege."),
            "{} is outside the elevation/privilege namespaces",
            k.as_str()
        );
        assert_eq!(EventKind::parse(k.as_str()), Some(k));
        assert!(
            k.category().id_range().contains(&k.base_event_id()),
            "{} id {} outside its block",
            k.as_str(),
            k.base_event_id()
        );
        if k != EventKind::Decision {
            assert!(
                ids.insert(k.base_event_id()),
                "duplicate id for {}",
                k.as_str()
            );
        }
    }
    for &o in DecisionOutcome::ALL {
        let id = event_log_id(EventKind::Decision, Some(o));
        assert!(EventCategory::Decision.id_range().contains(&id));
        assert!(ids.insert(id), "outcome {} collides", o.as_str());
        assert_eq!(DecisionOutcome::parse(o.as_str()), Some(o));
    }
    assert_eq!(EventKind::parse("elevation.unknown"), None);
}

#[test]
fn ids_are_stable() {
    // These numbers are published in the event log manifest; changing one
    // breaks collectors.
    assert_eq!(
        event_log_id(EventKind::Decision, Some(DecisionOutcome::Elevated)),
        3000
    );
    assert_eq!(
        event_log_id(EventKind::Decision, Some(DecisionOutcome::Blocked)),
        3006
    );
    assert_eq!(EventKind::Prompt.base_event_id(), 3100);
    assert_eq!(EventKind::GrantCreated.base_event_id(), 3200);
    assert_eq!(EventKind::SessionAdminStarted.base_event_id(), 3220);
    assert_eq!(EventKind::ServiceStartHandled.base_event_id(), 3300);
    assert_eq!(EventKind::GroupMembershipChanged.base_event_id(), 3400);
    assert_eq!(EventKind::ProcessAdminToken.base_event_id(), 3500);
    assert_eq!(EventKind::ConfigLoaded.base_event_id(), 3900);
    assert_eq!(EVENT_LOG_CHANNEL, "Palisade/Elevation");
}

#[test]
fn issue_taxonomy_is_complete() {
    for name in [
        "elevation.decision",
        "elevation.prompt",
        "elevation.risk_check",
        "elevation.grant.created",
        "elevation.grant.approved",
        "elevation.grant.armed",
        "elevation.grant.used",
        "elevation.grant.expired",
        "elevation.grant.revoked",
        "elevation.grant.self_approved",
        "elevation.grant.auto_approved",
        "elevation.challenge.issued",
        "elevation.challenge.succeeded",
        "elevation.challenge.failed",
        "elevation.challenge.locked_out",
        "elevation.challenge.generated",
        "elevation.child.inherited",
        "elevation.child.reevaluated",
        "elevation.child.blocked",
        "elevation.session_admin.started",
        "elevation.session_admin.extended",
        "elevation.session_admin.ended",
        "elevation.session_admin.revoked",
        "elevation.session_admin.cleanup_failed",
        "privilege.process_admin_token",
        "privilege.uac_prompt",
        "privilege.monitor.activity",
        "privilege.group_membership_changed",
        "privilege.group_change_reverted",
        "privilege.admin_removed",
        "privilege.admin_restored",
        "elevation.config.loaded",
        "elevation.config.load_warning",
        "elevation.config.load_error",
        "elevation.user_logon",
    ] {
        assert!(EventKind::parse(name).is_some(), "missing kind {name}");
    }
    for verb in ["start", "stop", "pause", "configure"] {
        for result in ["handled", "blocked", "run_as_authoriser", "cancelled"] {
            let name = format!("elevation.service_control.{verb}.{result}");
            assert!(EventKind::parse(&name).is_some(), "missing kind {name}");
        }
    }
    let outcomes: Vec<_> = DecisionOutcome::ALL.iter().map(|o| o.as_str()).collect();
    for o in [
        "elevated",
        "elevated_on_demand",
        "custom_token",
        "de_elevated",
        "passive",
        "requires_elevation_detected",
        "blocked",
        "cancelled_by_user",
        "timeout",
        "run_as_authoriser",
        "challenge_failed_lockout",
        "broker_error",
    ] {
        assert!(outcomes.contains(&o), "missing outcome {o}");
    }
}

#[test]
fn every_decision_outcome_conforms_with_mandatory_fields() {
    for &o in DecisionOutcome::ALL {
        let ev = decision(o, "elev-1");
        assert_eq!(validate(&ev), Ok(()), "outcome {}", o.as_str());
    }
}

#[test]
fn conformance_reports_each_missing_terminal_field() {
    let mut ev = decision(DecisionOutcome::Elevated, "elev-1");
    ev.user.sid = None;
    ev.session.id = None;
    ev.rule = None;
    ev.elevation_id = None;
    ev.target_type = None;
    ev.launch_source = None;
    if let Some(p) = &mut ev.process {
        p.sha256 = None;
    }
    let errs = validate(&ev).unwrap_err();
    let fields: BTreeSet<_> = errs
        .iter()
        .filter_map(|e| match e {
            ConformanceError::MissingField { field, .. } => Some(*field),
            _ => None,
        })
        .collect();
    for f in [
        "user.sid",
        "session.id",
        "rule.id",
        "elevation_id",
        "target_type",
        "launch_source",
        "process.sha256",
    ] {
        assert!(fields.contains(f), "{f} not reported: {errs:?}");
    }
    assert!(
        errs[0]
            .to_string()
            .starts_with("elevation.decision: missing")
    );
}

#[test]
fn conformance_rejects_invalid_values() {
    let mut ev = decision(DecisionOutcome::Blocked, "e");
    ev.ts = "2026-12-01 10:00:00".to_owned();
    ev.parent = vec![process("a"), process("b"), process("c"), process("d")];
    ev.de_elevation = Some(DeElevationMode::EnforceDefault);
    let errs = validate(&ev).unwrap_err();
    assert_eq!(
        errs.iter()
            .filter(|e| matches!(e, ConformanceError::InvalidField { .. }))
            .count(),
        3,
        "{errs:?}"
    );

    let mut sa = ElevationEvent::new(EventKind::SessionAdminStarted, "2026-12-01T10:00:00Z", "d");
    assert!(!sa.e8_compliant, "session admin defaults to non-compliant");
    sa.user.sid = Some("S-1-5-21-9".to_owned());
    sa.session.id = Some("1".to_owned());
    sa.grant_id = Some("g".to_owned());
    assert_eq!(validate(&sa), Ok(()));
    sa.e8_compliant = true;
    assert!(validate(&sa).is_err());

    let mut d = decision(DecisionOutcome::DeElevated, "e");
    d.de_elevation = None;
    assert!(validate(&d).is_err());
}

#[test]
fn group_events_are_terminal_and_need_the_change() {
    let mut ev = ElevationEvent::new(
        EventKind::GroupMembershipChanged,
        "2026-12-01T10:00:00Z",
        "d",
    );
    assert!(ev.kind.is_terminal());
    ev.user.sid = Some("S-1-5-18".to_owned());
    assert!(validate(&ev).is_err());
    ev.group = Some(GroupChange {
        group_sid: ADMINISTRATORS_GROUP_SID.to_owned(),
        group_name: Some("Administrators".to_owned()),
        member_sid: "S-1-5-21-1-2-3-1001".to_owned(),
        member_name: Some("alice".to_owned()),
        member_present: true,
    });
    assert_eq!(validate(&ev), Ok(()));
}

#[test]
fn exactly_one_terminal_event_per_elevation() {
    let mut prompt = ElevationEvent::new(EventKind::Prompt, "2026-12-01T10:00:00Z", "d");
    prompt.elevation_id = Some("a".to_owned());
    let a = decision(DecisionOutcome::Elevated, "a");
    let b1 = decision(DecisionOutcome::Blocked, "b");
    let b2 = decision(DecisionOutcome::Blocked, "b");
    let mut orphan = ElevationEvent::new(EventKind::ChallengeIssued, "2026-12-01T10:00:00Z", "d");
    orphan.elevation_id = Some("c".to_owned());

    assert_eq!(check_single_terminal([&prompt, &a]), Ok(()));
    let errs = check_single_terminal([&prompt, &a, &b1, &b2, &orphan]).unwrap_err();
    assert_eq!(
        errs,
        vec![
            ConformanceError::TerminalCount {
                elevation_id: "b".to_owned(),
                count: 2
            },
            ConformanceError::TerminalCount {
                elevation_id: "c".to_owned(),
                count: 0
            },
        ]
    );
}

#[test]
fn child_events_aggregate_per_elevation() {
    let mut agg = ChildAggregator::new(["verbose-rule".to_owned()]);
    let child = |kind, id: &str, path: &str, ts: &str, rule: &str| {
        let mut ev = ElevationEvent::new(kind, ts, "dev-1");
        ev.elevation_id = Some(id.to_owned());
        ev.process = Some(process(path));
        ev.rule = Some(RuleRef {
            id: rule.to_owned(),
            ..RuleRef::default()
        });
        ev
    };
    let parent = decision(DecisionOutcome::Elevated, "e1");
    assert!(agg.offer(parent).is_some(), "non-child events pass through");
    for i in 0..8 {
        let ts = format!("2026-12-01T10:00:0{i}Z");
        assert!(
            agg.offer(child(
                EventKind::ChildInherited,
                "e1",
                &format!("c{i}.exe"),
                &ts,
                "r"
            ))
            .is_none()
        );
    }
    assert!(
        agg.offer(child(
            EventKind::ChildBlocked,
            "e1",
            "x.exe",
            "2026-12-01T09:59:00Z",
            "r"
        ))
        .is_some(),
        "blocked children are always emitted"
    );
    assert!(
        agg.offer(child(
            EventKind::ChildInherited,
            "e2",
            "v.exe",
            "2026-12-01T10:00:00Z",
            "verbose-rule"
        ))
        .is_some(),
        "verbose rules pass every child through"
    );
    let summaries = agg.drain();
    assert_eq!(summaries.len(), 1);
    let s = &summaries[0];
    assert_eq!(s.elevation_id, "e1");
    assert_eq!((s.inherited, s.reevaluated, s.blocked), (8, 0, 1));
    assert_eq!(s.sample_paths.len(), taxonomy::MAX_CHILD_SAMPLES);
    assert_eq!(s.first_ts, "2026-12-01T09:59:00Z");
    assert_eq!(s.last_ts, "2026-12-01T10:00:07Z");
    assert!(agg.drain().is_empty());
}

#[test]
fn json_round_trip_uses_dotted_kind_names() {
    let ev = decision(DecisionOutcome::ElevatedOnDemand, "e1");
    let v = serde_json::to_value(&ev).unwrap();
    assert_eq!(v["kind"], "elevation.decision");
    assert_eq!(v["outcome"], "elevated_on_demand");
    assert_eq!(v["session"]["type"], "rdp");
    assert_eq!(v["mode"], "enforce");
    let back: ElevationEvent = serde_json::from_value(v).unwrap();
    assert_eq!(back, ev);
    assert!(serde_json::from_str::<EventKind>("\"elevation.nope\"").is_err());
}

// ----- pseudonymisation ------------------------------------------------------

#[test]
fn pseudonyms_are_keyed_deterministic_and_tenant_separated() {
    let k1 = PseudonymKey::new("t1", KEY).unwrap();
    let k2 = PseudonymKey::new("t2", KEY).unwrap();
    let a = k1.pseudonym(IdentifierClass::User, "S-1-5-21-1");
    assert_eq!(a, k1.pseudonym(IdentifierClass::User, "s-1-5-21-1 "));
    assert_ne!(a, k2.pseudonym(IdentifierClass::User, "S-1-5-21-1"));
    assert_ne!(a, k1.pseudonym(IdentifierClass::Host, "S-1-5-21-1"));
    assert_ne!(a, k1.pseudonym(IdentifierClass::User, "S-1-5-21-2"));
    assert!(is_pseudonym(&a));
    assert_eq!(a.len(), PSEUDONYM_PREFIX.len() + 32);
    assert!(!is_pseudonym("anon:xyz"));
    assert_eq!(
        k1.pseudonym(IdentifierClass::ClientIp, "::ffff:10.0.0.1"),
        k1.pseudonym(IdentifierClass::ClientIp, "::FFFF:10.0.0.1")
    );
    assert_eq!(
        PseudonymKey::new("t", b"short").unwrap_err(),
        PseudonymKeyError::TooShort
    );
    assert!(!format!("{k1:?}").contains("0123"));
}

#[test]
fn anonymise_strips_identifiers_and_still_conforms() {
    let key = PseudonymKey::new("tenant-a", KEY).unwrap();
    let mut ev = decision(DecisionOutcome::Elevated, "e1");
    ev.mfa = Some(MfaClaims {
        iss: Some("https://idp.example.test".to_owned()),
        sub: Some("alice-sub".to_owned()),
        acr: Some("mfa".to_owned()),
        amr: vec!["otp".to_owned()],
    });
    key.anonymise(&mut ev);
    let text = serde_json::to_string(&ev).unwrap();
    for secret in [
        "alice",
        "WS-0001",
        "10.0.0.5",
        "JUMP-01",
        "S-1-5-21-1-2-3-1001",
        "S-1-5-21-1-2-3-500",
        "plug-in",
    ] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    assert_eq!(ev.audit_level, AuditLevel::Anonymous);
    assert!(is_pseudonym(ev.user.sid.as_deref().unwrap()));
    assert!(is_pseudonym(ev.device.hostname.as_deref().unwrap()));
    assert!(is_pseudonym(ev.session.client_ip.as_deref().unwrap()));
    assert_eq!(validate(&ev), Ok(()));

    let once = ev.clone();
    key.anonymise(&mut ev);
    assert_eq!(ev, once, "anonymise is idempotent");
}

#[test]
fn anonymous_counts_match_identified_counts() {
    let key = PseudonymKey::new("tenant-a", KEY).unwrap();
    let users = [
        "S-1-5-21-1",
        "S-1-5-21-2",
        "S-1-5-21-1",
        "S-1-5-21-3",
        "S-1-5-21-1",
    ];
    let mut plain: BTreeMap<String, usize> = BTreeMap::new();
    let mut anon: BTreeMap<String, usize> = BTreeMap::new();
    for (i, u) in users.iter().enumerate() {
        let mut ev = decision(DecisionOutcome::Elevated, &format!("e{i}"));
        ev.user.sid = Some((*u).to_owned());
        *plain.entry(ev.user_key().unwrap().to_owned()).or_default() += 1;
        ev.audit_level = AuditLevel::Anonymous;
        key.apply(&mut ev);
        *anon.entry(ev.user_key().unwrap().to_owned()).or_default() += 1;
    }
    let mut a: Vec<_> = plain.values().copied().collect();
    let mut b: Vec<_> = anon.values().copied().collect();
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b);
    assert!(anon.keys().all(|k| is_pseudonym(k)));
}

#[test]
fn anonymous_event_with_raw_identifier_fails_conformance() {
    let mut ev = decision(DecisionOutcome::Elevated, "e1");
    ev.audit_level = AuditLevel::Anonymous;
    ev.user.name = None;
    ev.user.upn = None;
    ev.justification = None;
    let errs = validate(&ev).unwrap_err();
    assert!(errs.iter().any(|e| matches!(
        e,
        ConformanceError::InvalidField {
            field: "user.sid",
            ..
        }
    )));
}

#[test]
fn anonymise_pseudonymises_group_members() {
    let key = PseudonymKey::new("tenant-a", KEY).unwrap();
    let mut ev = ElevationEvent::new(EventKind::AdminRemoved, "2026-12-01T10:00:00Z", "d");
    ev.user.name = Some("bob".to_owned());
    ev.group = Some(GroupChange {
        group_sid: ADMINISTRATORS_GROUP_SID.to_owned(),
        group_name: None,
        member_sid: "S-1-5-21-7".to_owned(),
        member_name: Some("bob".to_owned()),
        member_present: false,
    });
    key.anonymise(&mut ev);
    let g = ev.group.as_ref().unwrap();
    assert!(is_pseudonym(&g.member_sid));
    assert!(g.member_name.is_none());
    // A user name without a SID is still turned into a stable per-user key.
    assert_eq!(
        ev.user.sid.as_deref(),
        Some(key.pseudonym(IdentifierClass::User, "bob").as_str())
    );
    assert_eq!(validate(&ev), Ok(()));
}
