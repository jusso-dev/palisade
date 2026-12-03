#![allow(clippy::indexing_slicing)]

use std::str::FromStr;

use proptest::prelude::*;

use super::record::{Record, RecordCopies, RecordError, RecordKey};
use super::select::{self, Activation, CacheFile, Finding, Load, PendingOutcome, Startup};
use super::stale::{self, StaleAfter};
use super::*;
use crate::events::{EventType, Timestamp};

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70 | (n & 0x0f);
    b[8] = 0x80 | (n & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

fn target() -> Target {
    Target {
        tenant: TenantId(uuid(1)),
        scope: Scope::Group(uuid(2)),
    }
}
fn other_target() -> Target {
    Target {
        tenant: TenantId(uuid(1)),
        scope: Scope::Device(HostId(uuid(3))),
    }
}
fn meta(version: u64) -> BundleMeta {
    BundleMeta {
        target: target(),
        version,
        sha256: content_hash(&version.to_be_bytes()),
    }
}
fn good(version: u64) -> Examined {
    Examined::Parsed {
        meta: meta(version),
        signature_valid: true,
        agent_supported: true,
        schema_supported: true,
    }
}
fn unsigned(version: u64) -> Examined {
    Examined::Parsed {
        meta: meta(version),
        signature_valid: false,
        agent_supported: true,
        schema_supported: true,
    }
}

fn with(version: u64, f: impl FnOnce(&mut BundleMeta, &mut [bool; 3])) -> Examined {
    let (mut m, mut flags) = (meta(version), [true; 3]);
    f(&mut m, &mut flags);
    Examined::Parsed {
        meta: m,
        signature_valid: flags[0],
        agent_supported: flags[1],
        schema_supported: flags[2],
    }
}

fn key() -> RecordKey {
    RecordKey::from_bytes(&[7u8; 32])
}
fn rec(floor: u64, fallback: Option<u64>) -> Record {
    Record::new(target(), floor, fallback).unwrap()
}
fn copies(records: &[Option<Record>]) -> RecordCopies {
    let sealed: Vec<Option<Vec<u8>>> = records.iter().map(|r| r.map(|r| r.seal(&key()))).collect();
    let refs: Vec<Option<&[u8]>> = sealed.iter().map(Option::as_deref).collect();
    RecordCopies::read(&refs, &key(), target())
}
fn both(floor: u64, fallback: Option<u64>) -> RecordCopies {
    copies(&[Some(rec(floor, fallback)), Some(rec(floor, fallback))])
}
fn start(
    record: &RecordCopies,
    active: Option<Examined>,
    previous: Option<Examined>,
) -> select::Selection {
    select::startup(&Startup {
        target: target(),
        record,
        active,
        previous,
        mode: EffectiveMode::ENFORCE,
    })
}
fn events(s: &select::Selection) -> Vec<EventType> {
    s.findings.iter().map(|f| f.event_type()).collect()
}
fn activation(outcome: PendingOutcome) -> Activation {
    match outcome {
        PendingOutcome::Activate(a) => *a,
        PendingOutcome::AlreadyCurrent => panic!("not an activation"),
    }
}
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// MAC and record
// ---------------------------------------------------------------------------

#[test]
fn hmac_sha256_matches_rfc_4231() {
    let tag = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"Jefe"),
        b"what do ya want for nothing?",
    );
    assert_eq!(
        tag.as_ref(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    let k = [0x0bu8; 32];
    let mac = crate::pki::crypto::MacKey::new(&k);
    let direct = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &k), b"x");
    assert_eq!(mac.tag(b"x").as_slice(), direct.as_ref());
    assert!(mac.verify(b"x", &mac.tag(b"x")) && !mac.verify(b"y", &mac.tag(b"x")));
}

#[test]
fn a_sealed_record_has_a_fixed_layout() {
    let r = rec(9, Some(8));
    let sealed = r.seal(&key());
    assert_eq!(
        (sealed.len(), sealed[0], sealed[17], sealed[42]),
        (
            record::SEALED_LEN_WITH_FALLBACK,
            record::FORMAT_VERSION,
            1,
            1
        )
    );
    assert_eq!(
        (&sealed[1..17], &sealed[34..42], &sealed[43..51]),
        (
            target().tenant.0.as_bytes().as_slice(),
            9u64.to_be_bytes().as_slice(),
            8u64.to_be_bytes().as_slice()
        )
    );
    assert_eq!(rec(9, None).seal(&key()).len(), record::SEALED_LEN);
    assert_eq!(Record::unseal(&sealed, &key(), target()), Ok(r));
    assert_eq!(sealed, r.seal(&key()));
    assert_eq!(format!("{:?}", key()), "RecordKey(..)");
}

#[test]
fn records_keep_the_fallback_below_the_floor() {
    for (floor, fb) in [(5, Some(5)), (5, Some(0)), (0, Some(0))] {
        assert_eq!(
            Record::new(target(), floor, fb),
            Err(RecordError::InvalidFallback)
        );
    }
    assert!(Record::new(target(), 5, Some(4)).is_ok());
}

#[test]
fn a_record_copy_is_refused_unless_it_verifies_for_this_target() {
    let sealed = rec(9, Some(8)).seal(&key());
    assert_eq!(
        Record::unseal(&sealed, &RecordKey::from_bytes(&[8u8; 32]), target()),
        Err(RecordError::BadTag)
    );
    assert_eq!(
        Record::unseal(&sealed, &key(), other_target()),
        Err(RecordError::WrongTarget)
    );
    for len in 0..sealed.len() {
        assert!(Record::unseal(&sealed[..len], &key(), target()).is_err());
    }
    let mut long = sealed.clone();
    long.push(0);
    assert!(Record::unseal(&long, &key(), target()).is_err());
    let body = [&[2u8][..], &[0u8; 42]].concat();
    let forged = [
        body.clone(),
        crate::pki::crypto::MacKey::new(&[7u8; 32])
            .tag(&body)
            .to_vec(),
    ]
    .concat();
    assert!(Record::unseal(&forged, &key(), target()).is_err());
}

proptest! {
    #[test]
    fn a_tampered_record_copy_is_never_trusted(
        floor in 1u64..,
        fallback in proptest::option::of(any::<u64>()),
        bit in 0usize..(record::SEALED_LEN_WITH_FALLBACK * 8),
    ) {
        let r = Record::new(target(), floor, fallback.map(|f| f % floor).filter(|f| *f > 0)).unwrap();
        let mut sealed = r.seal(&key());
        let bit = bit % (sealed.len() * 8);
        sealed[bit / 8] ^= 1 << (bit % 8);
        prop_assert!(Record::unseal(&sealed, &key(), target()).is_err());
    }

    #[test]
    fn unsealing_random_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
        let _ = Record::unseal(&bytes, &key(), target());
    }
}

#[test]
fn copies_combine_to_the_highest_floor_and_an_agreed_fallback() {
    let c = copies(&[Some(rec(5, Some(4))), Some(rec(7, Some(6)))]);
    assert_eq!((c.floor(), c.fallback(), c.disagree()), (7, None, true));
    let c = both(5, Some(4));
    assert_eq!((c.floor(), c.fallback(), c.disagree()), (5, Some(4), false));
    assert_eq!(copies(&[None, None]).record(), Record::empty(target()));
}

#[test]
fn only_the_disagreements_of_an_interrupted_activation_are_benign() {
    assert!(copies(&[Some(rec(5, Some(4))), Some(rec(5, None))]).interrupted_activation(Some(5)));
    let step5 = copies(&[Some(rec(6, Some(5))), Some(rec(5, None))]);
    assert!(
        step5.interrupted_activation(Some(6))
            && !step5.interrupted_activation(Some(5))
            && !step5.interrupted_activation(None)
    );
    for bad in [
        copies(&[Some(rec(6, None)), Some(rec(5, Some(4)))]),
        copies(&[Some(rec(9, Some(8))), Some(rec(5, None))]),
        copies(&[Some(rec(6, Some(5))), None]),
        copies(&[
            Some(rec(6, Some(5))),
            Some(rec(5, None)),
            Some(rec(4, None)),
        ]),
    ] {
        assert!(!bad.interrupted_activation(Some(bad.floor())), "{bad:?}");
    }
}

// ---------------------------------------------------------------------------
// Check order & signature mode
// ---------------------------------------------------------------------------

#[test]
fn each_rejection_raises_exactly_one_event() {
    use EventType as E;
    for (r, e) in [
        (Rejection::Unreadable, E::PolicySignatureInvalid),
        (Rejection::SignatureInvalid, E::PolicySignatureInvalid),
        (Rejection::TargetMismatch, E::PolicyTargetMismatch),
        (Rejection::Rollback, E::PolicyRollbackRejected),
        (Rejection::VersionReused, E::PolicyRollbackRejected),
        (Rejection::AgentTooOld, E::PolicySchemaUnsupported),
        (Rejection::SchemaUnsupported, E::PolicySchemaUnsupported),
    ] {
        assert_eq!(r.event_type(), e, "{r}");
    }
}

#[test]
fn checks_run_in_the_issue_order() {
    let (t, m) = (target(), EffectiveMode::ENFORCE);
    for (ex, want) in [
        (
            with(1, |meta, f| {
                meta.target = other_target();
                *f = [false; 3];
            }),
            Rejection::SignatureInvalid,
        ),
        (
            with(0, |meta, f| {
                meta.target = other_target();
                f[1] = false;
                f[2] = false;
            }),
            Rejection::TargetMismatch,
        ),
        (with(0, |_, f| f[1] = false), Rejection::Rollback),
        (
            with(1, |_, f| *f = [true, false, false]),
            Rejection::AgentTooOld,
        ),
        (with(1, |_, f| f[2] = false), Rejection::SchemaUnsupported),
        (Examined::Unreadable, Rejection::Unreadable),
    ] {
        assert_eq!(check(ex, t, m), Err(want));
    }
    assert_eq!(check(good(1), t, m), Ok(Passed::Verified(meta(1))));
}

#[test]
fn relaxed_signature_modes_need_a_dev_build_or_a_group_opt_in() {
    use SignatureMode::{Audit, Enforce, Warn};
    let (closed, dev, group) = (
        ModeGate::default(),
        ModeGate {
            dev_build: true,
            group_opt_in: false,
        },
        ModeGate {
            dev_build: false,
            group_opt_in: true,
        },
    );
    for req in [Audit, Warn, Enforce] {
        assert_eq!(EffectiveMode::resolve(req, closed).mode(), Enforce);
        assert_eq!(EffectiveMode::resolve(req, dev).mode(), req);
        assert_eq!(EffectiveMode::resolve(req, group).mode(), req);
    }
    assert_eq!(
        (SignatureMode::default(), EffectiveMode::default()),
        (Enforce, EffectiveMode::ENFORCE)
    );
    let (audit, warn) = (
        EffectiveMode::resolve(Audit, dev),
        EffectiveMode::resolve(Warn, dev),
    );
    assert!(
        audit.tolerates_invalid_signature() && audit.console_banner() && !audit.tray_notification()
    );
    assert!(warn.tolerates_invalid_signature() && warn.tray_notification());
    assert!(
        !EffectiveMode::ENFORCE.tolerates_invalid_signature()
            && !EffectiveMode::ENFORCE.console_banner()
    );
    assert_eq!(
        check(unsigned(3), target(), audit),
        Ok(Passed::Unsigned(meta(3)))
    );
    assert_eq!(
        check(Examined::Unreadable, target(), audit),
        Err(Rejection::Unreadable)
    );
    assert_eq!(
        check(
            with(3, |m, f| {
                m.target = other_target();
                f[0] = false;
            }),
            target(),
            audit
        ),
        Err(Rejection::TargetMismatch)
    );
}

// ---------------------------------------------------------------------------
// ADR 0018 / 0012 failure table & startup handling
// ---------------------------------------------------------------------------

#[test]
fn adr_0012_pending_fails_keeps_active() {
    let (r, active, m) = (rec(5, Some(4)), Some(meta(5)), EffectiveMode::ENFORCE);
    for (ex, reason) in [
        (Examined::Unreadable, Rejection::Unreadable),
        (unsigned(6), Rejection::SignatureInvalid),
        (
            with(6, |m, _| m.target = other_target()),
            Rejection::TargetMismatch,
        ),
        (good(4), Rejection::Rollback),
        (good(1), Rejection::Rollback),
        (
            with(5, |m, _| m.sha256 = content_hash(b"other")),
            Rejection::VersionReused,
        ),
        (with(6, |_, f| f[1] = false), Rejection::AgentTooOld),
        (with(6, |_, f| f[2] = false), Rejection::SchemaUnsupported),
    ] {
        assert_eq!(
            select::pending(ex, target(), r, active, m),
            Err(reason),
            "{ex:?}"
        );
    }
    assert_eq!(
        select::pending(good(5), target(), r, active, m),
        Ok(PendingOutcome::AlreadyCurrent)
    );
    let a = activation(select::pending(good(6), target(), r, active, m).unwrap());
    assert!(a.signed && a.copy_active_to_previous);
    assert_eq!(
        (a.record_before_rename, a.record_after_rename),
        (rec(5, None), rec(6, Some(5)))
    );
}

#[test]
fn adr_0012_active_fails_loads_the_recorded_previous() {
    let c = both(5, Some(4));
    for bad in [
        Examined::Unreadable,
        unsigned(5),
        with(5, |m, _| m.target = other_target()),
        with(5, |_, f| f[2] = false),
        good(3),
    ] {
        let s = start(&c, Some(bad), Some(good(4)));
        assert_eq!(s.load, Load::Previous(meta(4)), "{bad:?}");
        assert!(events(&s).len() == 2 && events(&s).last() == Some(&EventType::PolicyLkgLoaded));
        assert!(s.rapid_check_in && s.record.floor() == 5 && s.loadable_active().is_none());
    }
    let s = start(&c, None, Some(good(4)));
    assert_eq!(
        (s.load, events(&s)),
        (Load::Previous(meta(4)), vec![EventType::PolicyLkgLoaded])
    );
}

#[test]
fn adr_0012_previous_must_be_the_recorded_fallback() {
    for (record, previous) in [
        (both(11, None), good(9)),
        (both(5, Some(4)), good(3)),
        (
            copies(&[Some(rec(5, Some(4))), Some(rec(5, Some(3)))]),
            good(4),
        ),
    ] {
        let s = start(&record, Some(Examined::Unreadable), Some(previous));
        assert_eq!(s.load, Load::Emergency, "{record:?}");
        assert!(s.findings.contains(&Finding::Rejected {
            file: CacheFile::Previous,
            reason: Rejection::Rollback
        }));
    }
    let audit = EffectiveMode::resolve(
        SignatureMode::Audit,
        ModeGate {
            dev_build: true,
            group_opt_in: false,
        },
    );
    let s = select::startup(&Startup {
        target: target(),
        record: &both(5, Some(4)),
        active: Some(Examined::Unreadable),
        previous: Some(unsigned(4)),
        mode: audit,
    });
    assert_eq!(s.load, Load::Emergency);
}

#[test]
fn adr_0012_both_fail_loads_the_emergency_policy() {
    let c = both(5, Some(4));
    let s = start(&c, Some(Examined::Unreadable), Some(Examined::Unreadable));
    assert_eq!(
        (s.load, s.rapid_check_in, events(&s)),
        (
            Load::Emergency,
            true,
            vec![
                EventType::PolicySignatureInvalid,
                EventType::PolicySignatureInvalid,
                EventType::PolicyEmergencyLoaded
            ]
        )
    );
    assert_eq!(start(&c, None, None).load, Load::Emergency);
    assert_eq!(
        start(&copies(&[None, None]), Some(Examined::Unreadable), None).load,
        Load::Emergency
    );
    let corrupt = RecordCopies::read(&[Some(&[0u8; 3][..]), None], &key(), target());
    let s = start(&corrupt, None, None);
    assert!(
        s.load == Load::Emergency && events(&s).contains(&EventType::TamperPolicyRollbackSuspected)
    );
}

#[test]
fn adr_0012_floor_rejecting_every_bundle_is_suspected_rollback() {
    let s = start(&both(9, Some(8)), Some(good(6)), Some(good(5)));
    assert_eq!((s.load, s.record.floor()), (Load::Emergency, 9));
    assert!(
        s.findings
            .iter()
            .any(|f| matches!(f, Finding::RollbackSuspected(sus) if sus.floor_rejected_all))
    );
    assert_eq!(
        events(&s),
        [
            EventType::PolicyRollbackRejected,
            EventType::PolicyRollbackRejected,
            EventType::PolicyEmergencyLoaded,
            EventType::TamperPolicyRollbackSuspected
        ]
    );
}

#[test]
fn adr_0012_first_install_runs_the_audit_defaults() {
    let s = start(&copies(&[None, None]), None, None);
    assert_eq!(s.load, Load::FirstInstall);
    assert!(s.findings.is_empty() && !s.rewrite_record && !s.rapid_check_in);
    let a = activation(
        select::pending(good(1), target(), s.record, None, EffectiveMode::ENFORCE).unwrap(),
    );
    assert!(!a.copy_active_to_previous && a.record_after_rename == rec(1, None));
}

#[test]
fn adr_0012_stale_policy_keeps_enforcing_and_reports() {
    let day = 86_400_000_000i64;
    let t0 = Timestamp::from_str("2026-11-01T00:00:00.000000Z").unwrap();
    let at = |d: i64| Timestamp::from_unix_micros(t0.unix_micros() + d).unwrap();
    let w = StaleAfter::DEFAULT;
    assert!(!stale::check(at(7 * day), t0, w, None).is_stale());
    assert!(stale::check(at(7 * day + 1), t0, w, None).not_refreshed);
    let s = stale::check(at(30 * day), t0, w, Some(at(10 * day)));
    assert!(s.not_refreshed && s.expired && s.event_type() == Some(EventType::PolicyStale));
    assert!(!stale::check(at(day), t0, w, Some(at(day))).expired);
    assert!(stale::check(at(day + 1), t0, w, Some(at(day))).expired);
    assert_eq!(stale::check(t0, t0, w, None).event_type(), None);
    assert_eq!(
        StaleAfter::new(std::time::Duration::from_secs(60)).as_micros(),
        60_000_000
    );
    assert!(!stale::check(Timestamp::MIN, Timestamp::MAX, w, None).is_stale());
    assert!(stale::check(Timestamp::MAX, Timestamp::MIN, w, None).is_stale());
    assert_eq!(
        start(&both(5, None), Some(good(5)), None).load,
        Load::Active {
            bundle: meta(5),
            signed: true
        }
    );
}

#[test]
fn adr_0012_unsupported_schema_keeps_the_last_known_good() {
    let err = select::pending(
        with(6, |_, f| f[2] = false),
        target(),
        rec(5, Some(4)),
        Some(meta(5)),
        EffectiveMode::ENFORCE,
    );
    assert_eq!(err, Err(Rejection::SchemaUnsupported));
    assert_eq!(
        Rejection::SchemaUnsupported.event_type(),
        EventType::PolicySchemaUnsupported
    );
    let s = start(
        &both(5, Some(4)),
        Some(with(5, |_, f| f[2] = false)),
        Some(good(4)),
    );
    assert_eq!(
        (s.load, events(&s)[0]),
        (Load::Previous(meta(4)), EventType::PolicySchemaUnsupported)
    );
}

#[test]
fn a_mismatch_between_copies_raises_the_tamper_event() {
    for c in [
        copies(&[Some(rec(5, None)), None]),
        copies(&[Some(rec(5, None)), Some(rec(3, Some(2)))]),
        RecordCopies::read(
            &[Some(&rec(5, None).seal(&key())[..]), Some(&[1u8; 51][..])],
            &key(),
            target(),
        ),
    ] {
        let s = start(&c, Some(good(5)), None);
        assert!(
            matches!(s.load, Load::Active { .. })
                && s.rewrite_record
                && s.rapid_check_in
                && s.record.floor() == 5
        );
        assert_eq!(
            events(&s),
            [EventType::TamperPolicyRollbackSuspected],
            "{c:?}"
        );
    }
}

#[test]
fn an_interrupted_activation_is_completed_without_a_tamper_event() {
    let s = start(&both(5, None), Some(good(6)), Some(good(5)));
    assert_eq!(
        (s.load, s.record, s.rewrite_record),
        (
            Load::Active {
                bundle: meta(6),
                signed: true
            },
            rec(6, None),
            true
        )
    );
    assert!(s.findings.is_empty());
    let s = start(
        &copies(&[Some(rec(6, Some(5))), Some(rec(5, None))]),
        Some(good(6)),
        Some(good(5)),
    );
    assert!(s.findings.is_empty() && s.record == rec(6, None));
    let s = start(
        &copies(&[Some(rec(5, Some(4))), Some(rec(5, None))]),
        Some(good(5)),
        Some(good(4)),
    );
    assert!(s.findings.is_empty() && s.record == rec(5, None));
    let s = start(&both(5, Some(4)), Some(good(5)), Some(good(4)));
    assert!(
        s.findings.is_empty()
            && !s.rewrite_record
            && !s.rapid_check_in
            && s.loadable_active() == Some(meta(5))
    );
}

#[test]
fn an_unsigned_bundle_never_moves_the_record() {
    let audit = EffectiveMode::resolve(
        SignatureMode::Warn,
        ModeGate {
            dev_build: false,
            group_opt_in: true,
        },
    );
    let a = activation(
        select::pending(unsigned(9), target(), rec(5, Some(4)), Some(meta(5)), audit).unwrap(),
    );
    assert!(!a.signed && a.record_after_rename == rec(5, None));
    let s = select::startup(&Startup {
        target: target(),
        record: &both(5, None),
        active: Some(unsigned(9)),
        previous: Some(good(5)),
        mode: audit,
    });
    assert_eq!(
        (s.load, events(&s), s.record, s.loadable_active()),
        (
            Load::Active {
                bundle: meta(9),
                signed: false
            },
            vec![EventType::PolicySignatureInvalid],
            rec(5, None),
            None
        )
    );
}

#[test]
fn a_refetched_copy_of_the_failed_version_is_accepted() {
    let s = start(&both(5, Some(4)), Some(Examined::Unreadable), Some(good(4)));
    let a = activation(
        select::pending(
            good(5),
            target(),
            s.record,
            s.loadable_active(),
            EffectiveMode::ENFORCE,
        )
        .unwrap(),
    );
    assert!(!a.copy_active_to_previous && a.record_after_rename == rec(5, None));
    assert_eq!(
        select::pending(good(4), target(), s.record, None, EffectiveMode::ENFORCE),
        Err(Rejection::Rollback)
    );
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn a_lower_version_is_never_accepted(
        floor in 0u64..20,
        active in proptest::option::of(1u64..20),
        version in 0u64..20,
        signed in any::<bool>(),
        relaxed in any::<bool>(),
    ) {
        let mode = if relaxed {
            EffectiveMode::resolve(SignatureMode::Audit, ModeGate { dev_build: true, group_opt_in: false })
        } else {
            EffectiveMode::ENFORCE
        };
        let examined = if signed { good(version) } else { unsigned(version) };
        let result = select::pending(examined, target(), Record::new(target(), floor, None).unwrap(), active.map(meta), mode);
        if version < floor || active.is_some_and(|a| version < a) || version == 0 {
            prop_assert!(result.is_err());
            if signed || relaxed { prop_assert_eq!(&result, &Err(Rejection::Rollback)); }
        }
        if let Ok(PendingOutcome::Activate(a)) = result {
            prop_assert!(a.bundle.version >= floor && a.record_after_rename.floor() >= floor);
            prop_assert!(a.record_before_rename.floor() == floor && a.record_before_rename.fallback().is_none());
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Deliver {
        version: u64,
        signed: bool,
        crash: u8,
    },
    Restart,
    CorruptActive,
    CorruptPrevious,
    DeleteActive,
    DeletePrevious,
    ReplaceActiveWithOld(u64),
    DeleteCopy(usize),
    CorruptCopy(usize),
    RestoreCopy(usize, usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (1u64..12, prop::bool::weighted(0.85), 0u8..=5).prop_map(|(version, signed, crash)| Op::Deliver { version, signed, crash }),
        2 => Just(Op::Restart),
        1 => Just(Op::CorruptActive),
        1 => Just(Op::CorruptPrevious),
        1 => Just(Op::DeleteActive),
        1 => Just(Op::DeletePrevious),
        1 => (1u64..12).prop_map(Op::ReplaceActiveWithOld),
        1 => (0usize..2).prop_map(Op::DeleteCopy),
        1 => (0usize..2).prop_map(Op::CorruptCopy),
        1 => (0usize..2, any::<usize>()).prop_map(|(i, n)| Op::RestoreCopy(i, n)),
    ]
}

#[derive(Clone, Debug, Default)]
struct Disk {
    active: Option<Examined>,
    previous: Option<Examined>,
    copies: [Option<Vec<u8>>; 2],
    history: Vec<Vec<u8>>,
}

impl Disk {
    fn write_record(&mut self, r: Record, upto: usize) {
        let sealed = r.seal(&key());
        for c in self.copies.iter_mut().take(upto) {
            *c = Some(sealed.clone());
        }
        self.history.push(sealed);
    }

    fn startup(&mut self, mode: EffectiveMode) -> select::Selection {
        let refs: Vec<Option<&[u8]>> = self.copies.iter().map(Option::as_deref).collect();
        let copies = RecordCopies::read(&refs, &key(), target());
        let s = select::startup(&Startup {
            target: target(),
            record: &copies,
            active: self.active,
            previous: self.previous,
            mode,
        });
        check_selection(&copies, self, &s);
        if s.rewrite_record {
            self.write_record(s.record, 2);
        }
        s
    }
}

fn check_selection(copies: &RecordCopies, disk: &Disk, s: &select::Selection) {
    let floor = copies.floor();
    assert!(s.record.floor() >= floor, "floor lowered: {s:?}");
    let any_sign =
        floor > 0 || disk.active.is_some() || disk.previous.is_some() || copies.any_corrupt();
    assert_eq!(s.load == Load::FirstInstall, !any_sign, "{s:?} {disk:?}");
    match s.load {
        Load::Active { bundle, .. } => assert!(bundle.version >= floor),
        Load::Previous(b) => {
            assert!(b.version >= floor || Some(b.version) == copies.fallback());
            assert!(matches!(
                disk.previous,
                Some(Examined::Parsed {
                    signature_valid: true,
                    ..
                })
            ));
        }
        Load::Emergency | Load::FirstInstall => {}
    }
    for f in &s.findings {
        let e = f.event_type().as_str();
        assert!(e.starts_with("policy.") || e.starts_with("tamper.policy."));
    }
}

fn run(ops: &[Op], mode: EffectiveMode) {
    let mut disk = Disk::default();
    let (mut sel, mut tampered, mut highest_signed) = (disk.startup(mode), false, 0u64);
    for &op in ops {
        match op {
            Op::Deliver {
                version,
                signed,
                crash,
            } => {
                let examined = if signed {
                    good(version)
                } else {
                    unsigned(version)
                };
                if let Ok(PendingOutcome::Activate(a)) =
                    select::pending(examined, target(), sel.record, sel.loadable_active(), mode)
                {
                    let steps: [fn(&mut Disk, &Activation); 6] = [
                        |d, a| {
                            if a.copy_active_to_previous {
                                d.previous = d.active;
                            }
                        },
                        |d, a| d.write_record(a.record_before_rename, 1),
                        |d, a| d.write_record(a.record_before_rename, 2),
                        |d, a| {
                            d.active = Some(if a.signed {
                                good(a.bundle.version)
                            } else {
                                unsigned(a.bundle.version)
                            })
                        },
                        |d, a| d.write_record(a.record_after_rename, 1),
                        |d, a| d.write_record(a.record_after_rename, 2),
                    ];
                    let done = usize::from(crash) + 1;
                    for step in steps.iter().take(done) {
                        step(&mut disk, &a);
                    }
                    if a.signed && done == steps.len() {
                        highest_signed = highest_signed.max(a.bundle.version);
                    }
                    sel = disk.startup(mode);
                    if !tampered {
                        assert!(
                            !sel.findings
                                .iter()
                                .any(|f| matches!(f, Finding::RollbackSuspected(_))),
                            "crash raised tamper: {sel:?}"
                        );
                        assert!(sel.load != Load::Emergency, "{sel:?}");
                    }
                }
            }
            Op::Restart => sel = disk.startup(mode),
            tamper => {
                tampered = true;
                match tamper {
                    Op::CorruptActive => disk.active = disk.active.map(|_| Examined::Unreadable),
                    Op::CorruptPrevious => {
                        disk.previous = disk.previous.map(|_| Examined::Unreadable)
                    }
                    Op::DeleteActive => disk.active = None,
                    Op::DeletePrevious => disk.previous = None,
                    Op::ReplaceActiveWithOld(v) => disk.active = Some(good(v)),
                    Op::DeleteCopy(i) => disk.copies[i] = None,
                    Op::CorruptCopy(i) => {
                        if let Some(c) = disk.copies[i].as_mut() {
                            c[40] ^= 1;
                        }
                    }
                    Op::RestoreCopy(i, n) => {
                        if !disk.history.is_empty() {
                            disk.copies[i] = Some(disk.history[n % disk.history.len()].clone());
                        }
                    }
                    _ => unreachable!(),
                }
                sel = disk.startup(mode);
            }
        }
        if !tampered {
            if let Load::Active { bundle, .. } = sel.load {
                assert!(bundle.version >= highest_signed, "{sel:?}");
            } else if highest_signed > 0 {
                panic!("lost the active policy without tampering: {sel:?}");
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn no_sequence_of_crashes_or_tampering_breaks_the_invariants(
        ops in proptest::collection::vec(op(), 0..40),
        relaxed in any::<bool>(),
    ) {
        let mode = if relaxed {
            EffectiveMode::resolve(SignatureMode::Audit, ModeGate { dev_build: true, group_opt_in: false })
        } else {
            EffectiveMode::ENFORCE
        };
        run(&ops, mode);
    }
}
