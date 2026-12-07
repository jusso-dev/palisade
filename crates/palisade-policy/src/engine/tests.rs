//! Engine tests (#42): cache freshness, uncacheable decisions, watchdog fallback, and atomic swaps.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use palisade_core::path::VolumeMap;
use serde_json::{Value, json};

use super::*;
use crate::context::EvaluationContext;
use crate::decision::{Outcome as Verdict, ReasonCode};
use crate::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use crate::mode::SessionKind;
use crate::model::{Field, ObjectType, PolicyDocument};
use crate::unknown::VolumeKind;

const TRACE: TraceId = TraceId([9; 16]);
const FILE: FileIdentity = FileIdentity::File {
    volume_serial: 7,
    file_id: 42,
    change_stamp: 1,
    size: 100,
};

struct TestClock {
    now: Cell<u64>,
    step: u64,
    trusted: bool,
}
impl TestClock {
    fn at(secs: u64) -> Self {
        Self::micros(secs * 1_000_000)
    }
    fn micros(now: u64) -> Self {
        Self {
            now: Cell::new(now),
            step: 0,
            trusted: true,
        }
    }
    fn stepping(secs: u64, step: u64) -> Self {
        Self {
            step,
            ..Self::at(secs)
        }
    }
}
impl Clock for TestClock {
    fn monotonic_micros(&self) -> u64 {
        let t = self.now.get();
        self.now.set(t + self.step);
        t
    }
    fn trusted(&self) -> bool {
        self.trusted
    }
}

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn act(ty: &str) -> Value {
    json!({"type": ty})
}
fn crit(field: &str, op: &str, val: &str) -> Value {
    json!({"criterion": {"field": field, "operator": op, "values": [val]}})
}
fn rule(n: u32, tree: Value, action: Value) -> Value {
    json!({"id": format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61"), "name": format!("Rule {n}"), "object_types": ["executable"], "match": tree, "action": action})
}
fn policy_sets(sets: Vec<Value>, mode: &str, ttl: u32, revision: u64) -> ValidatedPolicy {
    let ids: Vec<_> = sets.iter().map(|s| s["id"].clone()).collect();
    let doc = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Engine", "revision": revision, "mode": mode, "settings": {"decision_cache_ttl_secs": ttl}, "rule_sets": ids},
        "rule_sets": sets,
    });
    PolicyDocument::from_json(&doc.to_string())
        .unwrap()
        .validate()
        .unwrap_or_else(|e| panic!("{e:#?}"))
}
fn policy(rules: Vec<Value>, ttl: u32, revision: u64) -> ValidatedPolicy {
    policy_sets(
        vec![
            json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Rules", "kind": "mixed", "rules": rules}),
        ],
        "enforce",
        ttl,
        revision,
    )
}
fn allow_a() -> ValidatedPolicy {
    policy(
        vec![rule(
            1,
            crit("hash.sha256", "equals", &sha('a')),
            act("allow"),
        )],
        300,
        1,
    )
}
fn mandatory_and_path(mandatory_first: bool) -> ValidatedPolicy {
    let ordinary = json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Rules", "kind": "mixed",
        "rules": [rule(1, crit("path.directory", "starts_with", r"C:\Tools"), act("allow"))]});
    let mandatory = json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002", "name": "Mandatory", "kind": "blocklist", "mandatory": true,
        "rules": [rule(2, crit("hash.sha256", "equals", &sha('b')), act("deny")), rule(3, crit("signer.publisher", "equals", "Bad Ltd"), act("deny"))]});
    policy_sets(
        if mandatory_first {
            vec![mandatory, ordinary]
        } else {
            vec![ordinary, mandatory]
        },
        "enforce",
        300,
        1,
    )
}
fn fixed_path(p: &str) -> PathFact {
    PathFact::new(p, &VolumeMap::new())
        .with_user_writable(false)
        .with_volume(VolumeKind::Fixed)
}
fn facts(c: char) -> ObjectFacts {
    ObjectFacts::new()
        .with(Field::HashSha256, sha(c))
        .with_path(fixed_path(r"C:\Tools\a.exe"))
}
fn eng(p: ValidatedPolicy) -> Engine {
    Engine::new(p, EngineConfig::default()).unwrap()
}
fn eng_budget(p: ValidatedPolicy, budget_micros: u64, on_timeout: Option<TimeoutAction>) -> Engine {
    Engine::new(
        p,
        EngineConfig {
            budget_micros,
            on_timeout,
            ..EngineConfig::default()
        },
    )
    .unwrap()
}

struct Call<'a> {
    facts: &'a ObjectFacts,
    context: &'a EvaluationContext,
    variables: &'a PathVariables,
    state: &'a DeviceState,
    file: Option<FileIdentity>,
    session: Option<u32>,
    expires_before: Option<u64>,
}

impl<'a> Call<'a> {
    fn new(
        facts: &'a ObjectFacts,
        context: &'a EvaluationContext,
        variables: &'a PathVariables,
        state: &'a DeviceState,
    ) -> Self {
        Self {
            facts,
            context,
            variables,
            state,
            file: Some(FILE),
            session: None,
            expires_before: None,
        }
    }
    fn request(&self) -> Request<'_> {
        Request {
            subject: Subject {
                object_type: ObjectType::Executable,
                facts: self.facts,
                variables: self.variables,
                context: self.context,
            },
            computed: FactSet::ALL,
            state: self.state,
            trace_id: TRACE,
            file: self.file,
            session: self.session,
            expires_before: self.expires_before,
        }
    }
    fn lazy_request(&self) -> Request<'_> {
        Request {
            computed: FactSet::EMPTY,
            ..self.request()
        }
    }
}

fn decide(engine: &Engine, call: &Call<'_>, clock: &dyn Clock) -> (Decision, bool) {
    let before = engine.cache_stats().hits;
    match engine.evaluate(&call.request(), clock) {
        Outcome::Decided(Some(d)) => ((*d).clone(), engine.cache_stats().hits > before),
        other => panic!("{other:?}"),
    }
}

fn expect_timeout(outcome: Outcome) -> (Decision, EvalTimeout) {
    match outcome {
        Outcome::TimedOut { decision, event } => (decision, event),
        other => panic!("{other:?}"),
    }
}

fn setup() -> (ObjectFacts, EvaluationContext, PathVariables, DeviceState) {
    (
        facts('a'),
        EvaluationContext::new(),
        PathVariables::new(),
        DeviceState::of(&allow_a().document().policy),
    )
}

#[test]
fn cache_hits_swaps_invalidation_expiry_and_disabling() {
    let (f, c, v, s) = setup();
    let call = Call::new(&f, &c, &v, &s);

    // Repeat is a hit with identical decision; Fresh on miss, Cached with original trace_id on hit.
    let engine = eng(allow_a());
    let first_out = engine.evaluate(&call.request(), &TestClock::at(10));
    assert!(
        matches!(first_out, Outcome::Decided(Some(Decided::Fresh(_)))),
        "{first_out:?}"
    );
    let Outcome::Decided(Some(first_d)) = first_out else {
        unreachable!()
    };
    assert_eq!(first_d.outcome(), Verdict::Allowed);
    let mut again = call.request();
    again.trace_id = TraceId([1; 16]);
    match engine.evaluate(&again, &TestClock::at(10)) {
        Outcome::Decided(Some(Decided::Cached(d))) => {
            assert_eq!((d.trace_id(), &*d), (TRACE, &*first_d))
        }
        other => panic!("{other:?}"),
    }
    let stats = engine.cache_stats();
    assert_eq!(
        (stats.hits, stats.misses, stats.inserts, stats.entries),
        (1, 1, 1, 1)
    );
    assert!((stats.hit_ratio() - 0.5).abs() < f64::EPSILON);

    // Policy swap purges cache and returns new decision.
    engine
        .load(policy(
            vec![rule(
                2,
                crit("hash.sha256", "equals", &sha('a')),
                act("deny"),
            )],
            300,
            2,
        ))
        .unwrap();
    assert_eq!(engine.cache_stats().entries, 0, "purged");
    let (d, hit) = decide(&engine, &call, &TestClock::at(10));
    assert!(
        !hit && d.outcome() == Verdict::Blocked
            && d.matched_rule().map(|r| r.policy_revision) == Some(2)
    );

    // File write (new change_stamp) misses; invalidate_file clears all entries for the file.
    let engine = eng(allow_a());
    let clock = TestClock::at(10);
    decide(&engine, &call, &clock);
    let other = facts('b');
    let written = FileIdentity::File {
        volume_serial: 7,
        file_id: 42,
        change_stamp: 2,
        size: 100,
    };
    let (d, hit) = decide(
        &engine,
        &Call {
            facts: &other,
            file: Some(written),
            ..Call::new(&f, &c, &v, &s)
        },
        &clock,
    );
    assert!(!hit && d.outcome() == Verdict::Blocked);
    engine.invalidate_file(7, 42);
    assert_eq!(engine.cache_stats().entries, 0);
    assert!(!decide(&engine, &call, &clock).1);

    // Session logoff forgets only that session.
    let engine = eng(allow_a());
    let in_1 = Call {
        session: Some(1),
        ..Call::new(&f, &c, &v, &s)
    };
    let in_2 = Call {
        file: Some(FileIdentity::Sha256([1; 32])),
        session: Some(2),
        ..Call::new(&f, &c, &v, &s)
    };
    decide(&engine, &in_1, &clock);
    decide(&engine, &in_2, &clock);
    engine.invalidate_session(1);
    assert!(!decide(&engine, &in_1, &clock).1 && decide(&engine, &in_2, &clock).1);

    // TTL, schedule boundary, microsecond deadlines, and already-past deadline.
    let engine = eng(allow_a());
    decide(&engine, &call, &TestClock::at(1000));
    assert!(
        decide(&engine, &call, &TestClock::at(1299)).1
            && !decide(&engine, &call, &TestClock::at(1300)).1
    );
    engine.purge_cache();
    let bounded = Call {
        expires_before: Some(2060 * 1_000_000),
        ..Call::new(&f, &c, &v, &s)
    };
    decide(&engine, &bounded, &TestClock::at(2000));
    assert!(
        decide(&engine, &bounded, &TestClock::at(2059)).1
            && !decide(&engine, &bounded, &TestClock::at(2060)).1
    );
    engine.purge_cache();
    let soon = Call {
        expires_before: Some(10_500_000),
        ..Call::new(&f, &c, &v, &s)
    };
    decide(&engine, &soon, &TestClock::micros(10_100_000));
    assert!(
        decide(&engine, &soon, &TestClock::micros(10_400_000)).1
            && !decide(&engine, &soon, &TestClock::micros(10_500_000)).1
    );
    let engine = eng(allow_a());
    decide(
        &engine,
        &Call {
            expires_before: Some(1_000_000),
            ..Call::new(&f, &c, &v, &s)
        },
        &TestClock::micros(2_000_000),
    );
    assert_eq!(engine.cache_stats().inserts, 0);

    // TTL=0 and untrusted clock disable caching.
    let zero_ttl = eng(policy(
        vec![rule(
            1,
            crit("hash.sha256", "equals", &sha('a')),
            act("allow"),
        )],
        0,
        1,
    ));
    decide(&zero_ttl, &call, &TestClock::at(1));
    assert!(!decide(&zero_ttl, &call, &TestClock::at(1)).1 && zero_ttl.cache_stats().inserts == 0);
    let engine = eng(allow_a());
    let untrusted = TestClock {
        trusted: false,
        ..TestClock::at(1)
    };
    decide(&engine, &call, &untrusted);
    decide(&engine, &call, &untrusted);
    assert_eq!(engine.cache_stats().inserts, 0);
}

#[test]
fn uncacheable_decisions_prompts_scopes_and_unknown_policies_are_never_cached() {
    let (f, c, v, s) = setup();
    let clock = TestClock::at(1);
    let assert_uncached =
        |p: ValidatedPolicy, facts: &ObjectFacts, state: DeviceState, why: &str| {
            let engine = eng(p);
            let call = Call::new(facts, &c, &v, &state);
            decide(&engine, &call, &clock);
            decide(&engine, &call, &clock);
            assert_eq!(engine.cache_stats().inserts, 0, "{why}");
        };

    let tp = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d9999";
    for (why, action, effects) in [
        (
            "approval prompt",
            json!({"type": "deny", "allow_request": true}),
            Some(json!({"notify": "default"})),
        ),
        (
            "reason prompt",
            json!({"type": "allow_elevated", "token_profile": tp, "condition": "always", "reason_prompt": "Why?"}),
            None,
        ),
        (
            "reauth",
            json!({"type": "allow_elevated", "token_profile": tp, "condition": "always", "auth": "reauth"}),
            None,
        ),
        (
            "mfa",
            json!({"type": "allow_elevated", "token_profile": tp, "condition": "always", "auth": "mfa"}),
            None,
        ),
        (
            "custom notification",
            act("deny"),
            Some(json!({"notify": "custom", "notification_text": "Blocked {file}"})),
        ),
    ] {
        let mut r = rule(1, crit("hash.sha256", "equals", &sha('a')), action);
        if let Some(e) = effects {
            r["effects"] = e;
        }
        let p = policy(vec![r], 300, 1);
        let st = DeviceState::of(&p.document().policy);
        assert_uncached(p, &f, st, why);
    }

    let version = policy(
        vec![rule(
            1,
            json!({"all": [crit("hash.sha256", "equals", &sha('a')), crit("meta.file_version", "version_ge", "1.0")]}),
            act("allow"),
        )],
        300,
        1,
    );
    let st = DeviceState::of(&version.document().policy);
    assert_uncached(
        version,
        &facts('a').with(Field::MetaFileVersion, "garbage"),
        st,
        "unknown fact",
    );
    assert_uncached(
        allow_a(),
        &f,
        DeviceState {
            session: Some(SessionKind::Audit),
            ..s
        },
        "override session",
    );
    assert_uncached(
        allow_a(),
        &facts('z'),
        DeviceState {
            mode: Mode::Learning,
            ..s
        },
        "learning",
    );

    let mut sr = rule(1, crit("hash.sha256", "equals", &sha('a')), act("allow"));
    sr["scope"] = json!({"sessions": {"types": ["console"]}});
    let scoped = policy(vec![sr], 300, 1);
    let st = DeviceState::of(&scoped.document().policy);
    assert_uncached(scoped, &f, st, "scoped rule");

    let empty_eng = eng(policy(vec![], 300, 1));
    let call = Call::new(&f, &c, &v, &s);
    assert!(
        decide(&empty_eng, &call, &clock).0.unhandled() && !decide(&empty_eng, &call, &clock).1
    );
}

#[test]
fn cache_key_covers_principals_state_path_volume_network_and_dedups_groups() {
    let (mut f, c, v, s) = setup();
    let clock = TestClock::at(1);

    // Principals, device state, hard-link path, and fold_unknown.
    let engine = eng(policy(
        vec![rule(
            1,
            json!({"all": [crit("hash.sha256", "equals", &sha('a')), crit("user.groups", "member_of", "S-1-5-32-544")]}),
            act("allow"),
        )],
        300,
        1,
    ));
    let (mut admin, mut user) = (EvaluationContext::new(), EvaluationContext::new());
    admin.user.groups = Some(vec!["S-1-5-32-544".into(), "S-1-5-11".into()]);
    let mut other_admin = admin.clone();
    other_admin.user.groups = Some(vec!["s-1-5-32-544".into(), "S-1-5-4".into()]);
    other_admin.user.sid = Some("S-1-5-21-9".into());
    user.user.groups = Some(vec!["S-1-5-11".into()]);

    assert_eq!(
        decide(&engine, &Call::new(&f, &admin, &v, &s), &clock)
            .0
            .outcome(),
        Verdict::Allowed
    );
    assert!(decide(&engine, &Call::new(&f, &other_admin, &v, &s), &clock).1);
    let (d, hit) = decide(&engine, &Call::new(&f, &user, &v, &s), &clock);
    assert!(!hit && d.outcome() == Verdict::Blocked);
    assert!(
        !decide(
            &engine,
            &Call::new(
                &f,
                &admin,
                &v,
                &DeviceState {
                    lockdown: true,
                    ..s
                }
            ),
            &clock
        )
        .1
    );
    let other_path = f
        .clone()
        .with_path(PathFact::new(r"C:\Users\x\a.exe", &VolumeMap::new()));
    assert!(!decide(&engine, &Call::new(&other_path, &admin, &v, &s), &clock).1);
    let mut odd_path = f.path.clone().unwrap();
    odd_path.fold_unknown = true;
    assert!(
        !decide(
            &engine,
            &Call::new(&f.clone().with_path(odd_path), &admin, &v, &s),
            &clock
        )
        .1
    );

    // Volume bus evidence changes recompute decision.
    let bus_eng = eng(policy(
        vec![rule(
            1,
            json!({"all": [crit("hash.sha256", "equals", &sha('a')), crit("path.bus", "equals", "nvme")]}),
            act("allow"),
        )],
        300,
        1,
    ));
    f.path.as_mut().unwrap().bus = Some("nvme".into());
    assert_eq!(
        decide(&bus_eng, &Call::new(&f, &c, &v, &s), &clock)
            .0
            .outcome(),
        Verdict::Allowed
    );
    assert!(decide(&bus_eng, &Call::new(&f, &c, &v, &s), &clock).1);
    f.path.as_mut().unwrap().bus = Some("usb".into());
    let (d, hit) = decide(&bus_eng, &Call::new(&f, &c, &v, &s), &clock);
    assert!(!hit && d.outcome() == Verdict::Blocked);

    // Network/CIDR context fact.
    let ip_eng = eng(policy(
        vec![rule(
            1,
            json!({"all": [crit("hash.sha256", "equals", &sha('a')), crit("session.client_ip", "ip_in_cidr", "10.0.0.0/8")]}),
            act("allow"),
        )],
        300,
        1,
    ));
    let mut inside = EvaluationContext::new();
    inside.session.client_ip = Some("10.1.2.3".parse().unwrap());
    let mut outside = inside.clone();
    outside.session.client_ip = Some("192.168.1.1".parse().unwrap());
    assert_eq!(
        decide(&ip_eng, &Call::new(&f, &inside, &v, &s), &clock)
            .0
            .outcome(),
        Verdict::Allowed
    );
    let (d, hit) = decide(&ip_eng, &Call::new(&f, &outside, &v, &s), &clock);
    assert!(!hit && d.outcome() == Verdict::Blocked);

    // Duplicate group members never cancel out of the subject key (300 principals).
    let sids: Vec<String> = (0..300)
        .map(|i| format!("S-1-5-21-1-2-3-{}", 1000 + i))
        .collect();
    let rules = sids.iter().enumerate().map(|(i, sid)| {
        rule(u32::try_from(i).unwrap() + 1, json!({"all": [crit("hash.sha256", "equals", &sha('a')), crit("user.groups", "member_of", sid)]}), act("allow"))
    }).collect();
    let p = policy(rules, 300, 1);
    let st = DeviceState::of(&p.document().policy);
    let grp_eng = eng(p);
    let (snapshot, seed) = (grp_eng.snapshot(), KeySeed::new());
    let key = |groups: Vec<String>| {
        let mut ctx = EvaluationContext::new();
        ctx.user.groups = Some(groups);
        snapshot.plan.subject_key(&ctx, &seed)
    };
    let member = sids[299].clone();
    let lower = member.to_lowercase().replace("-1000", "-01000");
    assert_ne!(key(vec![member.clone(), lower.clone()]), key(vec![]));
    assert_ne!(key(vec![member.clone(), member.clone()]), key(vec![]));
    assert_eq!(key(vec![member.clone(), lower]), key(vec![member.clone()]));
    let mut dup_ctx = EvaluationContext::new();
    dup_ctx.user.groups = Some(vec![member.clone(), member]);
    assert_eq!(
        decide(&grp_eng, &Call::new(&f, &dup_ctx, &v, &st), &clock)
            .0
            .outcome(),
        Verdict::Allowed
    );
    let (d, hit) = decide(&grp_eng, &Call::new(&f, &c, &v, &st), &clock);
    assert!(!hit && d.outcome() == Verdict::Blocked);
}

#[test]
fn cache_size_budget_accounting_and_missing_anchor_facts() {
    // Cache stays within max_bytes and keeps most recent entry.
    let engine = Engine::new(
        allow_a(),
        EngineConfig {
            cache: CacheConfig {
                max_bytes: 64 * 1024,
                shards: 4,
            },
            ..EngineConfig::default()
        },
    )
    .unwrap();
    let (f, c, v, s) = setup();
    let clock = TestClock::at(1);
    let file = |id| FileIdentity::File {
        volume_serial: 1,
        file_id: id,
        change_stamp: 0,
        size: 1,
    };
    for id in 0..10_000u128 {
        decide(
            &engine,
            &Call {
                file: Some(file(id)),
                ..Call::new(&f, &c, &v, &s)
            },
            &clock,
        );
    }
    let st = engine.cache_stats();
    assert!(
        st.bytes <= 64 * 1024 && st.evictions > 9_000 && st.entries > 0,
        "{st:?}"
    );
    assert!(
        decide(
            &engine,
            &Call {
                file: Some(file(9_999)),
                ..Call::new(&f, &c, &v, &s)
            },
            &clock
        )
        .1
    );

    // Whole-decision size accounting & oversized entry rejection.
    let one = Decision::implicit_deny(TRACE);
    assert!(cache::decision_bytes(&one) >= core::mem::size_of::<Decision>());
    assert!(cache::ENTRY_OVERHEAD >= core::mem::size_of::<CacheKey>());
    let small = DecisionCache::new(CacheConfig {
        max_bytes: 64,
        shards: 1,
    });
    small.insert(
        CacheKey {
            file: FILE,
            object_type: ObjectType::Executable,
            subject: 0,
            context: 0,
            object: 0,
            policy: 1,
        },
        Arc::new(one),
        None,
        u64::MAX,
    );
    let st = small.stats();
    assert_eq!((st.inserts, st.entries, st.evictions), (0, 0, 0));

    // Missing or malformed anchor facts are never cached.
    let p = mandatory_and_path(false);
    let state = DeviceState::of(&p.document().policy);
    let path = fixed_path(r"C:\Tools\a.exe");
    let bad_signer = vec![SignerFact {
        status: SignerStatus::Valid,
        source: SignatureSource::Embedded,
        publisher: Some("Bad Ltd".into()),
        issuer: None,
        leaf_thumbprint_sha256: None,
        details: Default::default(),
    }];
    for (why, first) in [
        (
            "hash missing",
            ObjectFacts::new()
                .with_path(path.clone())
                .with_signers(vec![]),
        ),
        (
            "hash malformed",
            ObjectFacts::new()
                .with(Field::HashSha256, "zz")
                .with_path(path.clone())
                .with_signers(vec![]),
        ),
        (
            "signers missing",
            ObjectFacts::new()
                .with(Field::HashSha256, sha('a'))
                .with_path(path.clone()),
        ),
        (
            "publisher missing",
            ObjectFacts::new()
                .with(Field::HashSha256, sha('a'))
                .with_path(path.clone())
                .with_signers(vec![SignerFact {
                    publisher: None,
                    ..bad_signer[0].clone()
                }]),
        ),
    ] {
        let engine = eng(p.clone());
        let Outcome::Decided(Some(d)) = engine.evaluate(
            &Call::new(&first, &c, &v, &state).request(),
            &TestClock::at(1),
        ) else {
            panic!("{why}")
        };
        assert_eq!(
            (d.outcome(), engine.cache_stats().inserts),
            (Verdict::Allowed, 0),
            "{why}"
        );
        let full = ObjectFacts::new()
            .with(Field::HashSha256, sha('b'))
            .with_path(path.clone())
            .with_signers(bad_signer.clone());
        let (d, hit) = decide(
            &engine,
            &Call::new(&full, &c, &v, &state),
            &TestClock::at(2),
        );
        assert!(
            !hit && d.reason_code() == ReasonCode::MandatoryDeny,
            "{why}"
        );
    }
    let engine = eng(p);
    decide(
        &engine,
        &Call::new(&facts('a').with_signers(vec![]), &c, &v, &state),
        &TestClock::at(1),
    );
    assert_eq!(engine.cache_stats().inserts, 1);
}

#[test]
fn a_timeout_never_bypasses_a_mandatory_deny() {
    let (_, c, v, _) = setup();
    let step_clock = || TestClock::stepping(1, 10_000);
    let blocked = facts('b').with_signers(vec![]);
    for mandatory_first in [false, true] {
        let p = mandatory_and_path(mandatory_first);
        let base_st = DeviceState::of(&p.document().policy);
        for mode in [Mode::Enforce, Mode::Audit, Mode::Monitor, Mode::Learning] {
            let st = DeviceState { mode, ..base_st };
            for on_timeout in [
                None,
                Some(TimeoutAction::AllowAudit),
                Some(TimeoutAction::Block),
            ] {
                for budget in [0, 5_000, 15_000] {
                    let d = match eng_budget(p.clone(), budget, on_timeout)
                        .evaluate(&Call::new(&blocked, &c, &v, &st).request(), &step_clock())
                    {
                        Outcome::TimedOut { decision, .. } => decision,
                        Outcome::Decided(Some(d)) => (*d).clone(),
                        other => panic!("{other:?}"),
                    };
                    assert_eq!(
                        d.outcome(),
                        Verdict::Blocked,
                        "{mandatory_first} {mode:?} {on_timeout:?} {budget}"
                    );
                }
            }
        }
    }
}

#[test]
fn watchdog_fallbacks_mandatory_denies_and_lazy_paths() {
    let (f, c, v, s) = setup();
    let step_clock = || TestClock::stepping(1, 10_000);

    // Basic watchdog fallback modes & slow rule naming.
    let p = policy(
        (1..=3)
            .map(|n| {
                rule(
                    n,
                    crit("path.directory", "starts_with", r"C:\Tools"),
                    act("audit"),
                )
            })
            .collect(),
        300,
        1,
    );
    for (mode, on_timeout, want) in [
        (Mode::Enforce, None, Verdict::Blocked),
        (Mode::Audit, None, Verdict::AllowedAudit),
        (
            Mode::Enforce,
            Some(TimeoutAction::AllowAudit),
            Verdict::AllowedAudit,
        ),
        (Mode::Audit, Some(TimeoutAction::Block), Verdict::Blocked),
    ] {
        let engine = eng_budget(p.clone(), 15_000, on_timeout);
        let (d, ev) = expect_timeout(engine.evaluate(
            &Call::new(&f, &c, &v, &DeviceState { mode, ..s }).request(),
            &step_clock(),
        ));
        assert_eq!(
            (d.outcome(), d.would_have_been(), d.reason_code()),
            (want, Verdict::Blocked, ReasonCode::EvalTimeout)
        );
        assert!(
            ev.elapsed_micros > 15_000
                && ev.slow_rule.rule_id.to_string() == "01936b2e-0002-7b3d-9f21-0a1b2c3d4e61"
        );
        assert_eq!(engine.cache_stats().inserts, 0);
    }
    assert_eq!(EVAL_TIMEOUT_EVENT, "policy.eval_timeout");

    // Slow last rule still times out and is named; lazy timeout blocks while mandatory waits.
    let p = mandatory_and_path(true);
    let st = DeviceState::of(&p.document().policy);
    let (d, ev) = expect_timeout(eng_budget(p.clone(), 5_000, None).evaluate(
        &Call::new(&facts('a').with_signers(vec![]), &c, &v, &st).request(),
        &step_clock(),
    ));
    assert_eq!(
        (ev.slow_rule.rule_id.to_string().as_str(), d.reason_code()),
        (
            "01936b2e-0001-7b3d-9f21-0a1b2c3d4e61",
            ReasonCode::EvalTimeout
        )
    );

    let cheap = ObjectFacts::new().with_path(fixed_path(r"C:\Tools\a.exe"));
    for mode in [Mode::Audit, Mode::Monitor, Mode::Learning, Mode::Enforce] {
        for on_timeout in [None, Some(TimeoutAction::AllowAudit)] {
            let st_m = DeviceState { mode, ..st };
            let (d, _) = expect_timeout(eng_budget(p.clone(), 5_000, on_timeout).evaluate(
                &Call::new(&cheap, &c, &v, &st_m).lazy_request(),
                &step_clock(),
            ));
            assert_eq!(d.outcome(), Verdict::Blocked, "{mode:?} {on_timeout:?}");
        }
    }

    // Watchdog stops rules waiting on a missing fact class.
    let wait_p = policy((1..=4).map(|n| rule(n, json!({"all": [crit("hash.sha256", "equals", &sha('a')), crit("meta.product_name", "regex", "x.*")]}), act("allow"))).collect(), 300, 1);
    let st_a = DeviceState {
        mode: Mode::Audit,
        ..DeviceState::of(&wait_p.document().policy)
    };
    let cheap_meta = ObjectFacts::new()
        .with(Field::MetaProductName, "zzz")
        .with_path(PathFact::new(r"C:\Tools\a.exe", &VolumeMap::new()));
    let (d, ev) = expect_timeout(eng_budget(wait_p, 15_000, None).evaluate(
        &Call::new(&cheap_meta, &c, &v, &st_a).lazy_request(),
        &step_clock(),
    ));
    assert_eq!(
        (ev.slow_rule.rule_id.to_string().as_str(), d.reason_code()),
        (
            "01936b2e-0002-7b3d-9f21-0a1b2c3d4e61",
            ReasonCode::EvalTimeout
        )
    );

    // Multiple mandatory denies matched before timeout decide by specificity.
    let multi = policy_sets(
        vec![
            json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002", "name": "Mandatory", "kind": "blocklist", "mandatory": true,
            "rules": [rule(1, crit("path.directory", "starts_with", r"C:\Tools"), act("deny")), rule(2, crit("hash.sha256", "equals", &sha('a')), act("deny"))]}),
            json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Rules", "kind": "mixed",
            "rules": [rule(3, crit("path.directory", "starts_with", r"C:\Tools"), act("audit"))]}),
        ],
        "audit",
        300,
        1,
    );
    let st_m = DeviceState::of(&multi.document().policy);
    let (d, _) = expect_timeout(
        eng_budget(multi, 15_000, None)
            .evaluate(&Call::new(&f, &c, &v, &st_m).request(), &step_clock()),
    );
    assert_eq!(
        (
            d.reason_code(),
            d.matched_rule().map(|r| r.rule_id.to_string()),
            d.overridden().len()
        ),
        (
            ReasonCode::MandatoryDeny,
            Some("01936b2e-0002-7b3d-9f21-0a1b2c3d4e61".into()),
            1
        )
    );

    // Default fallback follows mode_by_type.
    let mut doc = allow_a().into_document();
    doc.policy.mode = Mode::Audit;
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::Executable, Mode::Enforce);
    let p = doc.validate().unwrap();
    let st_t = DeviceState::of(&p.document().policy);
    let (d, _) = expect_timeout(eng_budget(p, 0, None).evaluate(
        &Call::new(&f, &c, &v, &st_t).request(),
        &TestClock::stepping(1, 10),
    ));
    assert_eq!(d.outcome(), Verdict::Blocked);
}

#[test]
fn engine_basics_need_facts_disabled_profiles_cheap_branch_and_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
    assert_send_sync::<Snapshot>();
    assert_send_sync::<Arc<Snapshot>>();

    let (f, c, v, s) = setup();
    let engine = eng(allow_a());
    let path_only = ObjectFacts::new().with_path(PathFact::new(r"C:\a.exe", &VolumeMap::new()));
    assert_eq!(
        engine.evaluate(
            &Call {
                file: None,
                ..Call::new(&path_only, &c, &v, &s)
            }
            .lazy_request(),
            &TestClock::at(1)
        ),
        Outcome::NeedFacts(NeedFacts(FactSet::hash(Field::HashSha256)))
    );
    assert_eq!(
        engine.evaluate(
            &Call::new(
                &f,
                &c,
                &v,
                &DeviceState {
                    mode: Mode::Disabled,
                    ..s
                }
            )
            .request(),
            &TestClock::at(1)
        ),
        Outcome::Decided(None)
    );

    let seen: Vec<_> = [
        PerfProfile::Workstation,
        PerfProfile::Server,
        PerfProfile::MultiSession,
    ]
    .into_iter()
    .map(|profile| {
        let cfg = EngineConfig::for_profile(profile);
        assert_eq!(cfg.cache, profile.cache());
        decide(
            &Engine::new(allow_a(), cfg).unwrap(),
            &Call::new(&f, &c, &v, &s),
            &TestClock::at(1),
        )
        .0
    })
    .collect();
    assert!(seen.windows(2).all(|w| w[0] == w[1]));
    let req_facts = engine.snapshot().evaluator().required_facts();
    assert!(
        PerfProfile::Workstation.hash_eagerly(req_facts)
            && !PerfProfile::Server.hash_eagerly(req_facts)
    );

    let p = policy(
        vec![rule(
            1,
            json!({"any": [crit("path.directory", "starts_with", r"C:\Blocked"), crit("hash.sha256", "equals", &sha('b'))]}),
            act("deny"),
        )],
        300,
        1,
    );
    let st = DeviceState::of(&p.document().policy);
    let cheap = ObjectFacts::new().with_path(PathFact::new(r"C:\Blocked\a.exe", &VolumeMap::new()));
    match eng(p).evaluate(
        &Call::new(&cheap, &c, &v, &st).lazy_request(),
        &TestClock::at(1),
    ) {
        Outcome::Decided(Some(d)) => assert_eq!(d.reason_code(), ReasonCode::ExplicitDeny),
        other => panic!("{other:?}"),
    }
}

#[test]
fn swaps_are_atomic_under_concurrent_decisions() {
    let (allow, deny) = (
        allow_a(),
        policy(
            vec![rule(
                2,
                crit("hash.sha256", "equals", &sha('a')),
                act("deny"),
            )],
            300,
            2,
        ),
    );
    let engine = Arc::new(eng_budget(allow.clone(), u64::MAX, None));

    let held = engine.snapshot();
    engine.load(deny.clone()).unwrap();
    assert_eq!(
        (
            held.policy().document().policy.revision,
            engine.snapshot().policy().document().policy.revision
        ),
        (1, 2)
    );
    drop(held);

    let (stop, done) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    let workers: Vec<_> = (0..8)
        .map(|t| {
            let (engine, stop, done) = (Arc::clone(&engine), Arc::clone(&stop), Arc::clone(&done));
            std::thread::spawn(move || {
                let ((f, c, v, s), clock, mut n) = (setup(), SystemClock::new(), 0u64);
                while !stop.load(Ordering::Relaxed) {
                    let file = FileIdentity::File {
                        volume_serial: t,
                        file_id: u128::from(n % 64),
                        change_stamp: 0,
                        size: 1,
                    };
                    let Outcome::Decided(Some(d)) = engine.evaluate(
                        &Call {
                            file: Some(file),
                            ..Call::new(&f, &c, &v, &s)
                        }
                        .request(),
                        &clock,
                    ) else {
                        panic!("undecided")
                    };
                    match d.matched_rule().map(|r| r.policy_revision) {
                        Some(1) => assert_eq!(d.outcome(), Verdict::Allowed),
                        Some(2) => assert_eq!(d.outcome(), Verdict::Blocked),
                        other => panic!("{other:?}"),
                    }
                    n += 1;
                    if n <= 100 {
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                }
                n
            })
        })
        .collect();

    let mut i = 0u64;
    while done.load(Ordering::Relaxed) < 8 * 100 || i < 200 {
        engine
            .load(if i.is_multiple_of(2) {
                allow.clone()
            } else {
                deny.clone()
            })
            .unwrap();
        i += 1;
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Relaxed);
    assert!(workers.into_iter().map(|w| w.join().unwrap()).sum::<u64>() >= 800);
}

mod properties {
    use proptest::prelude::*;

    use super::*;
    use crate::evaluate::index_tests::{
        pool_document, pool_facts, restrict, state, subject, type_of, variables,
    };
    use crate::facts::PathVariable;

    #[derive(Clone, Debug)]
    enum Change {
        None,
        Context(Box<crate::context::EvaluationContext>),
        Path(Option<Box<PathFact>>),
        State(DeviceState),
        Variables,
        Content(FactSet),
    }

    fn change() -> impl Strategy<Value = Change> {
        prop_oneof![
            1 => Just(Change::None),
            3 => pool_facts().prop_map(|p| Change::Context(Box::new(p.context))),
            3 => pool_facts().prop_map(|p| Change::Path(p.facts.path.map(Box::new))),
            2 => state().prop_map(Change::State),
            1 => Just(Change::Variables),
            3 => proptest::sample::subsequence(FactSet::ALL.classes().collect::<Vec<_>>(), 0..8)
                .prop_map(|kept| Change::Content(kept.into_iter().fold(FactSet::CHEAP, FactSet::union))),
        ]
    }

    fn plain_state() -> impl Strategy<Value = DeviceState> {
        state().prop_map(|mut s| {
            s.session = None;
            if s.mode == Mode::Learning {
                s.mode = Mode::Enforce;
            }
            s
        })
    }

    /// Cached hits always equal fresh evaluation (8 MiB stack for debug proptest recursion).
    #[test]
    fn a_hit_is_always_the_fresh_decision() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let mut runner =
                    proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(2048));
                let strategy = (
                    pool_document(),
                    pool_facts(),
                    any::<prop::sample::Index>(),
                    plain_state(),
                    change(),
                );
                runner
                    .run(&strategy, |(policy, first, pick, s1, change)| {
                        let t = type_of(&policy, pick);
                        let engine = Engine::new(policy.clone(), EngineConfig::default()).unwrap();
                        let fresh = crate::evaluate::Evaluator::new(&policy).unwrap();
                        let (v1, v2) = (
                            variables(),
                            PathVariables::new().with(PathVariable::ProgramFiles, &[r"C:\Tools"]),
                        );
                        let (mut first, mut second, mut s2, mut v) =
                            (first.clone(), first, s1, &v1);
                        match &change {
                            Change::None => {}
                            Change::Context(c) => second.context = (**c).clone(),
                            Change::Path(p) => second.facts.path = p.as_deref().cloned(),
                            Change::State(s) => s2 = *s,
                            Change::Variables => v = &v2,
                            Change::Content(kept) => first = restrict(&first, *kept),
                        }
                        let (clock, mut hits) = (TestClock::at(1), 0);
                        for (pool, state, vars) in [(&first, &s1, &v1), (&second, &s2, v)] {
                            let request = Request {
                                subject: subject(t, pool, vars),
                                computed: FactSet::ALL,
                                state,
                                trace_id: TRACE,
                                file: Some(FILE),
                                session: None,
                                expires_before: None,
                            };
                            let want = fresh.evaluate_in(&request.subject, state, TRACE);
                            let before = engine.cache_stats().hits;
                            match engine.evaluate(&request, &clock) {
                                Outcome::Decided(got) => {
                                    prop_assert_eq!(got.as_deref(), want.as_ref(), "{:?}", change)
                                }
                                other => prop_assert!(false, "{:?}", other),
                            }
                            hits += engine.cache_stats().hits - before;
                        }
                        if matches!(change, Change::None) && engine.cache_stats().inserts == 1 {
                            prop_assert_eq!(hits, 1);
                        }
                        Ok(())
                    })
                    .unwrap();
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

#[test]
fn path_requested_separates_cache_entries_and_fails_closed() {
    let pol = policy(
        vec![rule(
            1,
            crit("path.requested", "equals", r"C:\Alias\tools\app.exe"),
            act("allow"),
        )],
        300,
        1,
    );
    let state = DeviceState::of(&pol.document().policy);
    let engine = Engine::new(pol, EngineConfig::default()).unwrap();
    let clock = TestClock::at(10);
    let vars = PathVariables::new();
    let ctx = EvaluationContext::default();

    let make_facts = |requested: Option<&str>| {
        let mut pf = PathFact::new(r"C:\Real\bin\app.exe", &VolumeMap::new());
        pf.user_writable = Some(false);
        pf.volume = Some(VolumeKind::Fixed);
        if let Some(req) = requested {
            pf = pf.with_requested(req);
        }
        let mut f = ObjectFacts::new();
        f.path = Some(pf);
        f
    };

    let f_match = make_facts(Some(r"C:\Alias\tools\app.exe"));
    let f_other = make_facts(Some(r"C:\Other\app.exe"));
    let f_none = make_facts(None);

    let eval_with = |facts: &ObjectFacts| {
        let request = Request {
            subject: Subject {
                object_type: ObjectType::Executable,
                facts,
                variables: &vars,
                context: &ctx,
            },
            computed: FactSet::ALL,
            state: &state,
            trace_id: TRACE,
            file: Some(FILE),
            session: None,
            expires_before: None,
        };
        match engine.evaluate(&request, &clock) {
            Outcome::Decided(Some(d)) => d.outcome(),
            other => panic!("unexpected outcome: {other:?}"),
        }
    };

    assert_eq!(eval_with(&f_match), Verdict::Allowed);
    // Same FileIdentity & canonical path, different requested path -> cache miss -> Blocked.
    assert_eq!(eval_with(&f_other), Verdict::Blocked);
    // Missing requested path (minifilter absent) -> fails closed -> Blocked (never falls back to canonical).
    assert_eq!(eval_with(&f_none), Verdict::Blocked);
    // Repeated matching request hits cache cleanly.
    let hits_before = engine.cache_stats().hits;
    assert_eq!(eval_with(&f_match), Verdict::Allowed);
    assert_eq!(engine.cache_stats().hits, hits_before + 1);
}

/// Every path fact the object key holds changes it (#589): packing the flags
/// into one word must not lose one, nor let two optional strings swap places.
#[test]
fn object_key_changes_with_every_path_fact() {
    use crate::facts::MediaMount;

    let seed = KeySeed::new();
    let vars = PathVariables::new();
    let base = PathFact::new(r"C:\Apps\a.exe", &VolumeMap::new());
    let mount = |root: Option<&str>, removable, hot| MediaMount {
        root: root.map(str::to_owned),
        removable,
        hot,
    };
    let variants: Vec<PathFact> = vec![
        base.clone(),
        PathFact::new(r"C:\Apps\b.exe", &VolumeMap::new()),
        base.clone().with_fold_unknown(),
        base.clone().with_case_sensitive_dir(),
        base.clone().with_user_writable(false),
        base.clone().with_user_writable(true),
        PathFact {
            user_can_change_acl: Some(false),
            ..base.clone()
        },
        PathFact {
            user_can_change_acl: Some(true),
            ..base.clone()
        },
        PathFact {
            short_name_unresolved: true,
            ..base.clone()
        },
        base.clone().with_volume(VolumeKind::Fixed),
        base.clone().with_volume(VolumeKind::Removable),
        base.clone().with_volume(VolumeKind::Optical),
        base.clone().with_volume(VolumeKind::Network),
        PathFact {
            drive_type: Some("x".to_owned()),
            ..base.clone()
        },
        PathFact {
            bus: Some("x".to_owned()),
            ..base.clone()
        },
        base.clone().with_requested("x"),
        PathFact {
            alias: Some(palisade_core::path::normalize_with(
                r"C:\Apps\alias.exe",
                &VolumeMap::new(),
            )),
            ..base.clone()
        },
        PathFact {
            media_mount: Some(mount(None, None, None)),
            ..base.clone()
        },
        PathFact {
            media_mount: Some(mount(Some("x"), None, None)),
            ..base.clone()
        },
        PathFact {
            media_mount: Some(mount(None, Some(false), None)),
            ..base.clone()
        },
        PathFact {
            media_mount: Some(mount(None, Some(true), None)),
            ..base.clone()
        },
        PathFact {
            media_mount: Some(mount(None, None, Some(false))),
            ..base.clone()
        },
        PathFact {
            media_mount: Some(mount(None, None, Some(true))),
            ..base.clone()
        },
    ];
    let mut keys: Vec<u64> = variants
        .into_iter()
        .map(|p| object_key(&ObjectFacts::new().with_path(p), &vars, &seed))
        .collect();
    keys.push(object_key(&ObjectFacts::new(), &vars, &seed));
    let n = keys.len();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(
        keys.len(),
        n,
        "two different path facts share an object key"
    );
}
