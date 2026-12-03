//! Candidate index and lazy fact protocol tests (#42): indexed evaluation must match linear scan.

use palisade_core::path::VolumeMap;
use proptest::collection::vec;
use proptest::prelude::*;
use serde_json::{Value, json};

use super::super::Evaluator;
use super::*;
use crate::context::{EvaluationContext, SessionType};
use crate::decision::{Outcome, ReasonCode, TraceId};
use crate::facts::{
    PathFact, PathVariables, SignatureSource, SignerDetails, SignerFact, SignerStatus,
};
use crate::lifecycle::RuleClock;
use crate::mode::{Connectivity, DeviceState, SessionKind};
use crate::model::{
    Action, Criterion, DenyOptions, Match, Mode, OnExpire, Operator, PolicyDocument,
    PrecedenceModel, Rule, RuleId, SignerOptions, TbsPosition, Timestamp, UnknownAs,
};
use crate::unknown::VolumeKind;
use crate::validate::ValidatedPolicy;

const TRACE: TraceId = TraceId([3; 16]);
pub(crate) const POOL_NOW: Timestamp = Timestamp(1_795_564_800);

const HASH_CHARS: [char; 3] = ['a', 'b', 'C'];
const PATHS: [&str; 4] = [
    r"C:\Tools\Sub\tool.exe",
    r"C:\Program Files\App\app.exe",
    r"\\srv\share\x.exe",
    r"C:\Windows\System32\cmd.exe",
];
const PUBLISHERS: [&str; 3] = ["Example Ltd", "EXAMPLE LTD", "Other Corp"];
const PRODUCTS: [&str; 3] = ["Suite", "suite", "Tool"];
const SIDS: [&str; 3] = ["S-1-5-32-544", "s-1-5-21-1-2-3-1001", "S-1-5-18"];

fn hex(c: char, n: usize) -> String {
    std::iter::repeat_n(c, n).collect()
}

fn pool_value(field: Field, k: usize) -> String {
    let i = k % 3;
    match field.class() {
        FieldClass::Hash { hex_len } => hex(HASH_CHARS[i], hex_len),
        FieldClass::Path => {
            let p = PATHS[k % PATHS.len()];
            match (field, i) {
                (Field::PathDirectory, _) | (_, 1) => {
                    p.rsplit_once('\\').map_or(p, |(d, _)| d).into()
                }
                (_, 2) => p.to_lowercase(),
                _ => p.into(),
            }
        }
        FieldClass::FileName if field == Field::PathExtension => ["exe", "EXE", "dll"][i].into(),
        FieldClass::FileName => ["tool.exe", "APP.EXE", "cmd.exe"][i].into(),
        FieldClass::Text if field == Field::SignerPublisher => PUBLISHERS[i].into(),
        FieldClass::Text => PRODUCTS[i].into(),
        FieldClass::Sid | FieldClass::PrincipalSet => SIDS[i].into(),
        FieldClass::Version => ["10.0", "1.2.3.4", "10.0.0.1"][i].into(),
        FieldClass::TagSet => ["a", "b", "c"][i].into(),
        FieldClass::SessionType => ["console", "rdp", "service"][i].into(),
        FieldClass::PrincipalName => [r"DOM\user", r"DOM\admin", r"X\y"][i].into(),
        FieldClass::Bool | FieldClass::Presence => String::new(),
        FieldClass::ProbeValue => ["1", "2", "3"][i].into(),
        FieldClass::Number => ["19045", "22000", "22631"][i].into(),
        FieldClass::IntegrityLevel => ["low", "medium", "high"][i].into(),
        FieldClass::DistinguishedName => [
            "OU=A,DC=corp,DC=example",
            "OU=B,OU=A,DC=corp,DC=example",
            "OU=C,DC=corp,DC=example",
        ][i]
            .into(),
        FieldClass::Ip | FieldClass::IpSet => ["10.0.0.1", "10.0.0.2", "192.168.1.1"][i].into(),
        FieldClass::MacSet => [
            "aa:bb:cc:00:00:01",
            "aa:bb:cc:00:00:02",
            "aa:bb:cc:00:00:03",
        ][i]
            .into(),
        FieldClass::NameSet => ["corp.example.org", "corporate", "home"][i].into(),
        FieldClass::Weekday => ["mon", "wed", "sun"][i].into(),
        FieldClass::TimeOfDay => ["08:00", "12:00", "18:00"][i].into(),
        FieldClass::Date => ["2026-01-01", "2026-06-01", "2026-12-31"][i].into(),
        FieldClass::Digest => hex(HASH_CHARS[i], 64),
        FieldClass::Guid => [
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}",
            "12345678-9abc-def0-1234-56789abcdef0",
            "{00000000-0000-0000-0000-000000000001}",
        ][i]
            .into(),
        FieldClass::OidSet => [
            "1.3.6.1.5.5.7.3.3",
            "1.3.6.1.4.1.311.10.3.6",
            "1.3.6.1.5.5.7.3.1",
        ][i]
            .into(),
    }
}

fn pool_criterion() -> impl Strategy<Value = Criterion> {
    let common = proptest::sample::select(vec![
        Field::HashSha256,
        Field::HashSha1,
        Field::PathFull,
        Field::PathDirectory,
        Field::PathFileName,
        Field::PathExtension,
        Field::SignerPublisher,
        Field::SignerLeafThumbprint,
        Field::SignerTbsHash,
        Field::MetaProductName,
        Field::MetaFileVersion,
        Field::UserSid,
        Field::UserGroups,
        Field::SessionType,
        Field::UserIsAdmin,
    ]);
    let field = prop_oneof![4 => common, 1 => proptest::sample::select(Field::ALL.to_vec())];
    (
        field,
        any::<prop::sample::Index>(),
        vec(0usize..6, 1..3),
        0usize..5,
    )
        .prop_map(|(field, op, ks, pos)| {
            let ops: Vec<Operator> = Operator::ALL
                .iter()
                .copied()
                .filter(|o| {
                    o.applies_to(field.class())
                        && !o.is_regex()
                        && (!o.is_version() || field.class() == FieldClass::Version)
                })
                .collect();
            let operator = *op.get(&ops);
            let (min, max) = operator.value_count();
            let mut values: Vec<String> = ks.iter().map(|k| pool_value(field, *k)).collect();
            values.truncate(max);
            while values.len() < min {
                values.push(pool_value(field, values.len()));
            }
            if operator == Operator::Wildcard && field.class() == FieldClass::Path {
                for v in &mut values {
                    if let Some((dir, _)) = v.rsplit_once('\\') {
                        *v = format!(r"{dir}\*.exe");
                    }
                }
            }
            if operator == Operator::VersionBetween {
                values.sort_by_key(|v| crate::ops::Version::parse_strict(v));
            } else if operator.value_count() == (2, 2) {
                values.sort_by_key(|v| (0..6).find(|k| pool_value(field, *k) == *v));
                values.dedup();
                while values.len() < 2 {
                    values.push(pool_value(field, 2));
                }
            }
            let mut c = Criterion::new(field, operator, values);
            if field.is_probe() {
                c.target = Some(
                    match field {
                        Field::EnvVar => "X",
                        Field::FsFile | Field::FsFolder => r"C:\X",
                        _ => r"HKLM\Software\X",
                    }
                    .into(),
                );
            }
            if field == Field::SignerTbsHash && pos < 4 {
                c.signer = Some(Box::new(SignerOptions {
                    position: Some(
                        [
                            TbsPosition::Leaf,
                            TbsPosition::Leaf,
                            TbsPosition::Root,
                            TbsPosition::Any,
                        ][pos],
                    ),
                    ..Default::default()
                }));
            }
            c
        })
}

fn pool_tree() -> impl Strategy<Value = Match> {
    let leaf = pool_criterion().prop_map(Match::Criterion);
    let inner = leaf.prop_recursive(1, 4, 2, |inner| {
        prop_oneof![
            vec(inner.clone(), 1..3).prop_map(Match::All),
            vec(inner.clone(), 1..3).prop_map(Match::Any),
            inner.prop_map(|m| Match::Not(Box::new(m))),
        ]
    });
    let simple_id = prop_oneof![
        (0usize..3).prop_map(|k| (
            Field::HashSha256,
            Operator::Equals,
            pool_value(Field::HashSha256, k)
        )),
        (0usize..3).prop_map(|k| (
            Field::SignerPublisher,
            Operator::Equals,
            pool_value(Field::SignerPublisher, k)
        )),
        (0usize..6).prop_map(|k| (
            Field::PathFull,
            Operator::StartsWith,
            pool_value(Field::PathFull, k)
        )),
        (0usize..6).prop_map(|k| (
            Field::PathDirectory,
            Operator::Equals,
            pool_value(Field::PathDirectory, k)
        )),
        (0usize..4, 0usize..3).prop_map(|(k, form)| {
            let p = PATHS[k];
            let dir = p.rsplit_once('\\').map_or(p, |(d, _)| d);
            let pat = match form {
                0 => format!(r"{dir}\*.exe"),
                1 => format!(r"{dir}\**"),
                _ => format!(r"{}?\*", &dir[..dir.len() - 1]),
            };
            (Field::PathFull, Operator::Wildcard, pat)
        }),
    ];
    let identity = prop_oneof![
        5 => simple_id.prop_map(|(f, o, v)| Match::Criterion(Criterion::new(f, o, [v]))),
        1 => (0usize..3).prop_map(|k| {
            let mut c = Criterion::new(Field::SignerTbsHash, Operator::Equals, [hex(HASH_CHARS[k], 64)]);
            c.signer = Some(Box::new(SignerOptions { position: Some(TbsPosition::Leaf), ..Default::default() }));
            Match::Criterion(c)
        }),
    ];
    let anchor = prop_oneof![3 => identity.clone(), 2 => vec(identity, 2..3).prop_map(Match::Any)];
    (anchor, vec(inner, 0..2), any::<bool>()).prop_map(|(anchor, mut children, last)| {
        if last {
            children.push(anchor);
        } else {
            children.insert(0, anchor);
        }
        Match::All(children)
    })
}

#[derive(Clone, Debug)]
pub(crate) struct PoolFacts {
    pub(crate) facts: ObjectFacts,
    pub(crate) context: EvaluationContext,
}

pub(crate) fn pool_facts() -> impl Strategy<Value = PoolFacts> {
    (
        (
            proptest::option::weighted(0.8, 0usize..3),
            proptest::option::of(0usize..3),
            proptest::option::weighted(
                0.9,
                (
                    0usize..6,
                    proptest::option::weighted(0.7, any::<bool>()),
                    proptest::bool::weighted(0.2),
                ),
            ),
        ),
        (
            proptest::option::weighted(0.8, vec((0usize..3, 0usize..4), 0..3)),
            proptest::option::of(0usize..3),
            proptest::option::of(0usize..3),
        ),
        (
            proptest::option::of(0usize..3),
            proptest::option::of(vec(0usize..3, 0..3)),
            proptest::option::of(0usize..3),
            proptest::option::of(any::<bool>()),
        ),
    )
        .prop_map(
            |((sha, sha1, path), (signers, product, version), (sid, groups, session, admin))| {
                let mut facts = ObjectFacts::new();
                if let Some(k) = sha {
                    facts.set(Field::HashSha256, pool_value(Field::HashSha256, k));
                }
                if let Some(k) = sha1 {
                    facts.set(Field::HashSha1, pool_value(Field::HashSha1, k));
                }
                if let Some((k, writable, alias)) = path {
                    let mut fact = PathFact::new(PATHS[k % PATHS.len()], &VolumeMap::new());
                    fact.user_writable = writable;
                    if k % 5 != 4 {
                        fact.volume = Some(VolumeKind::Fixed);
                    }
                    if alias {
                        fact.alias =
                            Some(palisade_core::path::normalize(PATHS[(k + 1) % PATHS.len()]));
                    }
                    fact.fold_unknown = k % PATHS.len() == 2 || k == 5;
                    facts.path = Some(fact);
                }
                if let Some(list) = signers {
                    facts.signers = Some(
                        list.into_iter()
                            .map(|(p, status)| {
                                let h = hex(HASH_CHARS[p], 64);
                                SignerFact {
                                    status: [
                                        SignerStatus::Valid,
                                        SignerStatus::CatalogSigned,
                                        SignerStatus::Revoked,
                                        SignerStatus::Expired,
                                    ][status],
                                    source: SignatureSource::Embedded,
                                    publisher: Some(PUBLISHERS[p].into()),
                                    issuer: None,
                                    leaf_thumbprint_sha256: Some(h.clone()),
                                    details: SignerDetails {
                                        leaf_tbs_hash: Some(if p == 1 {
                                            h.to_ascii_uppercase()
                                        } else {
                                            h
                                        }),
                                        ..Default::default()
                                    },
                                }
                            })
                            .collect(),
                    );
                }
                if let Some(k) = product {
                    facts.set(Field::MetaProductName, PRODUCTS[k]);
                }
                if let Some(k) = version {
                    facts.set(Field::MetaFileVersion, ["10.0", "1.2.3.4", "garbage"][k]);
                }
                let mut context = EvaluationContext::new();
                context.user.sid = sid.map(|k| SIDS[k].into());
                context.user.groups =
                    groups.map(|g| g.into_iter().map(|k| SIDS[k].into()).collect());
                context.session.session_type = session
                    .map(|k| [SessionType::Console, SessionType::Rdp, SessionType::Service][k]);
                context.user.is_admin = admin;
                PoolFacts { facts, context }
            },
        )
}

pub(crate) fn pool_document() -> impl Strategy<Value = ValidatedPolicy> {
    (
        crate::model::arbitrary::document(),
        vec(pool_tree(), 64),
        4usize..16,
        any::<u16>(),
    )
        .prop_filter_map("valid", |(mut doc, trees, copies, salt)| {
            let (mut trees, mut n) = (trees.into_iter().cycle(), 0u32);
            for set in &mut doc.rule_sets {
                let base = std::mem::take(&mut set.rules);
                for k in 0..copies {
                    for rule in &base {
                        let mut rule = rule.clone();
                        n += 1;
                        let mut id = *rule.id.0.as_bytes();
                        id[0..2].copy_from_slice(&salt.to_be_bytes());
                        id[2..6].copy_from_slice(&n.to_be_bytes());
                        rule.id = RuleId(palisade_core::Uuid7::from_bytes(id)?);
                        rule.display_id = None;
                        rule.match_ = trees.next()?;
                        rule.enabled = k % 5 != 4;
                        let day = |d: i64| Timestamp(POOL_NOW.0 + d * 86_400);
                        let converts = !set.mandatory;
                        let (from, to, audit) = match n % 7 {
                            1 => (None, Some(-3), false),
                            2 => (Some(3), None, false),
                            3 => (Some(-5), Some(5), false),
                            4 => (None, Some(0), converts),
                            5 => (Some(-2), Some(2), converts),
                            _ => (None, None, false),
                        };
                        rule.activates_at = from.map(day);
                        rule.expires_at = to.map(day);
                        if audit {
                            rule.on_expire = OnExpire::ConvertToAudit;
                        }
                        if let Action::Deny(o) = &mut rule.action
                            && k % 3 == 0
                        {
                            o.unknown_as = UnknownAs::Match;
                        }
                        set.rules.push(rule);
                    }
                }
            }
            let validated = doc.validate().ok()?;
            Some(if salt % 4 == 0 {
                validated
                    .with_system_baseline(&crate::unknown::baseline::SystemBaseline {
                        publishers: vec![PUBLISHERS[0].into()],
                        writable_dirs: Vec::new(),
                    })
                    .ok()?
            } else {
                validated
            })
        })
}

pub(crate) fn rule_clock() -> impl Strategy<Value = Option<RuleClock>> {
    proptest::option::weighted(0.8, (-8i64..8, 0i64..4, any::<bool>())).prop_map(|c| {
        c.map(|(now, lag, anchored)| {
            let (now, floor) = (
                Timestamp(POOL_NOW.0 + now * 86_400),
                Timestamp(POOL_NOW.0 + (now - lag) * 86_400),
            );
            if anchored {
                RuleClock {
                    now,
                    floor,
                    anchored: true,
                }
            } else {
                RuleClock::offline_started(now, floor)
            }
        })
    })
}

pub(crate) fn state() -> impl Strategy<Value = DeviceState> {
    (
        proptest::sample::select(vec![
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
        proptest::bool::weighted(0.1),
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

pub(crate) fn variables() -> PathVariables {
    PathVariables::new().with(PathVariable::ProgramFiles, &[r"C:\Program Files"])
}
pub(crate) fn subject<'a>(
    t: ObjectType,
    pool: &'a PoolFacts,
    variables: &'a PathVariables,
) -> Subject<'a> {
    Subject {
        object_type: t,
        facts: &pool.facts,
        variables,
        context: &pool.context,
    }
}
pub(crate) fn type_of(policy: &ValidatedPolicy, pick: prop::sample::Index) -> ObjectType {
    let types: Vec<ObjectType> = policy
        .document()
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .flat_map(|r| {
            if r.object_types.is_empty() {
                ObjectType::ALL.to_vec()
            } else {
                r.object_types.clone()
            }
        })
        .collect();
    if types.is_empty() {
        ObjectType::Executable
    } else {
        *pick.get(&types)
    }
}
pub(crate) fn restrict(pool: &PoolFacts, computed: FactSet) -> PoolFacts {
    let mut facts = ObjectFacts::new();
    for field in Field::ALL {
        if let Some(v) = pool.facts.get(field)
            && computed.contains(FactSet::of_field(field))
        {
            facts.set(field, v);
        }
    }
    if computed.contains(FactSet::SIGNERS) {
        facts.signers.clone_from(&pool.facts.signers);
    }
    facts.path = pool.facts.path.clone().map(|mut p| {
        if !computed.contains(FactSet::VOLUME) {
            (p.drive_type, p.bus, p.media_mount) = (None, None, None);
        }
        if !computed.contains(FactSet::PATH_ACL) {
            (p.user_writable, p.user_can_change_acl) = (None, None);
        }
        p
    });
    PoolFacts {
        facts,
        context: pool.context.clone(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn indexed_equals_linear(policy in pool_document(), pool in pool_facts(), pick in any::<prop::sample::Index>(), state in state(), clock in rule_clock()) {
        let (t, mut e, vars) = (type_of(&policy, pick), Evaluator::new(&policy).unwrap(), variables());
        if let Some(c) = clock { e.set_clock(c); }
        let s = subject(t, &pool, &vars);
        let (linear, indexed) = (e.matching_linear(&s), e.matching(&s));
        let ids = |v: &[&Compiled<'_>]| v.iter().map(|r| r.rule.id).collect::<Vec<_>>();
        prop_assert_eq!(ids(&indexed), ids(&linear));
        prop_assert_eq!(&e.evaluate(&s, TRACE), &e.evaluate_linear(&s, TRACE));
        prop_assert_eq!(e.evaluate_in(&s, &state, TRACE), Some(e.decide_in(&s, &linear, &state, TRACE)));
    }

    #[test]
    fn need_facts_rounds(policy in pool_document(), pool in pool_facts(), pick in any::<prop::sample::Index>(), state in state(), clock in rule_clock()) {
        let (t, mut e, vars) = (type_of(&policy, pick), Evaluator::new(&policy).unwrap(), variables());
        if let Some(c) = clock { e.set_clock(c); }
        let want = e.evaluate_in(&subject(t, &pool, &vars), &state, TRACE);
        let (mut computed, mut asked, mut rounds, mut last_round) = (FactSet::CHEAP, FactSet::EMPTY, 0, 0);
        loop {
            let partial = restrict(&pool, computed);
            let s = subject(t, &partial, &vars);
            match e.evaluate_with(&s, computed, &state, TRACE) {
                Ok(d) => {
                    let record = |d: &Option<crate::decision::Decision>| {
                        let mut v = serde_json::to_value(d).unwrap();
                        if policy.document().policy.unknown.by_location.is_empty() && let Some(u) = v.get_mut("unknown").and_then(|u| u.as_object_mut()) {
                            u.remove("locations");
                            for (key, acl) in [("unknown_locations", "user_writable_other"), ("missing_facts", "user_writable")] {
                                if let Some(list) = u.get_mut(key).and_then(|l| l.as_array_mut()) { list.retain(|x| x != acl); }
                            }
                        }
                        v
                    };
                    prop_assert_eq!(record(&d), record(&want));
                    break;
                }
                Err(NeedFacts(need)) => {
                    rounds += 1;
                    prop_assert!(rounds <= 3 && !need.is_empty() && !asked.intersects(need) && !computed.intersects(need));
                    let r = need.round();
                    prop_assert!(r > 0 && FactSet::ROUNDS[r - 1].contains(need) && r > last_round);
                    last_round = r;
                    let read: FactSet = e.rules.iter().enumerate()
                        .filter(|(_, c)| (c.rule.object_types.is_empty() || c.rule.object_types.contains(&t)) && c.tree_result(&s) == Tri::Unknown)
                        .map(|(i, _)| e.index.reads[i]).fold(e.after_selection(&s), FactSet::union);
                    for class in need.classes() { prop_assert!(read.contains(class), "{:?} is read by no viable rule", class); }
                    asked |= need;
                    computed |= need;
                }
            }
        }
    }
}

fn crit(field: Field, op: Operator, value: &str) -> Match {
    Match::Criterion(Criterion::new(field, op, [value]))
}
fn anchors(tree: &Match) -> Option<Vec<Field>> {
    tree_anchor(tree).map(|a| a.iter().map(LeafAnchor::field).collect())
}

fn doc(rules: Vec<Value>, mandatory: Vec<Value>) -> ValidatedPolicy {
    let j = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Index", "revision": 1, "mode": "enforce",
            "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"]},
        "rule_sets": [
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Rules", "kind": "mixed", "rules": rules},
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002", "name": "Mandatory", "kind": "blocklist", "mandatory": true, "rules": mandatory},
        ],
    });
    PolicyDocument::from_json(&j.to_string())
        .unwrap()
        .validate()
        .unwrap_or_else(|e| panic!("{e:#?}"))
}
fn rule_json(n: u32, field: &str, op: &str, value: &str, action: &str) -> Value {
    json!({"id": format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61"), "name": format!("Rule {n}"), "object_types": ["executable"],
        "match": {"criterion": {"field": field, "operator": op, "values": [value]}}, "action": {"type": action}})
}
fn one_rule(field: &str, op: &str, value: &str, action: &str) -> ValidatedPolicy {
    doc(vec![rule_json(1, field, op, value, action)], vec![])
}
fn exe_facts(sha: Option<char>, path: &str, writable: Option<bool>) -> ObjectFacts {
    let mut f = ObjectFacts::new();
    if let Some(c) = sha {
        f.set(Field::HashSha256, hex(c, 64));
    }
    let mut p = PathFact::new(path, &VolumeMap::new()).with_volume(VolumeKind::Fixed);
    p.user_writable = writable;
    f.with_path(p)
}
fn signer_fact(publisher: &str, source: SignatureSource, leaf_tbs: Option<&str>) -> SignerFact {
    SignerFact {
        status: SignerStatus::Valid,
        source,
        publisher: Some(publisher.into()),
        issuer: None,
        leaf_thumbprint_sha256: None,
        details: SignerDetails {
            leaf_tbs_hash: leaf_tbs.map(str::to_owned),
            ..Default::default()
        },
    }
}
fn evaluate_with(
    policy: &ValidatedPolicy,
    facts: &ObjectFacts,
    computed: FactSet,
) -> Result<Option<crate::decision::Decision>, NeedFacts> {
    let (e, context, variables) = (
        Evaluator::new(policy).unwrap(),
        EvaluationContext::new(),
        PathVariables::new(),
    );
    e.evaluate_with(
        &Subject {
            object_type: ObjectType::Executable,
            facts,
            variables: &variables,
            context: &context,
        },
        computed,
        &DeviceState::of(&policy.document().policy),
        TRACE,
    )
}
fn eval_ok(
    policy: &ValidatedPolicy,
    facts: &ObjectFacts,
    computed: FactSet,
) -> crate::decision::Decision {
    evaluate_with(policy, facts, computed).unwrap().unwrap()
}

#[test]
fn tree_anchors_and_rule_reads() {
    let (hash, publisher, path, regex, product) = (
        crit(Field::HashSha256, Operator::Equals, &hex('a', 64)),
        crit(Field::SignerPublisher, Operator::Equals, "X"),
        crit(Field::PathFull, Operator::StartsWith, r"C:\x"),
        crit(Field::MetaProductName, Operator::Regex, "x.*"),
        crit(Field::MetaProductName, Operator::Equals, "P"),
    );
    assert_eq!(
        anchors(&Match::All(vec![
            path.clone(),
            publisher.clone(),
            regex.clone()
        ])),
        Some(vec![Field::PathFull])
    );
    assert_eq!(
        anchors(&Match::All(vec![publisher, product])),
        Some(vec![Field::SignerPublisher])
    );
    assert_eq!(
        anchors(&Match::All(vec![regex.clone(), hash.clone()])),
        Some(vec![Field::HashSha256])
    );
    assert_eq!(
        anchors(&Match::Any(vec![hash.clone(), path])),
        Some(vec![Field::HashSha256, Field::PathFull])
    );
    assert_eq!(
        anchors(&Match::Any(vec![hash.clone(), regex.clone()])),
        None
    );
    assert_eq!(
        (anchors(&Match::Not(Box::new(hash))), anchors(&regex)),
        (None, None)
    );

    let mut rule: Rule =
        serde_json::from_value(rule_json(1, "path.full", "equals", r"C:\a", "allow")).unwrap();
    assert_eq!(reads(&rule), FactSet::PATH | FactSet::PATH_ACL);
    rule.action = Action::Deny(DenyOptions::default());
    assert_eq!(reads(&rule), FactSet::PATH);
}

#[test]
fn lazy_fact_requests_respect_candidates_rounds_and_declared_unknowns() {
    // No matching candidate needs no expensive fact.
    let d = eval_ok(
        &one_rule("path.directory", "starts_with", r"C:\Allowed", "allow"),
        &exe_facts(None, r"D:\Other\x.exe", None),
        FactSet::CHEAP,
    );
    assert!(d.outcome() == Outcome::Blocked && d.matched_rule().is_none());

    // Hash rule requests hash first, then signers for mandatory deny.
    let p = doc(
        vec![rule_json(
            1,
            "hash.sha256",
            "equals",
            &hex('a', 64),
            "allow",
        )],
        vec![rule_json(
            2,
            "signer.publisher",
            "equals",
            "Bad Ltd",
            "deny",
        )],
    );
    assert_eq!(
        evaluate_with(&p, &exe_facts(None, r"C:\x.exe", None), FactSet::CHEAP),
        Err(NeedFacts(FactSet::hash(Field::HashSha256)))
    );
    let f = exe_facts(Some('a'), r"C:\x.exe", None);
    assert_eq!(
        evaluate_with(&p, &f, FactSet::CHEAP),
        Err(NeedFacts(FactSet::SIGNERS))
    );
    assert_eq!(
        eval_ok(&p, &f.with_signers(vec![]), FactSet::CHEAP).outcome(),
        Outcome::Allowed
    );

    // Bus rule requests VOLUME (round 3).
    let p = one_rule("path.bus", "equals", "usb", "deny");
    let mut f = exe_facts(None, r"E:\Tools\a.exe", None);
    f.path.as_mut().unwrap().volume = None;
    let NeedFacts(needed) = evaluate_with(&p, &f, FactSet::CHEAP).unwrap_err();
    assert_eq!((needed, needed.round()), (FactSet::VOLUME, 3));
    f.path.as_mut().unwrap().bus = Some("usb".into());
    assert_eq!(
        eval_ok(&p, &f, FactSet::CHEAP | needed).reason_code(),
        ReasonCode::ExplicitDeny
    );
    let path = f.path.as_mut().unwrap();
    path.volume = Some(VolumeKind::Removable);
    path.drive_type = Some("removable".into());
    assert_eq!(
        eval_ok(&p, &f, FactSet::CHEAP).reason_code(),
        ReasonCode::ExplicitDeny
    );

    // Path allow needs ACL only when prefix matches; path deny does not; declared missing hash stays unknown.
    let p_allow = one_rule("path.directory", "starts_with", r"C:\Tools", "allow");
    assert_eq!(
        evaluate_with(
            &p_allow,
            &exe_facts(None, r"C:\Tools\a.exe", None),
            FactSet::CHEAP
        ),
        Err(NeedFacts(FactSet::PATH_ACL))
    );
    assert_eq!(
        eval_ok(
            &p_allow,
            &exe_facts(None, r"C:\Tools\a.exe", Some(false)),
            FactSet::CHEAP
        )
        .outcome(),
        Outcome::Allowed
    );
    assert_eq!(
        eval_ok(
            &one_rule("path.directory", "starts_with", r"C:\Tools", "deny"),
            &exe_facts(None, r"C:\Tools\a.exe", None),
            FactSet::CHEAP
        )
        .reason_code(),
        ReasonCode::ExplicitDeny
    );
    assert!(
        eval_ok(
            &one_rule("hash.sha256", "equals", &hex('a', 64), "allow"),
            &exe_facts(None, r"C:\x.exe", None),
            FactSet::CHEAP | FactSet::HASHES
        )
        .matched_rule()
        .is_none()
    );
}

#[test]
fn selection_applies_scopes_activity_and_safety_critical() {
    let mut scoped = rule_json(1, "hash.sha256", "equals", &hex('a', 64), "allow");
    scoped["scope"] = json!({"sessions": {"types": ["console"]}});
    let mut expired = rule_json(2, "hash.sha256", "equals", &hex('b', 64), "allow");
    expired["expires_at"] = json!("2000-01-01T00:00:00Z");
    let critical = json!({
        "id": "01936b2e-0003-7b3d-9f21-0a1b2c3d4e61", "name": "Vulnerable", "object_types": ["executable"],
        "match": {"all": [
            {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Vulnerable Ltd"], "safety_critical": true}},
            {"criterion": {"field": "meta.file_version", "operator": "version_lt", "values": ["3.2"], "safety_critical": true}},
        ]}, "action": {"type": "deny"},
    });
    let p = doc(vec![scoped, expired], vec![critical]);
    let (e, vars, state) = (
        Evaluator::new(&p)
            .unwrap()
            .at(RuleClock::at(Timestamp(1_800_000_000))),
        PathVariables::new(),
        DeviceState::of(&p.document().policy),
    );
    let decide = |facts: &ObjectFacts, context: &EvaluationContext| {
        let s = Subject {
            object_type: ObjectType::Executable,
            facts,
            variables: &vars,
            context,
        };
        let indexed = e
            .evaluate_with(&s, FactSet::ALL, &state, TRACE)
            .unwrap()
            .unwrap();
        assert_eq!(indexed, e.evaluate_in(&s, &state, TRACE).unwrap());
        let (linear, notes) = e.matching_with_notes(&s);
        assert_eq!(
            e.matching(&s).iter().map(|r| r.rule.id).collect::<Vec<_>>(),
            linear.iter().map(|r| r.rule.id).collect::<Vec<_>>()
        );
        assert_eq!(indexed.scope_notes(), notes.iter().collect::<Vec<_>>());
        indexed
    };
    let (mut console, mut rdp) = (EvaluationContext::new(), EvaluationContext::new());
    console.session.session_type = Some(SessionType::Console);
    rdp.session.session_type = Some(SessionType::Rdp);
    let signed = |f: ObjectFacts| {
        f.with_signers(vec![signer_fact(
            "Example Ltd",
            SignatureSource::Embedded,
            None,
        )])
    };
    let a = signed(exe_facts(Some('a'), r"C:\Tools\a.exe", Some(false)));
    assert_eq!(decide(&a, &console).outcome(), Outcome::Allowed);
    assert_ne!(decide(&a, &rdp).outcome(), Outcome::Allowed);
    assert!(
        decide(
            &signed(exe_facts(Some('b'), r"C:\Tools\b.exe", Some(false))),
            &console
        )
        .matched_rule()
        .is_none()
    );
    assert_eq!(
        decide(
            &exe_facts(Some('c'), r"C:\Tools\c.exe", Some(false)),
            &console
        )
        .reason_code(),
        ReasonCode::MandatoryDeny
    );
}

#[test]
fn index_probes_hashes_wildcards_fail_closed_variables_principals_and_tbs() {
    let (v_empty, ctx_empty) = (PathVariables::new(), EvaluationContext::new());
    fn sub<'a>(
        facts: &'a ObjectFacts,
        vars: &'a PathVariables,
        ctx: &'a EvaluationContext,
    ) -> Subject<'a> {
        Subject {
            object_type: ObjectType::Executable,
            facts,
            variables: vars,
            context: ctx,
        }
    }

    // 2,000 hash rules * 25 digests = 50,000 keys, single probe.
    let rules = (0..2000u32).map(|n| {
        let vals: Vec<String> = (0..25u32).map(|k| format!("{:064x}", u64::from(n) * 25 + u64::from(k))).collect();
        json!({"id": format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61"), "name": format!("Rule {n}"),
            "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": vals}}, "action": {"type": "allow"}})
    }).collect();
    let p = doc(rules, vec![]);
    let e = Evaluator::new(&p).unwrap();
    let st = e.index_stats();
    assert_eq!(
        (
            st.indexed_rules,
            st.always_eval,
            st.keys,
            e.required_facts().hash_eagerly()
        ),
        (2000, 0, 50_000, true)
    );
    let d = eval_ok(
        &p,
        &ObjectFacts::new().with(Field::HashSha256, format!("{:064X}", 1234 * 25 + 7)),
        FactSet::CHEAP,
    );
    assert_eq!(
        (d.outcome(), d.matched_rule().map(|r| r.rule_id.to_string())),
        (
            Outcome::Allowed,
            Some(format!("01936b2e-{:04x}-7b3d-9f21-0a1b2c3d4e61", 1234))
        )
    );

    // Wildcards, malformed digests, and fail-closed denies.
    let f_tool = exe_facts(None, r"C:\Tools\Sub\tool.exe", None);
    for pat in [
        r"C:\Tools\*\*.exe",
        r"C:\Tools\Su?\tool.exe",
        r"C:\Tools\**",
        r"C:\To*\Sub\tool.exe",
    ] {
        let p = one_rule("path.full", "wildcard", pat, "deny");
        let e = Evaluator::new(&p).unwrap();
        assert_eq!(
            (
                e.index_stats().indexed_rules,
                e.matching(&sub(&f_tool, &v_empty, &ctx_empty)).len()
            ),
            (1, 1),
            "{pat}"
        );
    }
    assert!(
        eval_ok(
            &one_rule("hash.sha256", "equals", &hex('a', 64), "allow"),
            &ObjectFacts::new().with(Field::HashSha256, "zz"),
            FactSet::CHEAP
        )
        .matched_rule()
        .is_none()
    );

    let fc = doc(
        vec![
            json!({"id": "01936b2e-0001-7b3d-9f21-0a1b2c3d4e61", "name": "Fail closed", "object_types": ["executable"],
        "match": {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Bad"]}}, "action": {"type": "deny", "unknown_as": "match"}}),
        ],
        vec![],
    );
    assert_eq!(Evaluator::new(&fc).unwrap().index_stats().always_eval, 1);
    assert_eq!(
        eval_ok(
            &fc,
            &exe_facts(None, r"C:\x.exe", None),
            FactSet::CHEAP | FactSet::SIGNERS
        )
        .reason_code(),
        ReasonCode::ExplicitDeny
    );

    // Path variables, UNC drive aliases, and indexed principal rules.
    let p_pf = one_rule("path.full", "starts_with", r"%PROGRAMFILES%\App", "deny");
    let e = Evaluator::new(&p_pf).unwrap();
    let f_pf = exe_facts(None, r"C:\Program Files\App\a.exe", None);
    assert_eq!(
        (
            e.matching(&sub(&f_pf, &variables(), &ctx_empty)).len(),
            e.matching(&sub(&f_pf, &v_empty, &ctx_empty)).len()
        ),
        (1, 0)
    );

    let p_unc = one_rule("path.directory", "equals", r"\\srv\share", "deny");
    let e = Evaluator::new(&p_unc).unwrap();
    let mut f_unc = exe_facts(None, r"Z:\x.exe", None);
    f_unc.path.as_mut().unwrap().alias = Some(palisade_core::path::normalize(r"\\srv\share\x.exe"));
    let s = sub(&f_unc, &v_empty, &ctx_empty);
    assert_eq!((e.matching(&s).len(), e.matching_linear(&s).len()), (1, 1));

    let admins = doc(
        vec![
            json!({"id": "01936b2e-0001-7b3d-9f21-0a1b2c3d4e61", "name": "Admins", "object_types": ["executable"],
        "match": {"all": [{"criterion": {"field": "path.directory", "operator": "starts_with", "values": ["C:\\Tools"]}},
            {"criterion": {"field": "user.groups", "operator": "member_of", "values": ["S-1-5-32-544"]}}]}, "action": {"type": "deny"}}),
        ],
        vec![],
    );
    let (e, f_tools, mut ctx) = (
        Evaluator::new(&admins).unwrap(),
        exe_facts(None, r"C:\Tools\a.exe", None),
        EvaluationContext::new(),
    );
    assert_eq!(e.matching(&sub(&f_tools, &v_empty, &ctx)).len(), 0);
    ctx.user.groups = Some(vec!["s-1-5-32-544".into()]);
    assert_eq!(e.matching(&sub(&f_tools, &v_empty, &ctx)).len(), 1);

    // Leaf TBS hash indexed; CA-position TBS hashes go to always_eval.
    let tbs = |pos: &str| {
        doc(
            vec![
                json!({"id": "01936b2e-0001-7b3d-9f21-0a1b2c3d4e61", "name": "T",
        "match": {"criterion": {"field": "signer.tbs_hash", "operator": "equals", "values": ["AB".repeat(32)], "signer": {"position": pos}}}, "action": {"type": "deny"}}),
            ],
            vec![],
        )
    };
    let leaf = tbs("leaf");
    let e = Evaluator::new(&leaf).unwrap();
    assert_eq!(
        (e.index_stats().indexed_rules, e.index_stats().always_eval),
        (1, 0)
    );
    for pos in ["root", "intermediate", "any"] {
        assert_eq!(
            Evaluator::new(&tbs(pos)).unwrap().index_stats().always_eval,
            1,
            "{pos}"
        );
    }
    let vars = variables();
    for (hash, matches) in [
        (Some("ab".repeat(32)), true),
        (Some("AB".repeat(32)), true),
        (Some("cd".repeat(32)), false),
        (Some("not a digest".into()), false),
        (None, false),
    ] {
        let pool = PoolFacts {
            facts: ObjectFacts::new().with_signers(vec![signer_fact(
                "Example Ltd",
                SignatureSource::Embedded,
                hash.as_deref(),
            )]),
            context: EvaluationContext::new(),
        };
        let s = subject(ObjectType::Executable, &pool, &vars);
        let (linear, indexed): (Vec<_>, Vec<_>) = (
            e.matching_linear(&s).iter().map(|r| r.rule.id).collect(),
            e.matching(&s).iter().map(|r| r.rule.id).collect(),
        );
        assert_eq!(
            (&indexed, indexed.len() == 1, e.evaluate(&s, TRACE)),
            (&linear, matches, e.evaluate_linear(&s, TRACE)),
            "{hash:?}"
        );
    }
}

#[test]
fn every_policy_model_agrees_on_a_large_policy() {
    let rules: Vec<Value> = (0..60u32)
        .map(|n| {
            let (field, op, val) = match n % 6 {
                0 => (
                    "hash.sha256",
                    "equals",
                    hex(HASH_CHARS[(n % 3) as usize], 64),
                ),
                1 => (
                    "signer.publisher",
                    "equals",
                    PUBLISHERS[(n % 3) as usize].into(),
                ),
                2 => ("path.full", "wildcard", r"C:\Tools\*\*.exe".into()),
                3 => ("path.directory", "starts_with", r"C:\Tools".into()),
                4 => (
                    "meta.product_name",
                    "equals",
                    PRODUCTS[(n % 3) as usize].into(),
                ),
                _ => ("path.full", "equals", PATHS[(n % 4) as usize].into()),
            };
            let mut r = rule_json(
                n + 1,
                field,
                op,
                &val,
                if n % 4 == 0 { "deny" } else { "allow" },
            );
            r["order"] = (200_000 + n).into();
            r["priority"] = n.into();
            r
        })
        .collect();
    let (v, ctx) = (PathVariables::new(), EvaluationContext::new());
    for model in [
        PrecedenceModel::DenyWins,
        PrecedenceModel::AllowWins,
        PrecedenceModel::Specificity,
        PrecedenceModel::FirstMatch,
        PrecedenceModel::Priority,
    ] {
        let mut d = doc(rules.clone(), vec![]).into_document();
        d.policy.precedence_model = model;
        let p = d.validate().unwrap_or_else(|e| panic!("{e:#?}"));
        let e = Evaluator::new(&p).unwrap();
        for c in HASH_CHARS {
            for path in PATHS {
                let facts = exe_facts(Some(c), path, Some(false))
                    .with(Field::MetaProductName, "suite")
                    .with_signers(vec![signer_fact(
                        "example ltd",
                        SignatureSource::Catalog,
                        None,
                    )]);
                let s = Subject {
                    object_type: ObjectType::Executable,
                    facts: &facts,
                    variables: &v,
                    context: &ctx,
                };
                assert_eq!(
                    e.evaluate(&s, TRACE),
                    e.evaluate_linear(&s, TRACE),
                    "{model:?} {c} {path}"
                );
            }
        }
    }
}
