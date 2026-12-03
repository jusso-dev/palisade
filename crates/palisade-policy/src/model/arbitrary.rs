//! `proptest` strategies for generating valid policy documents and model values.

use proptest::collection::{btree_map as bmap, btree_set as bset, vec};
use proptest::option::of as opt;
use proptest::prelude::*;

use super::{
    Action, AdvancedValue, ControlLevel, Criterion, EnforcementOverride, Field, FieldClass, Match,
    Metadata, Mode, ObjectType, Operator, Os, Policy, PolicyDocument, PolicyId, PolicySettings,
    PrecedenceModel, Rule, RuleId, RuleSet, RuleSetId, RuleSetKind, ScriptKind, TimeZoneBasis,
};
use crate::schema::CURRENT;
use palisade_core::Uuid7;

const SID: &str = "[sS]-1-(0{0,2}5|0[xX]0001[0-9a-fA-F]{8})(-0{0,2}[1-3]?[0-9]{1,9}){1,5}";
const GUID: &str = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
const TAG: &str = "[a-z][a-z0-9:._-]{0,20}";

macro_rules! one_of {
    ($($v:expr),+ $(,)?) => { proptest::sample::select(vec![$($v),+]) };
}

macro_rules! strategy_struct {
    ($($ty:ident)::+ { $($f:ident : $s:expr),+ $(,)? }) => {
        ($($s,)+).prop_map(|($($f,)+)| $($ty)::+ { $($f,)+ })
    };
    ($($ty:ident)::+ { $($f:ident : $s:expr),+ , ..$rest:expr }) => {
        ($($s,)+).prop_map(|($($f,)+)| $($ty)::+ { $($f,)+ ..$rest })
    };
}

fn pick<T: Clone + core::fmt::Debug + 'static>(items: &[T]) -> impl Strategy<Value = T> {
    proptest::sample::select(items.to_vec())
}

fn pick_str<T>(all: &[T], f: impl Fn(&T) -> &str) -> BoxedStrategy<String> {
    proptest::sample::select(all.iter().map(|x| f(x).to_owned()).collect::<Vec<_>>()).boxed()
}

fn mac_addr(sep: &'static str) -> impl Strategy<Value = String> {
    any::<[u8; 6]>().prop_map(move |b| {
        b.iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(sep)
    })
}

fn tz_basis() -> impl Strategy<Value = TimeZoneBasis> {
    one_of!(
        TimeZoneBasis::DeviceLocal,
        TimeZoneBasis::Utc,
        TimeZoneBasis::UserLocal
    )
}

/// Any valid UUIDv7.
pub fn uuid7() -> impl Strategy<Value = Uuid7> {
    any::<[u8; 16]>().prop_map(|mut b| {
        b[6] = (b[6] & 0x0f) | 0x70;
        b[8] = (b[8] & 0x3f) | 0x80;
        Uuid7::from_bytes(b).unwrap_or_else(|| unreachable!("version and variant bits were set"))
    })
}

/// A valid name: printable, trimmed, 1 to 40 characters, including non-ASCII.
pub fn name() -> impl Strategy<Value = String> {
    "[A-Za-z0-9\u{e9}\u{4e2d}\u{1F6E1}][A-Za-z0-9 _./\u{e9}\u{4e2d}-]{0,38}[A-Za-z0-9]?"
        .prop_filter("trimmed", |s| s.trim() == s)
}

fn text() -> impl Strategy<Value = Option<String>> {
    opt("[ -~\n\t\u{e9}]{0,80}")
}
fn timestamp() -> impl Strategy<Value = super::Timestamp> {
    (0i64..4_102_444_800).prop_map(super::Timestamp)
}
fn date() -> impl Strategy<Value = super::Date> {
    (0i64..47_482).prop_map(super::Date)
}
fn control() -> impl Strategy<Value = ControlLevel> {
    one_of!(
        ControlLevel::Off,
        ControlLevel::Audit,
        ControlLevel::Enforce
    )
}

fn metadata() -> impl Strategy<Value = Metadata> {
    use super::{RiskRating, RuleSource};
    strategy_struct!(Metadata {
        justification: text(),
        ticket_ref: opt("[A-Z]{2,5}-[0-9]{1,6}"),
        tags: bset(TAG, 0..4).prop_map(|s| s.into_iter().collect::<Vec<_>>()),
        comment: text(),
        owner: opt("[a-z]{1,12}"),
        created_at: opt(timestamp()),
        review_by: opt(date()),
        risk_rating: opt(one_of!(
            RiskRating::Low,
            RiskRating::Medium,
            RiskRating::High
        )),
        source: opt(one_of!(
            RuleSource::Manual,
            RuleSource::Learned,
            RuleSource::Api
        )),
        ..Metadata::default()
    })
}

fn window() -> impl Strategy<
    Value = (
        Option<super::Timestamp>,
        Option<super::Timestamp>,
        super::OnExpire,
    ),
> {
    use super::{OnExpire, Timestamp};
    (
        opt(0i64..2_000_000_000),
        opt(1i64..1_000_000_000),
        one_of!(
            OnExpire::Deactivate,
            OnExpire::ConvertToAudit,
            OnExpire::DeleteAfterDays(30)
        ),
    )
        .prop_map(|(start, len, on)| {
            let expires = len.map(|l| Timestamp(start.unwrap_or(0) + l));
            (
                start.map(Timestamp),
                expires,
                if expires.is_some() {
                    on
                } else {
                    OnExpire::Deactivate
                },
            )
        })
}

fn value_for(class: FieldClass, operator: Operator) -> BoxedStrategy<String> {
    match (class, operator) {
        (FieldClass::Hash { hex_len }, _) => vec(pick(b"0123456789abcdef"), hex_len)
            .prop_map(|b| b.into_iter().map(char::from).collect())
            .boxed(),
        (FieldClass::Version, _) => "[0-9]{1,4}(\\.[0-9]{1,4}){0,3}".boxed(),
        (FieldClass::Digest, _) => {
            prop_oneof!["[0-9a-f]{40}", "[0-9a-f]{64}", "[0-9A-F]{96}"].boxed()
        }
        (FieldClass::Guid, _) => (any::<bool>(), GUID)
            .prop_map(|(braced, g)| if braced { format!("{{{g}}}") } else { g })
            .boxed(),
        (FieldClass::OidSet, _) => "[0-2](\\.[0-9]{1,5}){1,6}".boxed(),
        (FieldClass::Sid, _) => SID.boxed(),
        (FieldClass::PrincipalSet, _) => prop_oneof![
            SID,
            "[0-9a-fA-F]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        ]
        .boxed(),
        (FieldClass::TagSet, _) => TAG.boxed(),
        (FieldClass::SessionType, _) => pick_str(&crate::context::SessionType::ALL, |t| t.as_str()),
        (FieldClass::Bool | FieldClass::Presence, _) => Just(String::new()).boxed(),
        (FieldClass::ProbeValue, op) if op.is_ordered() => {
            (0u64..100_000).prop_map(|n| n.to_string()).boxed()
        }
        (FieldClass::PrincipalName, _) => "[A-Z]{1,8}\\\\[a-z0-9.]{1,12}".boxed(),
        (FieldClass::Number, _) => (0u64..100_000).prop_map(|n| n.to_string()).boxed(),
        (FieldClass::IntegrityLevel, _) => {
            pick_str(&crate::context::IntegrityLevel::ALL, |l| l.as_str())
        }
        (FieldClass::Date, _) => (1u16..=9999, 1u8..=12, 1u8..=28)
            .prop_map(|(y, m, d)| format!("{y:04}-{m:02}-{d:02}"))
            .boxed(),
        (FieldClass::DistinguishedName, _) => "(OU=[A-Za-z]{1,8},){1,3}DC=[a-z]{1,8}".boxed(),
        (FieldClass::Ip | FieldClass::IpSet, Operator::IpInCidr) => prop_oneof![
            any::<[u8; 2]>().prop_map(|b| format!("10.{}.{}.0/24", b[0], b[1])),
            Just("2001:db8::/32".to_owned()),
        ]
        .boxed(),
        (FieldClass::Ip | FieldClass::IpSet, Operator::IpBetween) => {
            (any::<u8>(), 0u8..100, 100u8..=255)
                .prop_map(|(c, a, b)| format!("192.168.{c}.{a}-{b}"))
                .boxed()
        }
        (FieldClass::Ip | FieldClass::IpSet, Operator::IpWildcard) => {
            any::<u8>().prop_map(|a| format!("10.{a}.*.*")).boxed()
        }
        (FieldClass::Ip | FieldClass::IpSet, _) => any::<[u8; 4]>()
            .prop_map(|b| std::net::Ipv4Addr::from(b).to_string())
            .boxed(),
        (FieldClass::MacSet, _) => mac_addr(":").boxed(),
        (FieldClass::NameSet, _) => "[a-z][a-z0-9.-]{0,20}".boxed(),
        (FieldClass::Weekday, _) => pick_str(&crate::context::Weekday::ALL, |d| d.as_str()),
        (FieldClass::TimeOfDay, _) => (0u16..24, 0u16..60)
            .prop_map(|(h, m)| format!("{h:02}:{m:02}"))
            .boxed(),
        (_, Operator::Regex | Operator::NotRegex) => {
            "[A-Za-z0-9]{1,10}(\\.\\*|\\+)?[A-Za-z0-9]{0,10}".boxed()
        }
        (FieldClass::Path, Operator::Wildcard | Operator::NotWildcard) => {
            "[A-Za-z]:\\\\[A-Za-z0-9 _\\\\*?.-]{1,40}".boxed()
        }
        (FieldClass::Path, Operator::Equals | Operator::NotEquals | Operator::StartsWith) => {
            prop_oneof![
                "[A-Za-z]:\\\\[A-Za-z0-9 _\\\\.-]{1,40}",
                "%(PROGRAMFILES|WINDIR|TEMP)%(\\\\[A-Za-z0-9 _-]{1,20}){0,3}",
            ]
            .boxed()
        }
        (FieldClass::Path, _) => "[A-Za-z]:\\\\[A-Za-z0-9 _\\\\.-]{1,40}".boxed(),
        (FieldClass::FileName, _) => "[A-Za-z0-9 _-]{1,30}(\\.[a-z]{1,4})?".boxed(),
        (FieldClass::Text | FieldClass::ProbeValue, _) => "[A-Za-z0-9 ,.\u{e9}-]{1,40}".boxed(),
    }
}

/// A criterion whose operator and values are valid for its field.
pub fn criterion() -> impl Strategy<Value = Criterion> {
    pick(&Field::ALL).prop_flat_map(|field| {
        let class = field.class();
        let ops: Vec<_> = Operator::ALL
            .into_iter()
            .filter(|op| op.applies_to_field(field))
            .collect();
        let case = if class.has_case() {
            opt(any::<bool>()).boxed()
        } else {
            Just(None).boxed()
        };
        (proptest::sample::select(ops), case).prop_flat_map(move |(operator, case)| {
            let (min, max) = operator.value_count();
            vec(value_for(class, operator), min..=max.min(4)).prop_map(move |mut values| {
                match operator {
                    Operator::VersionBetween => {
                        values.sort_by_key(|v| crate::ops::Version::parse_strict(v))
                    }
                    Operator::Between
                        if matches!(class, FieldClass::Number | FieldClass::ProbeValue) =>
                    {
                        values.sort_by_key(|v| v.parse::<u64>().unwrap_or(0));
                    }
                    Operator::Between if class == FieldClass::IntegrityLevel => {
                        values.sort_by_key(|v| crate::context::IntegrityLevel::from_name(v));
                    }
                    Operator::Between | Operator::DateBetween => values.sort(),
                    Operator::TimeBetween if values[0] == values[1] => {
                        values[1] = if values[0] == "00:00" {
                            "00:01"
                        } else {
                            "00:00"
                        }
                        .to_owned();
                    }
                    _ => {}
                }
                let target = match field {
                    Field::EnvVar => Some("PALISADE_TEST".to_owned()),
                    Field::RegKey | Field::RegValue => Some("HKLM\\Software\\Example".to_owned()),
                    Field::FsFile | Field::FsFolder => Some("C:\\Example\\flag".to_owned()),
                    _ => None,
                };
                Criterion {
                    case_sensitive: case,
                    target,
                    evaluate: (field.cost_class() == crate::model::CostClass::Cold)
                        .then_some(crate::model::Cadence::OncePerSession),
                    ..Criterion::new(field, operator, values)
                }
            })
        })
    })
}

/// A match tree within depth/size limits, anchored by a leading positive SHA-256 criterion.
pub fn tree() -> impl Strategy<Value = Match> {
    let inner = criterion()
        .prop_map(Match::Criterion)
        .prop_recursive(3, 12, 3, |inner| {
            prop_oneof![
                vec(inner.clone(), 1..3).prop_map(Match::All),
                vec(inner.clone(), 1..3).prop_map(Match::Any),
                inner.prop_map(|m| Match::Not(Box::new(m))),
            ]
        });
    (
        value_for(FieldClass::Hash { hex_len: 64 }, Operator::Equals),
        vec(inner, 0..3),
    )
        .prop_map(|(hash, rest)| {
            let mut children = vec![Match::Criterion(Criterion::new(
                Field::HashSha256,
                Operator::Equals,
                [hash],
            ))];
            children.extend(rest);
            Match::All(children)
        })
}

fn rule(kind: RuleSetKind, mandatory: bool) -> impl Strategy<Value = Rule> {
    let action = if mandatory {
        deny_options(false).prop_map(Action::Deny).boxed()
    } else {
        let valid: Vec<_> = super::ActionKind::ALL
            .into_iter()
            .filter(|a| a.valid_in_rule_set(kind))
            .collect();
        proptest::sample::select(valid)
            .prop_flat_map(action_strategy::action_of)
            .boxed()
    };
    let action_and_types = action.prop_flat_map(|action| {
        let (k, kill) = (
            action.kind(),
            matches!(&action, Action::Deny(o) if o.kill_running),
        );
        let valid: Vec<_> = ObjectType::ALL
            .into_iter()
            .filter(|t| {
                k.valid_for_object_type(*t)
                    && (!kill || super::ActionKind::kill_running_valid_for(*t))
            })
            .collect();
        let min = usize::from(valid.len() < ObjectType::ALL.len());
        let effects = action_strategy::effects(&action);
        (
            Just(action),
            bset(proptest::sample::select(valid), min..4),
            effects,
        )
    });
    let ovr = if mandatory {
        one_of!(
            EnforcementOverride::Inherit,
            EnforcementOverride::AlwaysEnforce
        )
        .boxed()
    } else {
        one_of!(
            EnforcementOverride::Inherit,
            EnforcementOverride::AlwaysEnforce,
            EnforcementOverride::NeverEnforce
        )
        .boxed()
    };
    (
        uuid7(),
        opt("R-[0-9]{6,12}"),
        name(),
        text(),
        any::<bool>(),
        tree(),
        action_and_types,
        opt(0u32..=1_000_000),
        opt(any::<i32>()),
        ovr,
        metadata(),
    )
        .prop_map(
            |(
                id,
                display_id,
                name,
                description,
                enabled,
                match_,
                (action, types, effects),
                order,
                priority,
                ovr,
                metadata,
            )| Rule {
                id: RuleId(id),
                display_id,
                name,
                description,
                enabled,
                activates_at: None,
                expires_at: None,
                on_expire: super::OnExpire::Deactivate,
                object_types: types.into_iter().collect(),
                match_,
                catch_all: false,
                attribute: false,
                effects,
                order,
                priority,
                enforcement_override: if matches!(action, Action::Deny(_)) {
                    ovr
                } else {
                    EnforcementOverride::Inherit
                },
                scope: None,
                action,
                metadata: metadata.into(),
            },
        )
}

fn rule_set() -> impl Strategy<Value = RuleSet> {
    let kind = one_of!(
        RuleSetKind::Allowlist,
        RuleSetKind::Blocklist,
        RuleSetKind::Baseline,
        RuleSetKind::Trust,
        RuleSetKind::Elevation,
        RuleSetKind::Containment,
        RuleSetKind::Mixed
    );
    (kind, any::<bool>()).prop_flat_map(|(kind, mandatory_bit)| {
        let mandatory = mandatory_bit && kind == RuleSetKind::Blocklist;
        let mode_override = if kind == RuleSetKind::Blocklist && !mandatory {
            opt(enabled_mode()).boxed()
        } else {
            Just(None).boxed()
        };
        (
            uuid7(),
            name(),
            text(),
            opt("[0-9]{1,2}\\.[0-9]{1,2}"),
            any::<bool>(),
            any::<bool>(),
            vec(rule(kind, mandatory), 0..4),
            metadata(),
            mode_override,
        )
            .prop_map(
                move |(
                    id,
                    name,
                    description,
                    version,
                    read_only,
                    hidden,
                    rules,
                    metadata,
                    mode_override,
                )| RuleSet {
                    id: RuleSetId(id),
                    name,
                    description,
                    version,
                    kind,
                    mandatory,
                    os: Os::Windows,
                    read_only,
                    hidden,
                    mode_override,
                    allow_child_suppress: None,
                    category_path: None,
                    band: 0,
                    rules,
                    metadata,
                },
            )
    })
}

/// Any mode but `disabled`.
pub fn enabled_mode() -> impl Strategy<Value = Mode> {
    one_of!(Mode::Monitor, Mode::Audit, Mode::Learning, Mode::Enforce)
}

/// Mode options valid with base `mode`.
pub fn mode_options(mode: Mode) -> impl Strategy<Value = super::ModeOptions> {
    use super::ImplicitBaselineOnEnforce as B;
    let stricter: Vec<_> = [Mode::Monitor, Mode::Audit, Mode::Learning, Mode::Enforce]
        .into_iter()
        .filter(|m| *m == mode || crate::mode::strictness(*m) > crate::mode::strictness(mode))
        .collect();
    strategy_struct!(super::ModeOptions {
        mode_by_type: bmap(pick(&ObjectType::ALL), enabled_mode(), 0..4),
        mode_disconnected: opt(proptest::sample::select(stricter)),
        disconnected_after_secs: opt(604_800u32..=2_592_000),
        time_box: time_box(mode),
        learning: Just(None),
        initial_learning_hours: prop_oneof![
            Just(0u32),
            1u32..=super::mode::limits::INITIAL_LEARNING_HOURS_MAX
        ],
        wait_for_baseline: any::<bool>(),
        implicit_baseline_on_enforce: one_of!(B::None, B::ExistingAtInstall, B::SeenDuringLearning),
    })
}

fn time_box(mode: Mode) -> BoxedStrategy<Option<super::ModeTimeBox>> {
    use super::mode::limits::{TIME_BOX_MAX_SECS, TIME_BOX_MIN_SECS};
    if mode != Mode::Enforce {
        return Just(None).boxed();
    }
    opt((
        one_of!(Mode::Audit, Mode::Learning),
        0i64..4_000_000_000,
        TIME_BOX_MIN_SECS..=TIME_BOX_MAX_SECS,
        opt("[A-Z]{3}-[0-9]{1,5}"),
    )
        .prop_map(|(mode, from, len, ticket)| super::ModeTimeBox {
            mode,
            from: super::Timestamp(from),
            until: super::Timestamp(from + len),
            reason: "pilot".to_owned(),
            ticket,
        }))
    .boxed()
}

fn settings() -> impl Strategy<Value = PolicySettings> {
    let adv = bmap(
        "[a-z][a-z0-9_.-]{0,20}",
        prop_oneof![
            any::<bool>().prop_map(AdvancedValue::Bool),
            any::<i64>().prop_map(AdvancedValue::Int),
            "[ -~]{0,20}".prop_map(AdvancedValue::Text),
        ],
        0..3,
    );
    (
        control(),
        bmap(pick(&ScriptKind::ALL), control(), 0..3),
        control(),
        control(),
        any::<bool>(),
        60u32..=604_800,
        0u32..=86_400,
        vec(0u32..=10_080, 0..=5),
        tz_basis(),
        3_600u32..=86_400,
        1u8..=16,
        adv,
    )
        .prop_map(
            |(
                script_control,
                script_control_by_kind,
                dll_control,
                driver_control,
                capture_command_line,
                poll_interval_secs,
                decision_cache_ttl_secs,
                override_durations,
                time_zone_basis,
                group_cache_max_age_secs,
                max_ancestor_depth,
                advanced,
            )| PolicySettings {
                script_control,
                script_control_by_kind,
                dll_control,
                driver_control,
                capture_command_line,
                poll_interval_secs,
                decision_cache_ttl_secs,
                override_durations,
                time_zone_basis,
                group_cache_max_age_secs,
                max_ancestor_depth,
                allow_unknown_advanced: !advanced.is_empty(),
                advanced,
                ..PolicySettings::default()
            },
        )
}

/// A scope valid on a rule of any action.
pub fn scope() -> impl Strategy<Value = crate::scope::Scope> {
    use crate::context::SessionType;
    use crate::scope::{
        ClientFilter, CloudObject, Combine, DateRange, DeviceRef, DirectoryGroup, NetworkRef,
        OuRef, Pin, PrincipalRef, RefList, Schedule, Scope, ScopeSubject, SessionFilter, SetRef,
        TimeOfDay, Weekday, WellKnown, Window,
    };
    let set = (uuid7(), opt(1u32..1000))
        .prop_map(|(id, v)| SetRef {
            id: crate::library::LibraryId(id),
            pin: v.map_or(Pin::Latest, Pin::Version),
        })
        .boxed();
    let lc_guid = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    let cloud = strategy_struct!(CloudObject {
        tenant_id: lc_guid,
        object_id: lc_guid
    })
    .boxed();
    let principal = prop_oneof![
        "S-1-5-21-[1-9][0-9]{0,8}-[1-9][0-9]{0,8}-[1-9][0-9]{0,8}-[1-9][0-9]{0,5}"
            .prop_map(PrincipalRef::Sid),
        pick(&WellKnown::ALL).prop_map(PrincipalRef::WellKnown),
        "[A-Za-z][A-Za-z ]{0,20}[a-z]".prop_map(PrincipalRef::LocalGroup),
        strategy_struct!(DirectoryGroup {
            sid: "S-1-5-21-1-2-3-[1-9][0-9]{0,4}",
            name: opt("[A-Za-z]{1,20}")
        })
        .prop_map(PrincipalRef::DirectoryGroup),
        cloud.clone().prop_map(PrincipalRef::CloudGroup),
        set.clone().prop_map(PrincipalRef::PrincipalSet),
    ];
    let device = prop_oneof![
        uuid7().prop_map(DeviceRef::DeviceId),
        "[A-Z]{2,5}-[*?0-9]{1,4}".prop_map(DeviceRef::HostnamePattern),
        set.clone().prop_map(DeviceRef::DeviceSet),
        "S-1-5-21-1-2-3-[1-9][0-9]{0,4}".prop_map(DeviceRef::DirectoryComputerGroup),
        cloud.prop_map(DeviceRef::CloudDeviceGroup),
        strategy_struct!(OuRef {
            dn: "OU=[A-Za-z]{1,10},DC=[a-z]{1,8},DC=org",
            include_sub_ous: any::<bool>()
        })
        .prop_map(DeviceRef::Ou),
        "[a-z]{1,8}=[a-z0-9]{1,8}".prop_map(DeviceRef::Tag),
    ];
    let network = prop_oneof![
        (0u8..=255, 0u8..=255).prop_map(|(a, b)| NetworkRef::Cidr(format!("10.{a}.{b}.0/24"))),
        (0u8..=255, 1u8..=100)
            .prop_map(|(a, n)| NetworkRef::Range(format!("10.0.{a}.1-10.0.{a}.{n}"))),
        "[a-z]{1,8}\\.example\\.org".prop_map(NetworkRef::DnsSuffix),
        mac_addr("-").prop_map(NetworkRef::GatewayMac),
        any::<bool>().prop_map(NetworkRef::ServerReachable),
        Just(NetworkRef::LocationProfile("corporate".to_owned())),
        set.clone().prop_map(NetworkRef::NetworkSet),
    ];
    fn list<T: core::fmt::Debug + Clone>(
        s: impl Strategy<Value = T> + Clone,
    ) -> impl Strategy<Value = Option<RefList<T>>> {
        opt(strategy_struct!(RefList {
            include: vec(s.clone(), 0..3),
            exclude: vec(s, 0..3)
        }))
    }
    let time = (0u16..1440).prop_map(|m| {
        TimeOfDay::from_minutes(m)
            .unwrap_or_else(|| TimeOfDay::from_minutes(0).unwrap_or_else(|| unreachable!()))
    });
    let days = vec![
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];
    let window = (
        proptest::sample::subsequence(days, 1..=7),
        time.clone(),
        prop_oneof![
            time.prop_map(|t| (Some(t), None)),
            (1u32..=10_080).prop_map(|d| (None, Some(d)))
        ],
    )
        .prop_map(|(days, start, (end, duration_mins))| Window {
            days,
            start,
            end,
            duration_mins,
        });
    let date = (2000i16..2100, 1i8..=12, 1i8..=28)
        .prop_filter_map("a date", |(y, m, d)| {
            jiff::civil::Date::new(y, m, d).ok().map(crate::scope::Date)
        })
        .boxed();
    let range = (date, opt(0i32..400)).prop_map(|(from, len)| DateRange {
        from,
        to: len.map(|n| {
            crate::scope::Date(
                from.0
                    .checked_add(jiff::Span::new().days(n))
                    .unwrap_or(from.0),
            )
        }),
    });
    let schedule = strategy_struct!(Schedule {
        timezone_basis: opt(tz_basis()),
        windows: vec(window, 0..3),
        dates: vec(range.clone(), 0..2),
        except_dates: vec(range, 0..2),
        ..Schedule::default()
    });
    let client = strategy_struct!(ClientFilter {
        hostname: vec("THIN-[0-9*]{1,3}", 0..2),
        ip: vec(Just("10.50.0.0/16".to_owned()), 0..2),
        device_sets: vec(set.clone(), 0..2),
    });
    let sessions = opt(strategy_struct!(SessionFilter {
        types: proptest::sample::subsequence(SessionType::ALL.to_vec(), 0..=3),
        client: opt(client),
    }));
    (
        list(principal),
        list(device),
        list(network),
        sessions,
        prop_oneof![
            Just((None, None)),
            schedule.prop_map(|s| (Some(s), None)),
            set.prop_map(|s| (None, Some(s)))
        ],
        any::<bool>(),
        one_of!(
            ScopeSubject::ProcessUser,
            ScopeSubject::SessionUser,
            ScopeSubject::ParentProcessUser
        ),
        any::<bool>(),
    )
        .prop_map(
            |(
                principals,
                devices,
                network,
                sessions,
                (schedule, schedule_set),
                any,
                subject,
                negate,
            )| {
                let mut s = Scope {
                    principals,
                    devices,
                    network,
                    sessions,
                    schedule,
                    schedule_set,
                    combine: if any { Combine::Any } else { Combine::All },
                    negate: false,
                    subject,
                    max_instances_per_session: 0,
                };
                s.negate = negate && s.has_dimension();
                s
            },
        )
}

/// An unknown-application policy that passes validation (#39).
pub fn unknown_policy() -> impl Strategy<Value = super::UnknownPolicy> {
    use super::unknown::{Level, LocationClass, OriginClass};
    let level = || pick(&Level::ALL);
    (
        level(),
        bmap(pick(&LocationClass::ALL), level(), 0..4),
        bmap(pick(&OriginClass::ALL), level(), 0..3),
        bmap(pick(&ObjectType::ALL), level(), 0..3),
        one_of!(Level::Block, Level::Detect, Level::Restrict, Level::Allow),
        any::<bool>(),
        uuid7(),
    )
        .prop_map(
            |(default, by_location, by_origin, mut by_type, fallback, allow_request, profile)| {
                by_type.retain(|t, l| {
                    (*l != Level::Restrict || crate::unknown::restrict_valid_for(*t))
                        && (*l != Level::Prompt || crate::unknown::prompt_valid_for(*t))
                });
                let mut p = super::UnknownPolicy {
                    default,
                    by_location,
                    by_origin,
                    by_type,
                    restrict_profile: Some(super::ContainmentProfileRef(profile)),
                    allow_request,
                    ..super::UnknownPolicy::default()
                };
                p.prompt.fallback = fallback;
                p
            },
        )
}

/// A valid document with scopes on some rules, the policy, and a rule set assignment (#38).
pub fn scoped_document() -> impl Strategy<Value = PolicyDocument> {
    (
        document(),
        opt(scope()),
        vec(scope(), 1..3),
        any::<bool>(),
        vec(opt(scope()), 0..8),
    )
        .prop_map(|(mut doc, scope, set_scopes, assign, rule_scopes)| {
            let p = &mut doc.policy;
            p.scope = scope;
            p.location_profiles = vec![crate::scope::LocationProfile {
                name: "corporate".to_owned(),
                all: vec![
                    crate::scope::NetworkRef::DnsSuffix("corp.example.org".to_owned()),
                    crate::scope::NetworkRef::ServerReachable(true),
                ],
            }];
            if let (Some(&rule_set), true) = (p.rule_sets.first(), assign) {
                p.rule_set_scopes = vec![crate::scope::RuleSetScope {
                    rule_set,
                    scopes: set_scopes,
                }];
            }
            for (rule, scope) in doc
                .rule_sets
                .iter_mut()
                .flat_map(|s| &mut s.rules)
                .zip(rule_scopes)
            {
                rule.scope = scope.map(Box::new);
            }
            doc
        })
}

/// [`scoped_document`] with random activity windows and expiry actions (#40).
pub fn document_with_lifecycle() -> impl Strategy<Value = PolicyDocument> {
    (scoped_document(), vec(window(), 0..16)).prop_map(|(mut doc, windows)| {
        let rules = doc.rule_sets.iter_mut().flat_map(|s| {
            let mandatory = s.mandatory;
            s.rules.iter_mut().map(move |r| (mandatory, r))
        });
        for ((mandatory, rule), (activates_at, expires_at, on_expire)) in rules.zip(windows) {
            rule.activates_at = activates_at;
            rule.expires_at = expires_at;
            rule.on_expire = if mandatory && on_expire == super::OnExpire::ConvertToAudit {
                super::OnExpire::Deactivate
            } else {
                on_expire
            };
        }
        doc
    })
}

/// A boxed strategy producing documents that pass [`PolicyDocument::validate`].
pub fn document() -> BoxedStrategy<PolicyDocument> {
    let model = one_of!(
        PrecedenceModel::DenyWins,
        PrecedenceModel::AllowWins,
        PrecedenceModel::Specificity,
        PrecedenceModel::FirstMatch,
        PrecedenceModel::Priority
    );
    (
        uuid7(),
        name(),
        text(),
        any::<u64>(),
        model,
        enabled_mode().prop_flat_map(|m| (Just(m), mode_options(m))),
        settings(),
        precedence_options(),
        unknown_policy(),
        vec(rule_set(), 0..4),
        metadata(),
    )
        .prop_map(
            |(
                id,
                name,
                description,
                revision,
                precedence_model,
                (mode, mode_options),
                settings,
                precedence_options,
                unknown,
                mut sets,
                metadata,
            )| {
                fit_to_model(precedence_model, &mut sets);
                let rule_sets = sets.iter().map(|s| s.id).collect();
                PolicyDocument {
                    schema_version: CURRENT,
                    policy: Policy {
                        id: PolicyId(id),
                        name,
                        description,
                        revision,
                        precedence_model,
                        precedence_options,
                        mode,
                        mode_options,
                        settings,
                        unknown,
                        governance: super::GovernanceSettings {
                            require_justification: Some(false),
                            stale_after_days: 30 + u16::try_from(revision % 300).unwrap_or(0),
                            ..super::GovernanceSettings::default()
                        },
                        perf: super::PerfSettings::default(),
                        exclusions: super::PerfExclusions::default(),
                        rule_sets,
                        scope: None,
                        rule_set_scopes: Vec::new(),
                        location_profiles: Vec::new(),
                        confirm_permit_all: None,
                        metadata,
                    },
                    rule_sets: sets,
                }
            },
        )
        .prop_filter("unique IDs", |doc| {
            let mut ids = std::collections::BTreeSet::new();
            doc.rule_sets.iter().all(|s| ids.insert(s.id.0))
                && doc
                    .rule_sets
                    .iter()
                    .flat_map(|s| &s.rules)
                    .all(|r| ids.insert(r.id.0))
        })
        .boxed()
}

/// Any precedence options.
pub fn precedence_options() -> impl Strategy<Value = super::PrecedenceOptions> {
    use super::{AllowTiebreak, PriorityDirection, TierTiebreak};
    strategy_struct!(super::PrecedenceOptions {
        allow_tiebreak: one_of!(
            AllowTiebreak::MostRestrictive,
            AllowTiebreak::MostPermissive
        ),
        granularity_tiebreak: any::<bool>(),
        curated_first: any::<bool>(),
        same_tier_tiebreak: one_of!(TierTiebreak::Deny, TierTiebreak::Allow),
        priority_direction: one_of!(PriorityDirection::LowerWins, PriorityDirection::HigherWins),
    })
}

/// Fits rule `order` and `priority` fields to `model` so validation accepts them.
pub fn fit_to_model(model: super::PrecedenceModel, sets: &mut [RuleSet]) {
    use crate::validate::order_ranges::CUSTOM;
    for set in sets.iter_mut().filter(|s| !s.mandatory) {
        let curated = set.read_only;
        for rule in &mut set.rules {
            let decides = crate::precedence::Verdict::of(&rule.action).is_some();
            match model {
                PrecedenceModel::FirstMatch if decides || rule.order.is_some() => {
                    let order = rule.order.unwrap_or(*CUSTOM.start());
                    rule.order = Some(if curated || CUSTOM.contains(&order) {
                        order
                    } else {
                        CUSTOM.start() + order % (CUSTOM.end() - CUSTOM.start() + 1)
                    });
                }
                PrecedenceModel::Priority if decides => {
                    rule.priority = Some(rule.priority.unwrap_or_default())
                }
                _ => {}
            }
        }
    }
}

fn deny_options(allow_request: bool) -> impl Strategy<Value = super::DenyOptions> {
    (
        any::<bool>(),
        if allow_request {
            any::<bool>().boxed()
        } else {
            Just(false).boxed()
        },
        opt(uuid7()),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(kill_running, allow_request, template, unknown, unparseable)| {
                let as_u = |b| {
                    if b {
                        super::UnknownAs::Match
                    } else {
                        super::UnknownAs::NoMatch
                    }
                };
                super::DenyOptions {
                    kill_running,
                    allow_request,
                    request_template: template
                        .filter(|_| allow_request)
                        .map(super::RequestTemplateRef),
                    unknown_as: as_u(unknown),
                    on_unparseable: as_u(unparseable),
                }
            },
        )
}

/// Strategies for actions and effect flags (#34).
pub mod action_strategy {
    use proptest::collection::btree_set as bset;
    use proptest::option::of as opt;
    use proptest::prelude::*;

    use super::super::{
        Action, ActionKind, ContainmentDirective, ContainmentProfileRef, Effects, ElevationAuth,
        ElevationCondition, ElevationDirective, EventSeverity, LogLevel, Notify, TokenProfileRef,
        TrustMode, TrustSourceDirective, Upload,
    };
    use super::{TAG, deny_options, uuid7};

    /// An action of this kind, with valid options.
    pub fn action_of(kind: ActionKind) -> BoxedStrategy<Action> {
        match kind {
            ActionKind::Allow => Just(Action::Allow {}).boxed(),
            ActionKind::Deny => deny_options(true).prop_map(Action::Deny).boxed(),
            ActionKind::Audit => Just(Action::Audit {}).boxed(),
            ActionKind::AllowContained => uuid7()
                .prop_map(|id| {
                    Action::AllowContained(ContainmentDirective {
                        profile_id: ContainmentProfileRef(id),
                    })
                })
                .boxed(),
            ActionKind::AllowElevated => strategy_struct!(ElevationDirective {
                token_profile: uuid7().prop_map(TokenProfileRef),
                condition: one_of!(ElevationCondition::Always, ElevationCondition::IfRequired),
                reason_prompt: opt("[A-Za-z0-9][A-Za-z0-9 ?.,\u{e9}-]{0,40}[A-Za-z0-9?]"),
                auth: one_of!(
                    ElevationAuth::None,
                    ElevationAuth::Reauth,
                    ElevationAuth::Mfa
                ),
            })
            .prop_map(Action::AllowElevated)
            .boxed(),
            ActionKind::TrustSource => (
                one_of!(TrustMode::Direct, TrustMode::Chained),
                bset(scope_path(), 1..4),
                any::<bool>(),
            )
                .prop_map(|(mode, paths, tag_output)| {
                    let mut seen = std::collections::BTreeSet::new();
                    Action::TrustSource(TrustSourceDirective {
                        mode,
                        scope_paths: paths
                            .into_iter()
                            .filter(|p| seen.insert(crate::validate::scope_path_key(p)))
                            .collect(),
                        tag_output,
                    })
                })
                .boxed(),
            ActionKind::Ignore => Just(Action::Ignore {}).boxed(),
            ActionKind::Defer => Just(Action::Defer {}).boxed(),
        }
    }

    /// A valid trust-source scope path.
    pub fn scope_path() -> impl Strategy<Value = String> {
        prop_oneof![
            "[A-Za-z]:\\\\([A-Za-z0-9_-]([A-Za-z0-9 _-]{0,10}[A-Za-z0-9_-])?\\\\){0,3}([A-Za-z0-9_-]([A-Za-z0-9 _-]{0,10}[A-Za-z0-9_-])?)?",
            "\\\\\\\\[a-z0-9-]{1,10}\\\\[A-Za-z0-9$_-]{1,10}(\\\\[A-Za-z0-9_-]([A-Za-z0-9 _-]{0,10}[A-Za-z0-9_-])?){0,2}",
            "%(PROGRAMFILES|WINDIR|LOCALAPPDATA)%(\\\\[A-Za-z0-9_-]([A-Za-z0-9 _-]{0,10}[A-Za-z0-9_-])?){0,3}",
        ]
    }

    /// Effect flags valid for `action`.
    pub fn effects(action: &Action) -> BoxedStrategy<Effects> {
        let kind = action.kind();
        if matches!(kind, ActionKind::Ignore | ActionKind::Defer) {
            return Just(Effects::default()).boxed();
        }
        let log = proptest::sample::select(
            [
                LogLevel::Always,
                LogLevel::Summary,
                LogLevel::Sampled,
                LogLevel::Never,
            ]
            .into_iter()
            .filter(|l| l.allowed_for(kind))
            .collect::<Vec<_>>(),
        );
        let notify = if matches!(action, Action::Deny(o) if o.allow_request) {
            one_of!(Notify::Default, Notify::Custom).boxed()
        } else {
            one_of!(Notify::None, Notify::Default, Notify::Custom).boxed()
        };
        (
            opt(log), opt(one_of!(Upload::Immediate, Upload::Batched, Upload::LocalOnly)), opt(notify),
            "[A-Za-z0-9\u{e9}][A-Za-z0-9 .,!\u{e9}]{0,29}( \\{(file|publisher|rule|user|hash)\\})?( \\{\\{x\\}\\})?",
            opt("https://[a-z]{1,10}\\.example(/[a-z0-9_-]{0,10}){0,2}"),
            opt(one_of!(EventSeverity::Info, EventSeverity::Low, EventSeverity::Medium, EventSeverity::High, EventSeverity::Critical)),
            bset(TAG, 0..3), opt(0u32..=604_800),
        )
            .prop_map(move |(log, upload, notify, text, help_url, severity, tags, suppress_duplicates_secs)| {
                let mut e = Effects {
                    log, upload, notify, notification_text: None, help_url, severity,
                    tags: tags.into_iter().collect(), suppress_duplicates_secs,
                };
                let effective = e.notify_for(kind);
                if effective == Notify::Custom { e.notification_text = Some(text); }
                if effective == Notify::None { e.help_url = None; }
                e
            })
            .boxed()
    }
}
