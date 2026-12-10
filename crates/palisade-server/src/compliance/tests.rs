use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use palisade_policy::model::PolicyDocument;
use palisade_policy::model::lifecycle::RiskRating;
use palisade_proto::events::{HostId, Timestamp, Uuid7};

use super::catalogue::{BUILTIN_E8_ISM, Baseline, Catalogue, EvaluatorKind, ProductRole};
use super::engine::{self, Inputs, Report, assess};
use super::evaluators::{
    Context, Evaluator, EvidenceKind, EvidenceQuality, EvidenceRef, Observation, Outcome,
    OutcomeRules, ScopeCounts, Status, Subject, SubjectResult, evaluate,
};
use super::framework::Framework;
use super::policy_inspection::{HostPolicy, PolicyInspector, RECOMMENDED_BLOCKLIST_CATEGORY};
use super::risk::{AcceptanceError, RiskAcceptance, Target};
use super::{AssetClass, IsmId, MaturityLevel, Strategy};

use AssetClass::{InternetFacingServer as Ifs, NonInternetFacingServer as Nifs, Workstation as Ws};

const HOUR: i64 = 3_600 * 1_000_000;

fn now() -> Timestamp {
    Timestamp::parse_utc("2026-12-01T00:00:00Z").unwrap()
}

fn at(offset_micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(now().unix_micros() + offset_micros).unwrap()
}

fn host(n: u8, class: AssetClass) -> Subject {
    let mut bytes = [0u8; 16];
    bytes[6] = 0x70;
    bytes[8] = 0x80;
    bytes[15] = n;
    bytes[14] = class as u8;
    Subject::Host {
        id: HostId(Uuid7::from_bytes(bytes).unwrap()),
        class,
    }
}

fn result(subject: Subject, status: Status) -> SubjectResult {
    SubjectResult {
        evidence_refs: vec![EvidenceRef::new(EvidenceKind::Host, subject_id(subject))],
        ..SubjectResult::new(subject, status)
    }
}

fn subject_id(subject: Subject) -> String {
    match subject {
        Subject::Host { id, .. } => id.0.to_string(),
        Subject::Organisation => "organisation".to_owned(),
    }
}

fn audit(subject: Subject) -> SubjectResult {
    SubjectResult {
        audit_mode: true,
        ..result(subject, Status::Pass)
    }
}

fn results(results: Vec<SubjectResult>) -> Observation {
    Observation::Results {
        results,
        evidence_refs: Vec::new(),
    }
}

fn ism(id: &str) -> IsmId {
    IsmId::parse(id).unwrap()
}

fn catalogue() -> Catalogue {
    Catalogue::builtin().unwrap()
}

fn cx<'a>(role: ProductRole, inventory: u32, rules: &'a OutcomeRules) -> Context<'a> {
    Context {
        evaluator: "coverage.enforcement",
        kind: EvaluatorKind::CoverageQuery,
        role,
        scope: Ws,
        inventory,
        rules,
        now: now(),
    }
}

fn outcome_of(
    role: ProductRole,
    inventory: u32,
    observation: &Observation,
) -> (Outcome, ScopeCounts) {
    let rules = OutcomeRules::default();
    let e = evaluate(&cx(role, inventory, &rules), Some(observation));
    (e.outcome, e.scope_counts)
}

// ---------------------------------------------------------------- catalogue

/// The issue's list, by strategy section.
const LISTED: &[&str] = &[
    // Application control ML1, ML2 and ML3.
    "0843", "1870", "1657", "1490", "1871", "1544", "1582", "1660", "1815", "1906", "1228", "0123",
    "0140", "1819", "1656", "1658", "1659", "1907", "0109",
    // Non-E8 application control and logging.
    "0955", "1471", "1392", "1746", "0846", "1491", "0585", "0988", "1405", "1959", "1983", "1984",
    "1985", "1988", "1989", "1624", // User application hardening.
    "1654", "1486", "1485", "1585", "1412", "1667", "1668", "1669", "1542", "1859", "1823", "1670",
    "1860", "1824", "1623", "1889", "1655", "1621", "1622", // Macros.
    "1671", "1488", "1672", "1489", "1673", "1674", "1890", "1487", "1675", "1891", "1676",
    // Restrict administrative privileges.
    "1507", "0445", "1175", "1883", "1380", "1688", "1689", "1647", "1648", "1687", "1387", "1685",
    "1509", "1650", "1508", "1649", "1898", "1896", "1861", "1686", "1897",
    // Patching hooks.
    "1807", "0304", "1704", "1501", "1703",
];

#[test]
fn builtin_catalogue_loads_every_listed_control_with_no_dangling_evaluators() {
    let c = catalogue();
    let ids: BTreeSet<String> = c.controls.iter().map(|c| c.ism_id.to_string()).collect();
    let listed: BTreeSet<String> = LISTED.iter().map(|n| format!("ISM-{n}")).collect();
    assert_eq!(listed.len(), LISTED.len(), "the list has no duplicates");
    assert_eq!(ids, listed);
    assert_eq!(c.controls.len(), 91);
    assert_eq!(c.source, "ISM OSCAL release 2026.09.4");
    for control in &c.controls {
        for evaluator in &control.evaluators {
            assert!(c.evaluator(evaluator).is_some(), "{evaluator}");
        }
    }
}

#[test]
fn builtin_catalogue_levels_match_the_maturity_model() {
    let c = catalogue();
    let levels = |id: &str| c.control(&ism(id)).unwrap().e8_levels.clone();
    use MaturityLevel::{Ml1, Ml2, Ml3};
    for id in ["ISM-0843", "ISM-1870", "ISM-1657"] {
        assert_eq!(levels(id), [Ml1, Ml2, Ml3], "{id}");
    }
    for id in [
        "ISM-1490", "ISM-1871", "ISM-1544", "ISM-1582", "ISM-1660", "ISM-1815", "ISM-1906",
        "ISM-1228", "ISM-0123", "ISM-0140", "ISM-1819",
    ] {
        assert_eq!(levels(id), [Ml2, Ml3], "{id}");
    }
    for id in ["ISM-1656", "ISM-1658", "ISM-1659", "ISM-1907", "ISM-0109"] {
        assert_eq!(levels(id), [Ml3], "{id}");
    }
    for id in ["ISM-0955", "ISM-1471", "ISM-0846", "ISM-0585", "ISM-1624"] {
        assert!(levels(id).is_empty(), "{id}");
        assert_eq!(c.control(&ism(id)).unwrap().baseline, Baseline::IsmNonE8);
    }
    let ac = |level| c.required(Strategy::ApplicationControl, level).count();
    assert_eq!((ac(Ml1), ac(Ml2), ac(Ml3)), (3, 14, 19));
}

#[test]
fn builtin_catalogue_scopes_controls_by_asset_class() {
    let c = catalogue();
    let scope = |id: &str| c.control(&ism(id)).unwrap().scope.clone();
    assert_eq!(scope("ISM-0843"), [Ws]);
    assert_eq!(scope("ISM-1490"), [Ifs]);
    assert_eq!(scope("ISM-1656"), [Nifs]);
    assert_eq!(scope("ISM-1582"), [AssetClass::Organisation]);
    // ML1 application control assesses workstations only.
    let control = c.control(&ism("ISM-1870")).unwrap();
    assert_eq!(c.scope_at(control, MaturityLevel::Ml1), [Ws]);
    assert_eq!(c.scope_at(control, MaturityLevel::Ml2), [Ws, Ifs]);
    assert_eq!(c.scope_at(control, MaturityLevel::Ml3), [Ws, Ifs, Nifs]);
}

#[test]
fn builtin_wording_names_no_product() {
    // Bracketed text replaces product names in ASD's wording.
    let c = catalogue();
    let w = |id: &str| c.control(&ism(id)).unwrap().wording.clone();
    assert_eq!(
        w("ISM-1544"),
        "[The OS vendor]’s recommended application blocklist is implemented."
    );
    assert_eq!(
        w("ISM-1667"),
        "[The office suite] is blocked from creating child processes."
    );
    assert_eq!(
        w("ISM-0843"),
        "Application control is implemented on workstations."
    );
}

#[test]
fn alternate_control_evaluator_is_declared_for_child_process_controls() {
    let c = catalogue();
    let alts: Vec<_> = c
        .alternates_for(&ism("ISM-1667"))
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(alts, ["policy.child_process_rules"]);
    assert!(c.alternates_for(&ism("ISM-0843")).is_empty());
}

/// Converts LF line endings to CRLF, as a Windows checkout with
/// `core.autocrlf` would.
fn crlf(source: &str) -> String {
    source.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// Applies one edit to `source` and returns the loader's errors. Line endings
/// are normalised first so the `\n` in `from` and `to` match on any checkout.
fn broken_in(source: &str, from: &str, to: &str) -> Vec<String> {
    let source = source.replace("\r\n", "\n");
    assert!(source.contains(from), "{from}");
    Catalogue::from_yaml(&source.replacen(from, to, 1)).unwrap_err()
}

fn broken(from: &str, to: &str) -> Vec<String> {
    broken_in(BUILTIN_E8_ISM, from, to)
}

#[test]
fn loader_reads_crlf_sources_identically() {
    let crlf_source = crlf(BUILTIN_E8_ISM);
    assert!(crlf_source.contains("\r\n"));
    assert_eq!(Catalogue::from_yaml(&crlf_source).unwrap(), catalogue());
}

#[test]
fn negative_edits_apply_to_crlf_sources() {
    let source = crlf(BUILTIN_E8_ISM);
    assert_eq!(
        broken_in(
            &source,
            "evaluators:\n  - id: coverage.enforcement",
            "evaluators:\n  - id: coverage.orphan\n    kind: probe\n    cadence: daily\n    description: x\n  - id: coverage.enforcement",
        ),
        ["evaluator `coverage.orphan` is not used by any control"]
    );
    assert_eq!(
        broken_in(
            &source,
            "e8_levels: [ML1, ML2, ML3]\n    baseline: e8\n    scope: [workstation]",
            "e8_levels: [ML1, ML3]\n    baseline: ism_non_e8\n    scope: [workstation, organisation]",
        )
        .len(),
        3
    );
}

#[test]
fn loader_rejects_a_dangling_evaluator_reference() {
    let errors = broken(
        "evaluators: [coverage.enforcement, harness.execution]",
        "evaluators: [coverage.enforcement, harness.nonexistent]",
    );
    assert!(
        errors.contains(&"ISM-0843: evaluator `harness.nonexistent` is not declared".to_owned()),
        "{errors:?}"
    );
}

#[test]
fn loader_rejects_an_unused_evaluator() {
    let errors = broken(
        "evaluators:\n  - id: coverage.enforcement",
        "evaluators:\n  - id: coverage.orphan\n    kind: probe\n    cadence: daily\n    description: x\n  - id: coverage.enforcement",
    );
    assert_eq!(
        errors,
        ["evaluator `coverage.orphan` is not used by any control"]
    );
}

#[test]
fn loader_rejects_bad_alternate_and_duplicate_controls() {
    let errors = broken("alternate_for: [ISM-1667", "alternate_for: [ISM-9999");
    assert_eq!(
        errors,
        ["evaluator `policy.child_process_rules`: alternate_for ISM-9999 is not in the catalogue"]
    );
    let errors = broken("ism_id: ISM-1870", "ism_id: ISM-0843");
    assert!(
        errors.contains(&"ISM-0843: listed twice".to_owned()),
        "{errors:?}"
    );
}

#[test]
fn loader_rejects_non_cumulative_levels_and_inconsistent_baselines() {
    let errors = broken(
        "e8_levels: [ML1, ML2, ML3]\n    baseline: e8\n    scope: [workstation]",
        "e8_levels: [ML1, ML3]\n    baseline: ism_non_e8\n    scope: [workstation, organisation]",
    );
    assert_eq!(
        errors,
        [
            "ISM-0843: e8_levels must run from its lowest level to ML3",
            "ISM-0843: baseline disagrees with e8_levels",
            "ISM-0843: `organisation` scope cannot be mixed with host classes",
        ]
    );
}

#[test]
fn loader_refuses_unknown_fields_bad_ids_and_wrong_format() {
    let errors = broken(
        "    title: \"Application control on workstations\"",
        "    colour: red",
    );
    assert!(errors[0].contains("unknown field `colour`"), "{errors:?}");
    let errors = broken("ism_id: ISM-0843", "ism_id: ISM-843");
    assert!(errors[0].contains("not an ISM control ID"), "{errors:?}");
    let errors = broken("format: palisade.compliance.catalogue.v1", "format: other");
    assert_eq!(
        errors,
        ["format `other` is not `palisade.compliance.catalogue.v1`"]
    );
}

// ------------------------------------------------------------ outcome rules

#[test]
fn every_host_passing_is_effective() {
    let o = results((0..4).map(|n| result(host(n, Ws), Status::Pass)).collect());
    let (outcome, counts) = outcome_of(ProductRole::Enforce, 4, &o);
    assert_eq!(outcome, Outcome::Effective);
    assert_eq!(
        counts,
        ScopeCounts {
            total: 4,
            passing: 4,
            failing: 0,
            unknown: 0
        }
    );
}

#[test]
fn any_host_failing_is_ineffective() {
    let mut r: Vec<_> = (0..99).map(|n| result(host(n, Ws), Status::Pass)).collect();
    r.push(result(host(99, Ws), Status::Fail));
    let (outcome, counts) = outcome_of(ProductRole::Enforce, 100, &results(r));
    assert_eq!(outcome, Outcome::Ineffective);
    assert_eq!(counts.failing, 1);
}

#[test]
fn audit_mode_never_passes_an_enforcement_control() {
    let o = results(vec![audit(host(0, Ws)), result(host(1, Ws), Status::Pass)]);
    let rules = OutcomeRules::default();
    let e = evaluate(&cx(ProductRole::Enforce, 2, &rules), Some(&o));
    assert_eq!(e.outcome, Outcome::Ineffective);
    assert!(
        e.explanation.contains("1 in audit mode"),
        "{}",
        e.explanation
    );
    // A verify control only reads configuration, so audit mode is irrelevant.
    assert_eq!(outcome_of(ProductRole::Verify, 2, &o).0, Outcome::Effective);
}

#[test]
fn offline_hosts_are_unknown_within_the_grace_period_and_failing_after() {
    let rules = OutcomeRules {
        offline_tolerance_pct: 5,
        ..OutcomeRules::default()
    };
    let mut r: Vec<_> = (0..39).map(|n| result(host(n, Ws), Status::Pass)).collect();
    r.push(result(
        host(39, Ws),
        Status::Offline {
            last_seen: at(-23 * HOUR),
        },
    ));
    let e = evaluate(
        &cx(ProductRole::Enforce, 40, &rules),
        Some(&results(r.clone())),
    );
    assert_eq!(
        e.outcome,
        Outcome::Effective,
        "1 of 40 offline is within 5%"
    );
    assert_eq!(e.scope_counts.unknown, 1);

    // The default tolerance is 0%: the same fleet is not yet assessed.
    let strict = OutcomeRules::default();
    let e = evaluate(
        &cx(ProductRole::Enforce, 40, &strict),
        Some(&results(r.clone())),
    );
    assert_eq!(e.outcome, Outcome::NotAssessed);

    // Offline for a full day counts as failing.
    r[39] = result(
        host(39, Ws),
        Status::Offline {
            last_seen: at(-24 * HOUR),
        },
    );
    let e = evaluate(&cx(ProductRole::Enforce, 40, &rules), Some(&results(r)));
    assert_eq!(e.outcome, Outcome::Ineffective);
    assert!(e.explanation.contains("offline beyond the grace period"));
}

#[test]
fn more_than_five_percent_unknown_is_no_visibility() {
    // 5 of 100 unknown is at the threshold, not above it.
    let mut r: Vec<_> = (0..95).map(|n| result(host(n, Ws), Status::Pass)).collect();
    r.extend((95..100).map(|n| result(host(n, Ws), Status::Unknown)));
    assert_eq!(
        outcome_of(ProductRole::Enforce, 100, &results(r.clone())).0,
        Outcome::NotAssessed
    );
    r[94] = result(host(94, Ws), Status::Unknown);
    assert_eq!(
        outcome_of(ProductRole::Enforce, 100, &results(r)).0,
        Outcome::NoVisibility
    );
}

#[test]
fn hosts_in_inventory_without_a_result_are_unknown() {
    let o = results(vec![result(host(0, Ws), Status::Pass)]);
    let (outcome, counts) = outcome_of(ProductRole::Enforce, 10, &o);
    assert_eq!(outcome, Outcome::NoVisibility);
    assert_eq!(
        counts,
        ScopeCounts {
            total: 10,
            passing: 1,
            failing: 0,
            unknown: 9
        }
    );
}

#[test]
fn no_in_scope_assets_is_not_applicable() {
    // Results for other classes are ignored.
    let o = results(vec![result(host(0, Ifs), Status::Fail)]);
    let (outcome, counts) = outcome_of(ProductRole::Enforce, 0, &o);
    assert_eq!(outcome, Outcome::NotApplicable);
    assert_eq!(counts, ScopeCounts::default());
}

#[test]
fn absent_features_and_blind_evaluators() {
    let rules = OutcomeRules::default();
    let c = cx(ProductRole::Enforce, 3, &rules);
    let e = evaluate(
        &c,
        Some(&Observation::NotImplemented {
            reason: "No driver control".into(),
        }),
    );
    assert_eq!(
        (e.outcome, e.explanation.as_str()),
        (Outcome::NotImplemented, "No driver control.")
    );
    let e = evaluate(
        &c,
        Some(&Observation::Unobservable {
            reason: "Probe disabled.".into(),
        }),
    );
    assert_eq!(e.outcome, Outcome::NoVisibility);
    assert_eq!(evaluate(&c, None).outcome, Outcome::NotAssessed);
}

#[test]
fn evidence_quality_follows_the_assessment_guide() {
    let rules = OutcomeRules::default();
    let grade = |kind, refs: Vec<EvidenceRef>| {
        let c = Context {
            kind,
            ..cx(ProductRole::Process, 0, &rules)
        };
        let o = Observation::Results {
            results: vec![SubjectResult {
                evidence_refs: refs,
                ..SubjectResult::new(Subject::Organisation, Status::Pass)
            }],
            evidence_refs: Vec::new(),
        };
        let c = Context {
            scope: AssetClass::Organisation,
            inventory: 1,
            ..c
        };
        evaluate(&c, Some(&o)).evidence_quality
    };
    assert_eq!(
        grade(EvaluatorKind::HarnessTest, vec![]),
        EvidenceQuality::Excellent
    );
    assert_eq!(grade(EvaluatorKind::Probe, vec![]), EvidenceQuality::Good);
    assert_eq!(
        grade(EvaluatorKind::PolicyInspection, vec![]),
        EvidenceQuality::Good
    );
    assert_eq!(
        grade(EvaluatorKind::CoverageQuery, vec![]),
        EvidenceQuality::Good
    );
    assert_eq!(
        grade(EvaluatorKind::LogEvidence, vec![]),
        EvidenceQuality::Fair
    );
    assert_eq!(
        grade(EvaluatorKind::ManualAttestation, vec![]),
        EvidenceQuality::Poor
    );
    let run = EvidenceRef::new(EvidenceKind::HarnessRun, "run-1");
    assert_eq!(
        grade(EvaluatorKind::ManualAttestation, vec![run]),
        EvidenceQuality::Excellent
    );
}

#[test]
fn outcome_rules_validate_thresholds() {
    assert!(OutcomeRules::default().validate().is_ok());
    let bad = OutcomeRules {
        offline_tolerance_pct: 10,
        ..OutcomeRules::default()
    };
    assert!(bad.validate().is_err());
    let bad = OutcomeRules {
        offline_grace_secs: 0,
        ..OutcomeRules::default()
    };
    assert!(bad.validate().is_err());
}

// ------------------------------------------------------------------ engine

/// Every evaluator effective for every class: a fully compliant fleet.
fn all_effective(c: &Catalogue, inventory: &BTreeMap<AssetClass, u32>) -> Inputs {
    let mut observations = BTreeMap::new();
    for spec in &c.evaluators {
        let mut r = vec![result(Subject::Organisation, Status::Pass)];
        for (class, n) in inventory {
            for i in 0..*n {
                r.push(result(host(u8::try_from(i).unwrap(), *class), Status::Pass));
            }
        }
        observations.insert(spec.id.clone(), results(r));
    }
    Inputs {
        observations,
        inventory: inventory.clone(),
        ..Inputs::default()
    }
}

fn lab_inventory() -> BTreeMap<AssetClass, u32> {
    BTreeMap::from([(Ws, 3), (Ifs, 2), (Nifs, 2)])
}

fn set_class(
    inputs: &mut Inputs,
    evaluator: &str,
    class: AssetClass,
    f: impl Fn(Subject) -> SubjectResult,
) {
    let Some(Observation::Results { results, .. }) = inputs.observations.get_mut(evaluator) else {
        panic!("{evaluator}");
    };
    for r in results.iter_mut().filter(|r| r.subject.class() == class) {
        *r = f(r.subject);
    }
}

fn achieved(report: &Report, strategy: Strategy) -> MaturityLevel {
    report.strategy(strategy).unwrap().achieved
}

#[test]
fn a_fully_effective_fleet_achieves_ml3() {
    let c = catalogue();
    let report = assess(&c, &all_effective(&c, &lab_inventory()), now());
    for s in [
        Strategy::ApplicationControl,
        Strategy::Uah,
        Strategy::Macros,
        Strategy::Rap,
        Strategy::Patching,
    ] {
        assert_eq!(achieved(&report, s), MaturityLevel::Ml3, "{s:?}");
    }
    // Logging and OS hardening carry no E8 levels, so they have no rollup.
    assert!(report.strategy(Strategy::Logging).is_none());
    assert!(!report.strategy(Strategy::Patching).unwrap().complete);
    assert!(
        report
            .strategy(Strategy::ApplicationControl)
            .unwrap()
            .complete
    );
}

#[test]
fn lab_fleet_workstations_enforced_servers_in_audit() {
    // Acceptance: workstations enforce, servers audit → ISM-0843 effective,
    // ISM-1490 ineffective, application control achieves ML1.
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    for evaluator in ["coverage.enforcement", "harness.execution"] {
        for class in [Ifs, Nifs] {
            set_class(&mut inputs, evaluator, class, audit);
        }
    }
    inputs
        .targets
        .insert(Strategy::ApplicationControl, MaturityLevel::Ml2);
    let report = assess(&c, &inputs, now());

    assert_eq!(
        report.control("ISM-0843", Ws).unwrap().outcome,
        Outcome::Effective
    );
    let ism_1490 = report.control("ISM-1490", Ifs).unwrap();
    assert_eq!(ism_1490.outcome, Outcome::Ineffective);
    assert_eq!(
        ism_1490.scope_counts,
        ScopeCounts {
            total: 2,
            passing: 0,
            failing: 2,
            unknown: 0
        }
    );
    assert_eq!(
        report.control("ISM-1656", Nifs).unwrap().outcome,
        Outcome::Ineffective
    );

    let ac = report.strategy(Strategy::ApplicationControl).unwrap();
    assert_eq!(ac.achieved, MaturityLevel::Ml1);
    assert_eq!(ac.meets_target, Some(false));
    let ml2 = &ac.levels[1];
    assert!(!ml2.met);
    let gaps: Vec<_> = ml2
        .gaps
        .iter()
        .map(|g| (g.ism_id.as_str(), g.scope))
        .collect();
    assert!(gaps.contains(&("ISM-1490", Ifs)), "{gaps:?}");
    // Workstation-only controls stay effective.
    assert!(!gaps.iter().any(|(_, class)| *class == Ws), "{gaps:?}");
}

#[test]
fn no_internet_facing_servers_makes_ism_1490_not_applicable() {
    let c = catalogue();
    let inventory = BTreeMap::from([(Ws, 3), (Nifs, 1)]);
    let report = assess(&c, &all_effective(&c, &inventory), now());
    assert_eq!(
        report.control("ISM-1490", Ifs).unwrap().outcome,
        Outcome::NotApplicable
    );
    assert_eq!(
        achieved(&report, Strategy::ApplicationControl),
        MaturityLevel::Ml3
    );
}

#[test]
fn achieved_level_requires_every_lower_level() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    // ISM-0843 (ML1) fails on one workstation; every ML2/ML3 addition passes.
    set_class(&mut inputs, "coverage.enforcement", Ws, |s| {
        result(s, Status::Fail)
    });
    let report = assess(&c, &inputs, now());
    let ac = report.strategy(Strategy::ApplicationControl).unwrap();
    assert_eq!(ac.achieved, MaturityLevel::Ml0);
    assert!(!ac.levels[0].met);
}

#[test]
fn ml3_only_gap_gives_ml2() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    inputs.observations.insert(
        "harness.driver_load".into(),
        Observation::NotImplemented {
            reason: "Driver load control is not built".into(),
        },
    );
    let report = assess(&c, &inputs, now());
    assert_eq!(
        report.control("ISM-1658", Ws).unwrap().outcome,
        Outcome::NotImplemented
    );
    assert_eq!(
        achieved(&report, Strategy::ApplicationControl),
        MaturityLevel::Ml2
    );
}

#[test]
fn worst_assessed_evaluator_decides_and_silent_ones_are_skipped() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    inputs.observations.remove("harness.execution");
    let report = assess(&c, &inputs, now());
    let e = report.control("ISM-0843", Ws).unwrap();
    assert_eq!(e.outcome, Outcome::Effective);
    assert_eq!(
        e.evidence_quality,
        EvidenceQuality::Good,
        "the harness has not run"
    );

    let mut inputs = all_effective(&c, &lab_inventory());
    set_class(&mut inputs, "harness.execution", Ws, |s| {
        result(s, Status::Fail)
    });
    let e = assess(&c, &inputs, now())
        .control("ISM-0843", Ws)
        .unwrap()
        .clone();
    assert_eq!(e.outcome, Outcome::Ineffective);
    assert_eq!(e.evidence_quality, EvidenceQuality::Excellent);
    assert!(
        e.explanation.starts_with("harness.execution:"),
        "{}",
        e.explanation
    );
}

#[test]
fn nothing_reported_is_not_assessed_and_does_not_meet_a_level() {
    let c = catalogue();
    let inputs = Inputs {
        inventory: lab_inventory(),
        ..Inputs::default()
    };
    let report = assess(&c, &inputs, now());
    assert!(
        report
            .controls
            .iter()
            .all(|e| e.outcome == Outcome::NotAssessed)
    );
    assert_eq!(
        achieved(&report, Strategy::ApplicationControl),
        MaturityLevel::Ml0
    );
}

#[test]
fn alternate_control_applies_when_the_own_control_is_absent() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    set_class(&mut inputs, "probe.office_attack_surface", Ws, |s| {
        result(s, Status::Fail)
    });
    let report = assess(&c, &inputs, now());
    let e = report.control("ISM-1667", Ws).unwrap();
    assert_eq!(e.outcome, Outcome::AlternateControl);
    assert!(
        e.explanation
            .starts_with("Alternate control policy.child_process_rules")
    );
    assert_eq!(e.alternates.len(), 1);
    // ISM-1668 shares the probe but has no alternate.
    assert_eq!(
        report.control("ISM-1668", Ws).unwrap().outcome,
        Outcome::Ineffective
    );
    assert!(report.strategy(Strategy::Uah).unwrap().levels[0].met);

    // A failing alternate does not help.
    set_class(&mut inputs, "policy.child_process_rules", Ws, |s| {
        result(s, Status::Fail)
    });
    let report = assess(&c, &inputs, now());
    assert_eq!(
        report.control("ISM-1667", Ws).unwrap().outcome,
        Outcome::Ineffective
    );
}

#[test]
fn shared_controls_count_towards_every_strategy() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    inputs.observations.insert(
        "attestation.incident_response".into(),
        results(vec![result(Subject::Organisation, Status::Fail)]),
    );
    let report = assess(&c, &inputs, now());
    for s in [Strategy::ApplicationControl, Strategy::Uah, Strategy::Rap] {
        assert_eq!(achieved(&report, s), MaturityLevel::Ml1, "{s:?}");
    }
    assert_eq!(achieved(&report, Strategy::Macros), MaturityLevel::Ml3);
}

#[test]
fn evaluator_cadence() {
    let c = catalogue();
    let hourly = c.evaluator("coverage.enforcement").unwrap();
    let daily = c.evaluator("harness.execution").unwrap();
    assert!(engine::due(hourly, None, now()));
    assert!(engine::due(hourly, Some(at(-HOUR)), now()));
    assert!(!engine::due(hourly, Some(at(-HOUR + 1)), now()));
    assert!(!engine::due(daily, Some(at(-HOUR)), now()));
    assert!(engine::due(daily, Some(at(-24 * HOUR)), now()));
}

// ------------------------------------------------------- policy inspection

fn policy(mode: &str, with_blocklist: bool, mandatory: bool) -> PolicyDocument {
    let blocklist = format!(
        r#"{{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d5010", "name": "Recommended block rules",
            "kind": "blocklist", "mandatory": {mandatory},
            "category_path": "{RECOMMENDED_BLOCKLIST_CATEGORY}",
            "rules": [{{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d5011", "name": "Block a listed tool",
              "object_types": ["executable"],
              "match": {{"criterion": {{"field": "signer.publisher", "operator": "equals",
                "values": ["CN=Example Tools Ltd"]}}}},
              "action": {{"type": "deny"}}}}]}}"#
    );
    let (assigned, sets) = if with_blocklist {
        (
            r#"["01936b2e-8c4a-7b3d-9f21-0a1b2c3d5010"]"#,
            format!("[{blocklist}]"),
        )
    } else {
        ("[]", "[]".to_owned())
    };
    let json = format!(
        r#"{{"schema_version": "1.0.0",
            "policy": {{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d5000", "name": "Lab", "revision": 7,
              "mode": "{mode}", "rule_sets": {assigned}}},
            "rule_sets": {sets}}}"#
    );
    PolicyDocument::from_json(&json).unwrap()
}

fn fleet(document: PolicyDocument) -> Vec<HostPolicy> {
    let document = Arc::new(document);
    (0..3)
        .map(|n| HostPolicy {
            subject: host(n, Ws),
            document: Arc::clone(&document),
        })
        .collect()
}

#[tokio::test]
async fn removing_the_recommended_blocklist_flips_ism_1544_within_one_cycle() {
    let c = catalogue();
    let inventory = BTreeMap::from([(Ws, 3)]);
    let base = all_effective(&c, &inventory);

    let with = PolicyInspector::recommended_blocklist(fleet(policy("enforce", true, true)));
    let report = engine::run(&c, &[&with as &dyn Evaluator], base.clone(), now())
        .await
        .unwrap();
    let e = report.control("ISM-1544", Ws).unwrap();
    assert_eq!(e.outcome, Outcome::Effective);
    assert!(e.evidence_refs.contains(&EvidenceRef::new(
        EvidenceKind::PolicyRevision,
        "01936b2e-8c4a-7b3d-9f21-0a1b2c3d5000@7"
    )));

    let without = PolicyInspector::recommended_blocklist(fleet(policy("enforce", false, true)));
    let report = engine::run(&c, &[&without as &dyn Evaluator], base, at(HOUR))
        .await
        .unwrap();
    assert_eq!(
        report.control("ISM-1544", Ws).unwrap().outcome,
        Outcome::Ineffective
    );
    assert_eq!(
        achieved(&report, Strategy::ApplicationControl),
        MaturityLevel::Ml1
    );
}

#[test]
fn recommended_blocklist_must_be_mandatory_and_enforced() {
    use super::policy_inspection::recommended_blocklist;
    assert!(recommended_blocklist(&policy("enforce", true, true)).is_ok());
    assert!(
        recommended_blocklist(&policy("enforce", true, false))
            .unwrap_err()
            .contains("not mandatory")
    );
    assert!(
        recommended_blocklist(&policy("enforce", false, true))
            .unwrap_err()
            .contains("no `Blocklist/Recommended`")
    );
    let audit = PolicyInspector::recommended_blocklist(fleet(policy("audit", true, true)));
    let Observation::Results { results, .. } = audit.inspect() else {
        panic!()
    };
    assert!(
        results
            .iter()
            .all(|r| r.audit_mode && r.status == Status::Pass)
    );
}

#[tokio::test]
async fn run_rejects_unknown_and_duplicate_evaluators() {
    let c = catalogue();
    let mut unknown = PolicyInspector::recommended_blocklist(Vec::new());
    unknown.id = "policy.nonexistent";
    let err = engine::run(&c, &[&unknown as &dyn Evaluator], Inputs::default(), now()).await;
    assert_eq!(
        err.unwrap_err().to_string(),
        "evaluator `policy.nonexistent` is not in the catalogue"
    );
    let a = PolicyInspector::recommended_blocklist(Vec::new());
    let err = engine::run(&c, &[&a as &dyn Evaluator, &a], Inputs::default(), now()).await;
    assert!(err.is_err());
}

// -------------------------------------------------------------------- risk

fn acceptance(target: Target, days: i64) -> RiskAcceptance {
    RiskAcceptance {
        target,
        justification: "Legacy line-of-business server awaiting replacement".into(),
        compensating_controls: vec!["Network isolation".into()],
        risk_before: RiskRating::High,
        risk_after: RiskRating::Medium,
        accepted_by: "tenant_admin".into(),
        accepted_at: at(-HOUR),
        expires_at: at(-HOUR + days * 24 * HOUR),
        review_date: at(-HOUR + days * 12 * HOUR),
    }
}

fn control_target(id: &str, scope: AssetClass) -> Target {
    Target::Control {
        ism_id: ism(id),
        scope,
    }
}

#[test]
fn acceptance_longer_than_a_year_is_rejected() {
    assert_eq!(
        acceptance(control_target("ISM-1490", Ifs), 365).validate(),
        Ok(())
    );
    assert_eq!(
        acceptance(control_target("ISM-1490", Ifs), 366).validate(),
        Err(AcceptanceError::Lifetime)
    );
    let mut a = acceptance(control_target("ISM-1490", Ifs), 30);
    a.review_date = at(40 * 24 * HOUR);
    assert_eq!(a.validate(), Err(AcceptanceError::ReviewDate));
    let mut a = acceptance(control_target("ISM-1490", Ifs), 30);
    a.risk_after = RiskRating::High;
    a.risk_before = RiskRating::Low;
    assert_eq!(a.validate(), Err(AcceptanceError::RiskIncreased));
}

#[test]
fn accepted_risk_is_badged_but_never_counts_as_met() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    for evaluator in ["coverage.enforcement", "harness.execution"] {
        set_class(&mut inputs, evaluator, Ifs, |s| result(s, Status::Fail));
    }
    inputs
        .acceptances
        .push(acceptance(control_target("ISM-1490", Ifs), 90));
    let report = assess(&c, &inputs, now());
    let e = report.control("ISM-1490", Ifs).unwrap();
    assert_eq!((e.outcome, e.accepted_risk), (Outcome::Ineffective, true));
    assert!(!report.control("ISM-0843", Ws).unwrap().accepted_risk);
    let ac = report.strategy(Strategy::ApplicationControl).unwrap();
    assert_eq!(ac.achieved, MaturityLevel::Ml1);
    assert!(
        ac.levels[1]
            .gaps
            .iter()
            .any(|g| g.ism_id.as_str() == "ISM-1490" && g.accepted_risk)
    );
}

#[test]
fn lapsed_or_invalid_acceptances_are_ignored() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    let mut lapsed = acceptance(control_target("ISM-0843", Ws), 30);
    lapsed.accepted_at = at(-40 * 24 * HOUR);
    lapsed.expires_at = at(-10 * 24 * HOUR);
    lapsed.review_date = at(-20 * 24 * HOUR);
    inputs.acceptances.push(lapsed);
    inputs
        .acceptances
        .push(acceptance(control_target("ISM-1870", Ws), 400));
    let report = assess(&c, &inputs, now());
    assert!(report.controls.iter().all(|e| !e.accepted_risk));
}

#[test]
fn strategy_wide_acceptance_without_compensating_controls_is_ml0() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    let mut a = acceptance(
        Target::Strategy {
            strategy: Strategy::Macros,
        },
        90,
    );
    inputs.acceptances.push(a.clone());
    let report = assess(&c, &inputs, now());
    assert_eq!(
        achieved(&report, Strategy::Macros),
        MaturityLevel::Ml3,
        "compensated"
    );

    a.compensating_controls.clear();
    inputs.acceptances = vec![a];
    let report = assess(&c, &inputs, now());
    let macros = report.strategy(Strategy::Macros).unwrap();
    assert_eq!(macros.achieved, MaturityLevel::Ml0);
    assert!(macros.uncompensated_acceptance);
    assert!(report.control("ISM-1671", Ws).unwrap().accepted_risk);
    assert_eq!(
        achieved(&report, Strategy::ApplicationControl),
        MaturityLevel::Ml3
    );
}

#[test]
fn expiry_reminders_at_30_7_and_0_days() {
    let mut a = acceptance(control_target("ISM-1490", Ifs), 90);
    a.expires_at = at(30 * 24 * HOUR + HOUR);
    assert_eq!(a.reminder(now()), Some(30));
    a.expires_at = at(7 * 24 * HOUR);
    assert_eq!(a.reminder(now()), Some(7));
    a.expires_at = at(HOUR);
    assert_eq!(a.reminder(now()), Some(0));
    a.expires_at = at(10 * 24 * HOUR);
    assert_eq!(a.reminder(now()), None);
    a.expires_at = at(-HOUR);
    assert_eq!(a.reminder(now()), None);
}

// --------------------------------------------------------------- framework

const FRAMEWORK: &str = r#"
format: palisade.compliance.framework.v1
framework: example
version: "1"
source: An example framework
requirements:
  - id: EX-1
    title: Application control on endpoints
    maps_to: [ISM-0843, ISM-1490]
  - id: EX-2
    title: Recommended blocklist
    maps_to: [ISM-1544]
"#;

#[test]
fn frameworks_inherit_ism_evaluations() {
    let c = catalogue();
    let framework = Framework::from_yaml(FRAMEWORK, &c).unwrap();
    let mut inputs = all_effective(&c, &lab_inventory());
    set_class(&mut inputs, "coverage.enforcement", Ifs, audit);
    let results = framework.inherit(&assess(&c, &inputs, now()));
    assert_eq!(results[0].id, "EX-1");
    assert_eq!(
        (results[0].outcome, results[0].met),
        (Outcome::Ineffective, false)
    );
    assert_eq!(results[0].gaps, [ism("ISM-1490")]);
    assert_eq!(
        (results[1].outcome, results[1].met),
        (Outcome::Effective, true)
    );
}

#[test]
fn frameworks_reject_unknown_ism_ids() {
    let errors =
        Framework::from_yaml(&FRAMEWORK.replace("ISM-1544", "ISM-9999"), &catalogue()).unwrap_err();
    assert_eq!(
        errors,
        ["requirement `EX-2`: ISM-9999 is not in the catalogue"]
    );
}

// ----------------------------------------------------------- serialisation

#[test]
fn evaluation_json_is_stable() {
    let rules = OutcomeRules::default();
    let o = Observation::Results {
        results: vec![
            result(host(1, Ws), Status::Pass),
            SubjectResult {
                evidence_refs: vec![
                    EvidenceRef::new(EvidenceKind::Event, "b"),
                    EvidenceRef::new(EvidenceKind::Event, "a"),
                    EvidenceRef::new(EvidenceKind::Event, "a"),
                ],
                ..SubjectResult::new(host(2, Ws), Status::Fail)
            },
        ],
        evidence_refs: Vec::new(),
    };
    let e = evaluate(&cx(ProductRole::Enforce, 2, &rules), Some(&o));
    let json = serde_json::to_string(&e).unwrap();
    assert_eq!(
        json,
        concat!(
            r#"{"evaluator":"coverage.enforcement","scope":"workstation","outcome":"ineffective","#,
            r#""evidence_quality":"good","scope_counts":{"total":2,"passing":1,"failing":1,"unknown":0},"#,
            r#""evidence_refs":[{"kind":"host","id":"00000000-0000-7000-8000-000000000001"},"#,
            r#"{"kind":"event","id":"a"},{"kind":"event","id":"b"}],"#,
            r#""computed_at":"2026-12-01T00:00:00.000000Z","explanation":"1 of 2 in-scope assets fail."}"#
        )
    );
    let back: super::evaluators::Evaluation = serde_json::from_str(&json).unwrap();
    assert_eq!(back, e);
}

#[test]
fn report_json_is_deterministic_and_round_trips() {
    let c = catalogue();
    let mut inputs = all_effective(&c, &lab_inventory());
    set_class(&mut inputs, "coverage.enforcement", Ifs, audit);
    inputs
        .acceptances
        .push(acceptance(control_target("ISM-1490", Ifs), 90));
    inputs
        .targets
        .insert(Strategy::ApplicationControl, MaturityLevel::Ml2);
    let first = serde_json::to_string(&assess(&c, &inputs, now())).unwrap();
    // Input order does not matter: reverse every observation's results.
    for o in inputs.observations.values_mut() {
        if let Observation::Results { results, .. } = o {
            results.reverse();
        }
    }
    let second = serde_json::to_string(&assess(&c, &inputs, now())).unwrap();
    assert_eq!(first, second);
    let back: Report = serde_json::from_str(&first).unwrap();
    assert_eq!(serde_json::to_string(&back).unwrap(), first);
    assert!(first.contains(
        r#""strategy":"application_control","achieved":"ML1","target":"ML2","meets_target":false"#
    ));
}

#[test]
fn level_filter_lists_the_controls_a_level_requires() {
    let c = catalogue();
    let report = assess(&c, &all_effective(&c, &lab_inventory()), now());
    let ml1: Vec<_> = report
        .at_level(&c, MaturityLevel::Ml1)
        .into_iter()
        .filter(|e| c.control(&e.ism_id).unwrap().strategy == Strategy::ApplicationControl)
        .map(|e| (e.ism_id.to_string(), e.scope))
        .collect();
    assert_eq!(
        ml1,
        [
            ("ISM-0843".to_owned(), Ws),
            ("ISM-1870".to_owned(), Ws),
            ("ISM-1657".to_owned(), Ws)
        ]
    );
}

#[test]
fn catalogue_json_round_trips() {
    let c = catalogue();
    let json = serde_json::to_string(&c).unwrap();
    let back: Catalogue = serde_json::from_str(&json).unwrap();
    assert_eq!(back, c);
    assert!(json.contains(r#""e8_levels":["ML1","ML2","ML3"]"#));
}

#[test]
fn ism_ids_parse_strictly() {
    assert!(IsmId::parse("ISM-0843").is_ok());
    for bad in ["ism-0843", "ISM-843", "ISM-08430", "ISM-08a3", "0843"] {
        assert!(IsmId::parse(bad).is_err(), "{bad}");
    }
}
