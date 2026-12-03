//! Performance budget harness (#42) read from `perf-budget.toml` (smoke by default; `PALISADE_BUDGET=enforce` checks bounds).

#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use hdrhistogram::Histogram;
use serde::Deserialize;

use palisade_policy::bundle::{self, BundleLimits};
use palisade_policy::decision::TraceId;
use palisade_policy::demand::FactSet;
use palisade_policy::engine::{Engine, EngineConfig, FileIdentity, Outcome, Request, SystemClock};
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::PathVariables;
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{ObjectType, PrecedenceModel};
use palisade_policy::reference::{self, Case, Size};

#[derive(Deserialize)]
struct Budgets {
    regression_pct: u32,
    samples: u64,
    budget: Sections,
}
#[derive(Deserialize)]
struct Sections {
    eval: Percentiles,
    eval_1m_hashset: Percentiles,
    cache_hit: Percentiles,
    load_reference_policy: Load,
    memory: Memory,
}
#[derive(Deserialize)]
struct Percentiles {
    p50_ns: Option<u64>,
    p99_ns: Option<u64>,
    p999_ns: Option<u64>,
}
#[derive(Deserialize)]
struct Load {
    max_ms: u64,
}
#[derive(Deserialize)]
struct Memory {
    reference_policy_mib: u64,
    million_hashset_mib: u64,
    decision_cache_mib: u64,
}

fn budgets() -> Budgets {
    toml::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/perf-budget.toml"))
            .expect("perf-budget.toml"),
    )
    .expect("perf-budget.toml is valid")
}
fn enforce() -> bool {
    std::env::var("PALISADE_BUDGET").is_ok_and(|v| v == "enforce")
}
fn samples(b: &Budgets) -> u64 {
    if enforce() { b.samples } else { 300 }
}
#[expect(
    clippy::disallowed_methods,
    reason = "times the operation to check its performance bound"
)]
fn now() -> Instant {
    Instant::now()
}
fn histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 1_000_000_000, 3).unwrap()
}
fn nanos(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos())
        .unwrap_or(u64::MAX)
        .max(1)
}

fn check(name: &str, h: &Histogram<u64>, budget: &Percentiles, failures: &mut Vec<String>) {
    eprintln!(
        "{name}: p50 {} ns, p99 {} ns, p99.9 {} ns, max {} ns ({} samples)",
        h.value_at_quantile(0.5),
        h.value_at_quantile(0.99),
        h.value_at_quantile(0.999),
        h.max(),
        h.len()
    );
    if !enforce() {
        return;
    }
    for (q, label, limit) in [
        (0.5, "p50", budget.p50_ns),
        (0.99, "p99", budget.p99_ns),
        (0.999, "p99.9", budget.p999_ns),
    ] {
        if let Some(limit) = limit {
            let got = h.value_at_quantile(q);
            if got > limit {
                failures.push(format!("{name} {label} {got} ns > {limit} ns"));
            }
        }
    }
}

fn check_load_ms(label: &str, ms: u128, b: &Budgets) {
    if enforce() {
        let limit = u128::from(b.budget.load_reference_policy.max_ms);
        assert!(ms <= limit, "{label} {ms} ms > {limit} ms");
    }
}

fn run_eval_budget(size: Size, samples: u64, suffix: &str, budget: &Percentiles) {
    let policy = reference::policy(size, PrecedenceModel::DenyWins);
    let evaluator = Evaluator::new(&policy).unwrap();
    let state = DeviceState::of(&policy.document().policy);
    let (variables, context) = (PathVariables::new(), reference::context());
    let mut failures = Vec::new();
    for case in Case::ALL {
        let objects: Vec<_> = (0..256).map(|i| case.facts(i, size)).collect();
        let mut h = histogram();
        for round in 0..samples + samples / 10 {
            let facts = &objects[usize::try_from(round % 256).unwrap()];
            let subject = Subject {
                object_type: ObjectType::Executable,
                facts,
                variables: &variables,
                context: &context,
            };
            let start = now();
            let d = evaluator.evaluate_in(&subject, &state, TraceId([0; 16]));
            let t = nanos(start);
            assert_eq!(
                std::hint::black_box(d).unwrap().outcome(),
                case.expected(),
                "{case:?}"
            );
            if round >= samples / 10 {
                h.record(t).unwrap();
            }
        }
        check(
            &format!("{}{suffix}", case.name()),
            &h,
            budget,
            &mut failures,
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

fn check_bundle_load(label: &str, bytes: &[u8], indices: &[u32], b: &Budgets) {
    let start = now();
    let loaded = bundle::load(bytes, &BundleLimits::DEFAULT, None).unwrap();
    let ms = start.elapsed().as_millis();
    eprintln!("{label}: {ms} ms for {} bytes", bytes.len());
    let engine = Engine::from_loaded(loaded, EngineConfig::default());
    let policy = engine.snapshot();
    let state = DeviceState::of(&policy.policy().document().policy);
    let (variables, context) = (PathVariables::new(), reference::context());
    for case in Case::ALL {
        for &i in indices {
            let facts = case.facts(i, Size::Reference);
            let subject = Subject {
                object_type: ObjectType::Executable,
                facts: &facts,
                variables: &variables,
                context: &context,
            };
            assert_eq!(
                policy
                    .evaluator()
                    .evaluate_in(&subject, &state, TraceId([0; 16]))
                    .unwrap()
                    .outcome(),
                case.expected(),
                "{case:?} {i}"
            );
        }
    }
    check_load_ms(label, ms, b);
}

#[test]
fn the_budget_file_is_complete() {
    let b = budgets();
    let e = &b.budget.eval;
    assert_eq!(b.regression_pct, 10);
    assert!(b.samples >= 10_000);
    assert_eq!(
        (e.p50_ns, e.p99_ns, e.p999_ns),
        (Some(5_000), Some(50_000), Some(200_000))
    );
    assert_eq!(
        (
            b.budget.eval_1m_hashset.p99_ns,
            b.budget.cache_hit.p99_ns,
            b.budget.load_reference_policy.max_ms
        ),
        (Some(60_000), Some(1_000), 500)
    );
    assert_eq!(
        b.budget.memory.decision_cache_mib * (1 << 20),
        EngineConfig::default().cache.max_bytes as u64
    );
}

#[test]
fn pure_evaluation_is_within_budget() {
    let b = budgets();
    run_eval_budget(Size::Reference, samples(&b), "", &b.budget.eval);
}

#[test]
fn a_million_hash_set_is_within_budget() {
    let b = budgets();
    run_eval_budget(
        Size::Million,
        samples(&b) / 4,
        "_1m",
        &b.budget.eval_1m_hashset,
    );
}

#[test]
fn a_cache_hit_is_within_budget() {
    let b = budgets();
    let policy = reference::policy(Size::Reference, PrecedenceModel::DenyWins);
    let state = DeviceState::of(&policy.document().policy);
    let engine = Engine::new(policy, EngineConfig::default()).unwrap();
    let (variables, context, clock) = (
        PathVariables::new(),
        reference::context(),
        SystemClock::new(),
    );
    let objects: Vec<_> = (0..256)
        .map(|i| Case::HashHit.facts(i, Size::Reference))
        .collect();
    let (mut h, n) = (histogram(), samples(&b));
    for round in 0..n + 256 {
        let i = usize::try_from(round % 256).unwrap();
        let request = Request {
            subject: Subject {
                object_type: ObjectType::Executable,
                facts: &objects[i],
                variables: &variables,
                context: &context,
            },
            computed: FactSet::ALL,
            state: &state,
            trace_id: TraceId([0; 16]),
            file: Some(FileIdentity::File {
                volume_serial: 1,
                file_id: i as u128,
                change_stamp: 0,
                size: 1,
            }),
            session: None,
            expires_before: None,
        };
        let start = now();
        let out = engine.evaluate(&request, &clock);
        let t = nanos(start);
        assert!(matches!(
            std::hint::black_box(out),
            Outcome::Decided(Some(_))
        ));
        if round >= 256 {
            h.record(t).unwrap();
        }
    }
    assert!(engine.cache_stats().hits >= n);
    let mut failures = Vec::new();
    check("cache_hit", &h, &b.budget.cache_hit, &mut failures);
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn loading_the_reference_policy_and_bundles_is_within_budget() {
    let b = budgets();
    let doc = reference::document(Size::Reference, PrecedenceModel::DenyWins);
    let start = now();
    let engine = Engine::new(doc.validate().unwrap(), EngineConfig::default()).unwrap();
    let ms = start.elapsed().as_millis();
    eprintln!("load_reference_policy: {ms} ms (validate, compile and index)");
    std::hint::black_box(&engine);
    check_load_ms("load", ms, &b);

    let rules = reference::bundle(Size::Reference, PrecedenceModel::DenyWins);
    check_bundle_load("load_reference_bundle", &rules, &[7], &b);

    let hash_set = reference::hash_set_bundle(Size::Reference, PrecedenceModel::DenyWins);
    assert!(
        rules.len() - hash_set.len() >= 100_000 * 32,
        "{} bytes as a set, {} as rules",
        hash_set.len(),
        rules.len()
    );
    check_bundle_load("load_hash_set_bundle", &hash_set, &[0, 7, 99_999], &b);
}

fn resident_mib(size: Size) -> u64 {
    let json = reference::document(size, PrecedenceModel::DenyWins);
    let mut engine = None;
    let info = allocation_counter::measure(|| {
        engine =
            Some(Engine::new(json.clone().validate().unwrap(), EngineConfig::default()).unwrap());
    });
    let bytes = u64::try_from(info.bytes_current.max(0)).unwrap_or(u64::MAX);
    drop(engine);
    bytes.div_ceil(1 << 20)
}

#[test]
fn memory_is_within_budget() {
    let b = budgets();
    let (reference, million) = (resident_mib(Size::Reference), resident_mib(Size::Million));
    eprintln!("memory: reference policy {reference} MiB, 1M hash set {million} MiB");
    assert!(
        reference <= b.budget.memory.reference_policy_mib,
        "reference policy {reference} MiB > {} MiB",
        b.budget.memory.reference_policy_mib
    );
    assert!(
        million <= b.budget.memory.million_hashset_mib,
        "1M hash set {million} MiB > {} MiB",
        b.budget.memory.million_hashset_mib
    );
}
