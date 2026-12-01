//! Process-start evaluation timing from file-version lookup through event construction.
//! The first sample of each group uses a new identity cache. Classify every
//! subsequent sample by the measured cache result, including second-boundary misses.

use super::*;
use palisade_agent::platform::SystemClock;
use std::time::Instant;

const GROUPS: u32 = 48;
const REPEATS: u32 = 6;

fn p95(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    samples[(samples.len() * 95).div_ceil(100) - 1]
}

fn measure(
    environment: &str,
    paths: &[String],
    identifier: Arc<dyn FileIdentifier>,
) -> (Duration, Duration) {
    let dir = TempDir::new("identity-latency");
    // A signer rule requests T0–T3. The unmatched rule exercises the audit
    // deny path, with the resolved SHA-256 carried by the decision event.
    let spki = "00".repeat(32);
    let rule = criterion(PolicyField::SignerSpkiSha256, Operator::Equals, &[&spki]);
    let policy = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, rule)))
        .build();
    let policy = activate_policy(dir.path(), policy, 2);
    let mut cold = Vec::new();
    let mut warm = Vec::new();
    for group in 0..GROUPS {
        let evaluator = ExecutionEvaluator::new(
            policy.clone(),
            identifier.clone(),
            Arc::new(SystemClock),
            VolumeMap::new(),
            PathVariables::new(),
        );
        let path = &paths[group as usize % paths.len()];
        for sample in 0..REPEATS {
            let event = TelemetryEvent::ProcessStart {
                process: Box::new(proc_info(group * REPEATS + sample + 100, path)),
                ancestry: Vec::new(),
            };
            let (hits, misses, _) = evaluator.cache_stats();
            let started = Instant::now();
            let output = evaluator.evaluate_event(&event);
            let elapsed = started.elapsed();
            let (new_hits, new_misses, entries) = evaluator.cache_stats();
            assert_eq!(
                output
                    .decision
                    .as_ref()
                    .map(palisade_policy::decision::Decision::outcome),
                Some(palisade_policy::decision::Outcome::Blocked)
            );
            assert!(
                output.events.iter().any(|e| {
                    e.event_type == EventType::ExecDecision
                        && e.outcome == EventOutcome::Audited
                        && e.file.as_ref().is_some_and(|f| f.hashes.sha256.is_some())
                }),
                "missing audited identity for {path}"
            );
            assert!(entries > 0, "no strong file stamp for {path}");
            if new_hits == hits + 1 && new_misses == misses {
                assert_ne!(sample, 0, "first lookup in a fresh cache");
                warm.push(elapsed);
            } else {
                assert_eq!(
                    (new_hits, new_misses),
                    (hits, misses + 1),
                    "unclassified sample"
                );
                cold.push(elapsed);
            }
        }
    }
    assert!(cold.len() >= GROUPS as usize);
    assert!(
        warm.len() >= (GROUPS * (REPEATS - 2)) as usize,
        "too few warm samples"
    );
    let (cold_p95, warm_p95) = (p95(&mut cold), p95(&mut warm));
    eprintln!(
        "{environment}: audited process start including T0–T3 identity; cold n={} p95={cold_p95:?}, warm n={} p95={warm_p95:?}",
        cold.len(),
        warm.len()
    );
    (cold_p95, warm_p95)
}

#[test]
fn portable_identity_latency() {
    let signature = fixture("rsa2048-sha256.p7");
    let mut identifier = SyntheticFileIdentifier::new();
    let path = r"C:\Program Files\Acme\tool.exe".to_owned();
    identifier.add(
        &path,
        signed_image(&signature),
        Some(embedded_root(&signature)),
    );
    measure(
        "portable signed PE, synthetic file stamp",
        &[path],
        Arc::new(identifier),
    );
}

#[cfg(windows)]
#[test]
#[ignore = "measures system binaries on a Windows NTFS volume with an active USN journal"]
fn native_identity_latency() {
    use palisade_agent::telemetry::eval::FsFileIdentifier;
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    let paths: Vec<_> = ["cmd.exe", "whoami.exe", "where.exe"]
        .map(|name| system.join(name).to_str().unwrap().to_owned())
        .into_iter()
        .collect();
    let identifier = Arc::new(FsFileIdentifier::new(Arc::new(SystemClock)));
    let (cold, warm) = measure("native Windows NTFS", &paths, identifier);
    assert!(warm < Duration::from_millis(20), "warm p95 {warm:?}");
    assert!(cold < Duration::from_millis(300), "cold p95 {cold:?}");
}
