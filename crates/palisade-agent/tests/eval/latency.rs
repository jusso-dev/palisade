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

/// The #3 budget covers full file identification and a cached record lookup.
/// File generation, key construction and result checks are outside both timers.
#[test]
#[ignore = "50 MB release-mode performance measurement on reference hardware"]
fn full_identity_50mb_budget() {
    use palisade_agent::telemetry::eval::{IdentityCache, IdentityCacheKey};
    use palisade_fileid::identity::{identify, identify_with_parallel_hashes};

    const BYTES: usize = 50_000_000;
    let scratch = common::ScratchDir::new("identity-budget");
    let path = scratch.0.join("reference.exe");
    {
        let mut pe = PeBuilder::default();
        let aligned = BYTES / common::FILE_ALIGNMENT as usize * common::FILE_ALIGNMENT as usize;
        let payload = aligned - common::SIZE_OF_HEADERS as usize;
        pe.sections[0].data = (0..=u8::MAX).cycle().take(payload).collect();
        pe.overlay.resize(BYTES - aligned, 0);
        let mut image = pe.build();
        // The shared signing fixture uses one mapped page per section.
        // Describe this image's large .text in its PE32+ optional header.
        let code_size = u32::try_from(payload).unwrap();
        let page = common::SECTION_ALIGNMENT;
        let image_size = page + code_size.div_ceil(page) * page;
        let header = common::OPT_OFFSET;
        image[header + 4..header + 8].copy_from_slice(&code_size.to_le_bytes());
        image[header + 8..header + 12].fill(0);
        image[header + 56..header + 60].copy_from_slice(&image_size.to_le_bytes());
        assert_eq!(image.len(), BYTES);
        fs::write(&path, image).unwrap();
    }

    let mut ctx = IdentityContext::untrusted(1_795_564_800);
    // Single-file CLI inspections also request the two optional flat digests.
    ctx.flat_algorithms = palisade_fileid::hash::AlgorithmSet::ALL;
    let reference = identify(&path, Tiers::ALL, &ctx).unwrap();
    assert_eq!(reference.size.computed(), Some(&(BYTES as u64)));
    assert!(reference.pe.is_computed());
    assert!(
        reference.content_tags.is_computed(),
        "enable palisade-fileid/content-rules"
    );
    let hashes = reference.hashes.computed().unwrap();
    assert_eq!(hashes.size, BYTES as u64);
    assert!(hashes.sha256.is_some() && hashes.sha1.is_some() && hashes.md5.is_some());
    assert!(hashes.sha384.is_some() && hashes.sha512.is_some());
    let authenticode = hashes.authenticode.computed().unwrap();
    assert!(authenticode.conformant && authenticode.sha256.is_some());
    assert!(authenticode.page_sha256.is_some());

    let mut full = Vec::with_capacity(21);
    for _ in 0..21 {
        let start = Instant::now();
        let id = identify_with_parallel_hashes(&path, Tiers::ALL, &ctx).unwrap();
        full.push(start.elapsed());
        assert_eq!(id.content_sha256, reference.content_sha256);
        assert_eq!(id.computed_tiers, reference.computed_tiers);
        assert_eq!(id.hashes, reference.hashes);
        assert_eq!(id.signing_state, reference.signing_state);
        assert_eq!(id.content_tags, reference.content_tags);
    }

    let key = IdentityCacheKey::new(path.to_str().unwrap(), None);
    let mut cache = IdentityCache::new(1);
    cache.insert(key.clone(), Tiers::ALL, reference);
    let mut hits = Vec::with_capacity(1_001);
    for _ in 0..1_001 {
        let start = Instant::now();
        let (tiers, id) = cache.get(&key).unwrap();
        hits.push(start.elapsed());
        assert_eq!(tiers, Tiers::ALL);
        std::hint::black_box(id);
    }
    assert_eq!(cache.hits(), hits.len() as u64);
    full.sort_unstable();
    hits.sort_unstable();
    let cold = full[full.len() / 2];
    let warm = hits[hits.len() / 2];
    eprintln!(
        "50 MB PE, full identity n={} p50={cold:?}, in-memory record lookup n={} p50={warm:?}",
        full.len(),
        hits.len()
    );
    if std::env::var("PALISADE_BUDGET").as_deref() == Ok("enforce") {
        assert!(
            cold < Duration::from_millis(150),
            "full identity p50 {cold:?}"
        );
        assert!(
            warm < Duration::from_micros(50),
            "cached record p50 {warm:?}"
        );
    }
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
