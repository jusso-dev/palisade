//! Offline replay of the public, held-out native Windows inventory (#79).
use super::*;
use crate::lookback;
use crate::recommend::guard;
use sha2::{Digest as _, Sha256};

#[derive(serde::Deserialize)]
struct Registration {
    device: String,
    application: String,
    files: Vec<serde_json::Map<String, serde_json::Value>>,
}

fn native_inventory() -> Evidence {
    let path =
        std::env::var_os("PAL_INBOX_PILOT").expect("path to decompressed evaluator-inventory.json");
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(
        Sha256Hex::from_bytes(Sha256::digest(&bytes).into()).to_string(),
        "005492ecbb389f3532237f568496093d16824851d95c9878bb187c34736ea91d"
    );
    let rows: Vec<Registration> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rows.len(), 707);
    assert_eq!(rows.iter().filter(|r| !r.files.is_empty()).count(), 652);
    let mut registrations = BTreeSet::new();
    let mut ev = Evidence::default();
    for row in rows {
        assert!(registrations.insert(row.application));
        assert_eq!(row.device, "gha/win22/20261123.376.1/x64");
        for record in row.files {
            let f = FileFacts::from_map(&record);
            let hash = f.sha256.unwrap();
            assert!(ev.files.insert(hash, f).is_none());
            ev.add_sighting(
                hash,
                Sighting {
                    device: device(1),
                    path: None,
                    first_seen: None,
                    user_writable: None,
                    fixed_volume: None,
                },
            );
        }
    }
    assert_eq!(ev.files.len(), 653);
    ev
}

fn checked_inventory<'a>(
    recommendations: &'a [crate::recommend::Recommendation],
    ev: &Evidence,
    validated: &palisade_policy::validate::ValidatedPolicy,
    evaluator: &Evaluator<'_>,
    destination: &Destination,
    fresh: &mut dyn FnMut() -> Uuid7,
) -> Vec<review::Checked<'a>> {
    recommendations
        .iter()
        .map(|rec| {
            let simulation = guard::simulate(
                validated,
                &rec.chosen.rules,
                &rec.evidence.files.iter().copied().collect(),
                &[],
                fresh,
            )
            .unwrap();
            let context = guard::Context {
                evidence: ev,
                current: Some(evaluator),
                destination,
                simulation: Some(&simulation),
                catalogue: None,
                malicious_files: None,
                provenance: None,
                reference_baseline: None,
                reputation: None,
            };
            let guardrails = guard::check(rec, &context, &guard::Settings::default());
            assert!(
                guardrails
                    .iter()
                    .any(|g| g.id == guard::GuardId::LowEvidence)
            );
            assert!(
                guardrails
                    .iter()
                    .any(|g| g.id == guard::GuardId::SimulationUnavailable)
            );
            review::Checked {
                recommendation: rec,
                guardrails,
                simulation: Some(simulation),
                destination: destination.clone(),
            }
        })
        .collect()
}

#[test]
#[ignore = "requires the public native pilot archive; see docs/testing.md"]
fn held_out_native_inventory_bulk_triage() {
    let ev = native_inventory();
    let apps = apps(&ev);
    let now = at(30 * DAY_SECS);
    let base = policy(&[], &[]);
    let validated = base.clone().validate().unwrap();
    let evaluator = Evaluator::new(&validated).unwrap();
    let initial = run_scan(&ev, Some(&base), now);
    let c = &initial.coverage;
    assert_eq!(
        (c.files_detected, c.apps_decided, c.executions),
        (653, 0, 0)
    );
    assert_eq!(initial.candidates.len(), c.apps_unmanaged);
    assert_eq!(
        initial
            .candidates
            .iter()
            .map(|c| &c.key)
            .collect::<BTreeSet<_>>()
            .len(),
        c.apps_unmanaged
    );
    assert!(
        initial
            .candidates
            .windows(2)
            .all(|w| w[0].score >= w[1].score)
    );
    assert_eq!(
        initial
            .candidates
            .iter()
            .map(|c| c.files.len())
            .sum::<usize>(),
        653
    );
    assert_eq!(
        initial
            .candidates
            .iter()
            .flat_map(|c| &c.files)
            .collect::<BTreeSet<_>>()
            .len(),
        653
    );
    assert!(initial.candidates.iter().any(|c| c.files.len() > 1));

    let mut items = refreshed(&[], &initial, now).items;
    let mut selected: Vec<_> = items
        .iter_mut()
        .filter(|i| matches!(i.subject, Subject::Application { .. }) && i.band == Band::Low)
        .take(50)
        .collect();
    assert_eq!(selected.len(), 50);
    let hashes: BTreeSet<_> = selected
        .iter()
        .flat_map(|i| i.files.iter().copied())
        .collect();
    let config = Config {
        selected: Some(hashes.clone()),
        allowed: [crate::recommend::Identity::Hash].into(),
        ..Config::default()
    };
    let mut fresh = ids();
    let recs = recommend(&ev, &apps, Some(&evaluator), &config, now, &mut fresh);
    let destination = Destination {
        group: Some(group_id()),
        allowlist: None,
        global: false,
        devices: 1,
    };
    let checked = checked_inventory(
        &recs.recommendations,
        &ev,
        &validated,
        &evaluator,
        &destination,
        &mut fresh,
    );
    let mut reviews = review::intake(&[], &checked, uuid(900), now, &mut fresh).items;
    // The capture has no execution stream to replay, even after explicit opt-in.
    let enabled = review::AutoApply {
        mode: review::Mode::AutoApply,
        destinations: [group_id()].into(),
        ..review::AutoApply::default()
    };
    assert!(!reviews.is_empty());
    assert!(
        review::auto_apply(&base, &mut reviews, &enabled, 0, now, &mut fresh)
            .unwrap()
            .is_none()
    );
    assert!(
        reviews
            .iter()
            .all(|item| item.status == review::Status::Held
                && item.approvals.is_empty()
                && item.change.is_none())
    );
    // Regenerate rule IDs on a second run over the same inventory. Suppression uses the review key.
    let first_id = reviews[0].id;
    let first_key = reviews[0].key.clone();
    review::act(
        &mut reviews[0],
        review::Action::Dismiss {
            scope: review::DismissScope::Recommendation,
        },
        "test-reviewer",
        Some("defer"),
        now,
    )
    .unwrap();
    let next = recommend(&ev, &apps, Some(&evaluator), &config, now, &mut fresh);
    let rerun = checked_inventory(
        &next.recommendations,
        &ev,
        &validated,
        &evaluator,
        &destination,
        &mut fresh,
    );
    assert_eq!(rerun.len(), checked.len());
    assert_ne!(
        rerun[0].recommendation.chosen.rules[0].id,
        checked[0].recommendation.chosen.rules[0].id
    );
    let suppressed = review::intake(&reviews, &rerun, uuid(901), now, &mut fresh);
    assert_eq!(suppressed.hidden, [first_key]);
    assert!(!suppressed.items.iter().any(|i| i.id == first_id));
    review::act(
        &mut reviews[0],
        review::Action::Restore,
        "test-reviewer",
        None,
        now,
    )
    .unwrap();
    let restored = review::intake(&reviews, &rerun, uuid(902), now, &mut fresh);
    assert!(restored.hidden.is_empty());
    assert!(
        restored
            .items
            .iter()
            .any(|i| i.id == first_id && i.status == review::Status::Held)
    );
    for item in &mut selected {
        let linked: Vec<_> = reviews
            .iter()
            .filter(|r| r.files.iter().any(|f| item.files.contains(f)))
            .cloned()
            .collect();
        approve(item, &linked, "test-operator", None, now).unwrap();
    }
    for item in &mut reviews {
        assert_eq!(item.status, review::Status::Held);
        review::act(item, review::Action::Approve, "test-reviewer-1", None, now).unwrap();
        assert_eq!(item.status, review::Status::Held);
        review::act(item, review::Action::Approve, "test-reviewer-2", None, now).unwrap();
    }
    let (change, _) =
        review::apply(&base, &mut reviews, "test-reviewer-2", now, &mut fresh).unwrap();
    let (back, _, _) = review::revert(
        &change.change.document,
        &change,
        &mut reviews.clone(),
        "test-reviewer",
        Some("full-run audit"),
        now,
        &mut fresh,
    )
    .unwrap();
    assert_eq!(
        back.change.document.policy.revision,
        base.policy.revision + 2
    );
    let mut expected = base.clone();
    expected.policy.revision = back.change.document.policy.revision;
    assert_eq!(
        back.change.document.to_json_pretty().unwrap().as_bytes(),
        expected.to_json_pretty().unwrap().as_bytes()
    );
    assert_eq!(
        run_scan(&ev, Some(&back.change.document), now).coverage,
        initial.coverage
    );
    let updated = change.change.document;
    assert_eq!(updated.policy.revision, base.policy.revision + 1);
    let after = run_scan(&ev, Some(&updated), now);
    assert_eq!(after.coverage.apps_decided, 50);
    assert_eq!(after.coverage.files_decided, hashes.len());
    let changes = refresh(
        &items,
        &after,
        &reviews,
        Some(group_id()),
        &Escalation::default(),
        now,
        &mut fresh,
    );
    assert_eq!(
        changes
            .items
            .iter()
            .filter(|i| i.status == Status::Resolved)
            .count(),
        50
    );
    let current: BTreeMap<_, _> = items
        .into_iter()
        .chain(changes.items)
        .map(|item| (item.id, item))
        .collect();
    let mut current: Vec<_> = current.into_values().collect();
    let unresolved = lookback::unresolved_triage_by_device(&current, &ev);
    assert_eq!(
        unresolved[&device(1)],
        u64::try_from(after.coverage.apps_unmanaged).unwrap()
    );
    let updated = updated.validate().unwrap();
    let request = lookback::Request {
        policy: &updated,
        library: None,
        candidate: None,
        devices: [device(1)].into(),
        until: now.unix_micros() / 1_000_000,
        params: lookback::ReadinessParams::default(),
        unresolved_triage_by_device: unresolved,
        inbox_coverage: Some(after.coverage.clone()),
    };
    let report = lookback::analyse(&request, &[]).unwrap();
    assert_eq!(report.inbox_coverage.as_ref(), Some(&after.coverage));
    assert_eq!(
        (
            report.devices_ready,
            report.devices_insufficient_data,
            report.totals.events
        ),
        (0, 1, 0)
    );
    // In a separate local policy draft, explicitly deny everything left by hash.
    // The capture supplies no actual admin decisions or execution telemetry.
    let mut denies = Vec::new();
    for item in current.iter_mut().filter(|i| i.status == Status::Open) {
        deny(
            item,
            &ev.files,
            "test-reviewer",
            Some("test remaining coverage"),
            now,
            &mut fresh,
        )
        .unwrap();
        let Some(Decision::Deny { rules }) = &item.decision else {
            panic!("missing deny drafts");
        };
        denies.extend(rules.iter().cloned());
    }
    let mut decided =
        crate::recommend::change::with_rules(updated.document(), &[], &[], &mut fresh)
            .unwrap()
            .document;
    append_denies(&mut decided, fresh(), denies).unwrap();
    let final_scan = run_scan(&ev, Some(&decided), now);
    assert_eq!(final_scan.coverage.apps_detected, c.apps_detected);
    assert_eq!(final_scan.coverage.apps_decided, c.apps_detected);
    assert_eq!(
        final_scan.coverage.apps_denied,
        after.coverage.apps_unmanaged
    );
    assert_eq!(
        (
            final_scan.coverage.files_decided,
            final_scan.coverage.apps_unmanaged
        ),
        (653, 0)
    );
    assert_eq!(final_scan.coverage.coverage_pct, 100.0);
    let resolved = refresh(
        &current,
        &final_scan,
        &reviews,
        Some(group_id()),
        &Escalation::default(),
        now,
        &mut fresh,
    );
    assert_eq!(resolved.items.len(), after.coverage.apps_unmanaged);
    assert!(
        resolved.items.iter().all(|i| i.status == Status::Resolved
            && matches!(i.resolution, Some(Resolution::Denied { .. })))
    );
    let final_items: BTreeMap<_, _> = current
        .into_iter()
        .chain(resolved.items)
        .map(|i| (i.id, i))
        .collect();
    let unresolved =
        lookback::unresolved_triage_by_device(&final_items.into_values().collect::<Vec<_>>(), &ev);
    assert!(unresolved.is_empty());
    let decided = decided.validate().unwrap();
    let request = lookback::Request {
        policy: &decided,
        unresolved_triage_by_device: unresolved,
        inbox_coverage: Some(final_scan.coverage.clone()),
        ..request
    };
    let final_report = lookback::analyse(&request, &[]).unwrap();
    assert_eq!(final_report.inbox_coverage, Some(final_scan.coverage));
    assert_eq!(
        (
            final_report.devices_ready,
            final_report.devices_insufficient_data
        ),
        (0, 1)
    );
    println!(
        "{} grouped applications; {} inbox subjects; {} multi-file subjects; {} reviewed recommendations; {} selected files; {} remaining subjects",
        apps.len(),
        c.apps_detected,
        initial
            .candidates
            .iter()
            .filter(|c| c.files.len() > 1)
            .count(),
        reviews.len(),
        hashes.len(),
        after.coverage.apps_unmanaged
    );
}

#[test]
#[ignore = "requires the public native pilot archive; see docs/testing.md"]
fn held_out_native_installer_product_qualification() {
    use crate::recommend::Identity;
    let ev = native_inventory();
    let apps = apps(&ev);
    assert!(ev.executions.is_empty());
    let mut installers = 0;
    let mut qualified = 0;
    for (hash, file) in &ev.files {
        if file.kind != Some(crate::apps::FileKind::Installer) {
            continue;
        }
        installers += 1;
        // An explicit single-file review, with the entire inventory as the
        // comparison set. Each request keeps the normal recommendation cap.
        let config = Config {
            selected: Some([*hash].into()),
            allowed: [Identity::InstallerProduct].into(),
            ..Config::default()
        };
        let report = recommend(&ev, &apps, None, &config, at(0), &mut ids());
        if file.publisher.is_none() || !file.installer_verified {
            assert!(report.recommendations.is_empty());
            continue;
        }
        let [rec] = &report.recommendations[..] else {
            panic!("expected one draft for {hash}")
        };
        assert_eq!(rec.chosen.identity, Identity::InstallerProduct);
        assert_eq!(rec.evidence.executions, 0);
        assert!(rec.chosen.also_allows.is_empty());
        qualified += 1;
    }
    assert_eq!((installers, qualified), (624, 598));
}
