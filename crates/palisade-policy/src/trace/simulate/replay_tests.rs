use super::*;

const APPROVED_SHA256: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn workstation() -> ValidatedPolicy {
    PolicyDocument::from_json(include_str!(
        "../../../tests/fixtures/valid/workstation-baseline.json"
    ))
    .unwrap()
    .validate()
    .unwrap()
}

fn executable(event_id: &str) -> FactsSnapshot {
    serde_json::from_value(serde_json::json!({"event_id":event_id, "object_type":"executable"}))
        .unwrap()
}

#[test]
fn paged_replay_and_full_diff_agree_across_thread_and_page_boundaries() {
    let policy = workstation();
    let proposal = Candidate::Mode(Mode::Audit);
    let draft = proposal.resolve(&policy).unwrap();
    let current = Simulator::new(&policy).unwrap().with_threads(4);
    let candidate = Simulator::new(&draft).unwrap();

    // Descending IDs distinguish the batch API's input order from events()'s sorted order.
    let events: Vec<_> = (0..1025)
        .rev()
        .map(|id| {
            let mut event = executable(&format!("event-{id:04}"));
            match id % 3 {
                0 => {
                    event
                        .facts
                        .values
                        .insert(Field::HashSha256, APPROVED_SHA256.into());
                }
                1 => event.device_state.mode = Some(Mode::Disabled),
                _ => {} // No identity evidence was recorded for this execution.
            }
            event
        })
        .collect();

    let expected = current.events(&events, Some(&proposal)).unwrap();
    let expected_summary = current.run(&events, Some(&proposal)).unwrap().summary;
    for page_size in [137, events.len()] {
        let mut totals = DiffSummary::default();
        let mut ordered = expected.iter().rev();
        for page in events.chunks(page_size) {
            let results = current.replay_batch(page, Some(&candidate)).unwrap();
            assert_eq!(results.len(), page.len());
            for (event, result) in page.iter().zip(results) {
                let replay = result.unwrap();
                let reference = ordered.next().unwrap();
                assert_eq!(reference.event_id, event.event_id);
                assert_eq!(SimDecision::of(replay.current.as_ref()), reference.current);
                assert_eq!(replay.change, reference.change);
                if let Some(decision) = replay.current {
                    assert_eq!(decision.trace_id(), trace_id(&event.event_id));
                }
                totals.record(replay.change);
            }
        }
        assert!(ordered.next().is_none());
        assert_eq!(totals.events, 1025);
        assert_eq!(totals.newly_allowed, 341);
        assert_eq!(totals.unchanged, 684);
        assert_eq!(totals, expected_summary);
    }
}

#[test]
fn a_malformed_event_does_not_discard_its_neighbours() {
    let policy = workstation();
    let sim = Simulator::new(&policy).unwrap();
    let mut malformed = executable("bad");
    malformed.context.session_type = Some("unexpected".into());
    let mut disabled = executable("off");
    disabled.device_state.mode = Some(Mode::Disabled);

    let mut batch = sim
        .replay_batch(&[executable("missing"), malformed, disabled], None)
        .unwrap()
        .into_iter();
    let missing = batch.next().unwrap().unwrap();
    assert_eq!(missing.change, Change::Unchanged);
    assert_eq!(
        SimOutcome::of(missing.current.as_ref()),
        SimOutcome::Blocked
    );
    let err = batch.next().unwrap().unwrap_err();
    assert_eq!(
        err.to_string(),
        "event bad: unknown session type unexpected"
    );
    let off = batch.next().unwrap().unwrap();
    assert_eq!(off.change, Change::Unchanged);
    assert!(off.current.is_none());
    assert!(batch.next().is_none());
}

#[test]
fn removing_a_publisher_rule_only_changes_executions_with_a_trusted_signer() {
    let policy = workstation();
    let current = Simulator::new(&policy).unwrap();
    let proposal = Candidate::Change(ChangeSet {
        remove_rules: vec!["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e72".parse().unwrap()],
        ..ChangeSet::default()
    });
    let draft = proposal.resolve(&policy).unwrap();
    let candidate = Simulator::new(&draft).unwrap();

    for (status, expected) in [
        ("valid", Change::NewlyBlocked),
        ("catalog_signed", Change::NewlyBlocked),
        ("valid_expired_timestamped", Change::NewlyBlocked),
        ("expired", Change::Unchanged),
        ("revoked", Change::Unchanged),
        ("untrusted_root", Change::Unchanged),
        ("digest_mismatch", Change::Unchanged),
    ] {
        let snapshot = serde_json::from_value(serde_json::json!({
            "event_id":status,
            "object_type":"executable",
            "variables":{"TEMP":[r"C:\Temp"]},
            "facts":{
                "values":{"meta.product_name":"Example Editor"},
                "path":{"path":r"C:\Apps\editor.exe","user_writable":false},
                "signers":[{
                    "status":status,"publisher":"Example Software Ltd",
                    "catalog":status == "catalog_signed",
                    "timestamp":1700000000
                }]
            }
        }))
        .unwrap();
        let result = current
            .replay_batch(&[snapshot], Some(&candidate))
            .unwrap()
            .remove(0)
            .unwrap();
        assert_eq!(result.change, expected, "{status}");
        let outcome = match expected {
            Change::NewlyBlocked => SimOutcome::Allowed,
            _ => SimOutcome::Blocked,
        };
        assert_eq!(SimOutcome::of(result.current.as_ref()), outcome, "{status}");
    }
}
