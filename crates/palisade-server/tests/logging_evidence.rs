//! Logging evidence tamper scenario (#217).
//!
//! Stores a device's chained events the way ingest does (canonical JSON,
//! SHA-256 digest, `prev_hash` link), verifies the store, tampers with one
//! stored event, and checks that the next verification flips ISM-1815 to
//! Ineffective and that a sealed evidence report detects later edits.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use palisade_proto::events::{Event, Timestamp};
use palisade_server::compliance::Outcome;
use palisade_server::compliance::evaluators::logging::integrity::{
    FaultKind, IntegrityStatus, StoredEventRow, envelope_digest, verify_device_chain,
};
use palisade_server::compliance::evaluators::logging::report::{self, AttestationKey};
use palisade_server::compliance::evaluators::logging::{
    Alerting, Archival, CapPolicy, LoggingMetrics, Retention, ServerTime, Thresholds,
    evaluate_protection,
};
use serde_json::json;

const DEVICE: &str = "019a0000-0000-7000-8000-000000000001";
const TENANT: &str = "019a0000-0000-7000-8000-00000000aaaa";
const NOW: i64 = 1_796_083_200_000_000;

fn event(seq: u64, prev: Option<[u8; 32]>) -> Event {
    let mut v = json!({
        "schema_version": "1.4.0",
        "event_id": format!("019a0000-0000-7000-8000-{:012x}", seq + 1),
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": if seq.is_multiple_of(2) { "allowed" } else { "blocked" },
        "mode": "enforce",
        "severity": 3,
        "description": "A decision.",
        "ts": Timestamp::from_unix_micros(NOW - 1_000_000 * i64::try_from(seq).unwrap()).unwrap().to_string(),
        "clock_synced": true,
        "tenant_id": TENANT,
        "host": {"id": DEVICE},
        "seq": seq,
        "file": {
            "path_normalised": format!("C:\\Tools\\tool{seq}.exe"),
            "device_type": "fixed",
            "user_writable_location": false,
            "hashes": {"sha256": "ab".repeat(32)},
        },
    });
    if let Some(p) = prev {
        v["prev_hash"] = json!(p.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
    Event::from_json(&v.to_string()).unwrap()
}

/// Ingest as the server does: digest the canonical envelope and link it.
fn ingest(n: u64) -> Vec<StoredEventRow> {
    let mut rows: Vec<StoredEventRow> = Vec::new();
    for seq in 0..n {
        let prev = rows.last().map(|r| r.digest);
        let e = event(seq, prev);
        assert_eq!(e.validate(), Ok(()));
        let envelope = e.to_canonical_json().unwrap();
        rows.push(StoredEventRow {
            seq,
            digest: envelope_digest(&envelope),
            prev_hash: e.prev_hash.map(|h| *h.as_bytes()),
            envelope,
        });
    }
    rows
}

fn metrics(store: &[StoredEventRow]) -> LoggingMetrics {
    let now = Timestamp::from_unix_micros(NOW).unwrap();
    LoggingMetrics {
        now,
        tenant_id: TENANT.to_owned(),
        hosts: Vec::new(),
        policies: Vec::new(),
        harness_blocked_run: None,
        latency: Vec::new(),
        destinations: Vec::new(),
        integrity: IntegrityStatus {
            chains: vec![verify_device_chain(DEVICE, None, store)],
            anchors_verified: None,
        },
        db_roles: Vec::new(),
        rbac_enforced: true,
        events_read_principals: Vec::new(),
        samples: Vec::new(),
        schema_checked: 0,
        schema_failed: 0,
        server_time: ServerTime::default(),
        retention: Retention {
            searchable_days: 365,
            tenant_created: now,
            oldest_searchable: None,
            cap_policy: CapPolicy::Uncapped,
            unarchived_deletions: 0,
        },
        archival: Archival::default(),
        last_ingest: Some(now),
        alerting: Alerting::default(),
    }
}

#[test]
fn tampering_with_one_stored_event_flips_ism_1815_after_the_next_verification() {
    let mut store = ingest(8);
    let before = evaluate_protection(&metrics(&store));
    assert_eq!(before.outcome, Outcome::Effective, "{before:#?}");

    // An attacker with database access rewrites one stored event: a block
    // becomes an allow. The stored digest is left alone.
    store[5].envelope = store[5].envelope.replace("\"blocked\"", "\"allowed\"");

    let after = evaluate_protection(&metrics(&store));
    assert_eq!(after.outcome, Outcome::Ineffective);
    assert!(
        after
            .reasons
            .iter()
            .any(|r| r.contains("modified") && r.contains("seq 5")),
        "{after:#?}"
    );

    // Rewriting the digest too only moves the break to the next link.
    store[5].digest = envelope_digest(&store[5].envelope);
    let chain = verify_device_chain(DEVICE, None, &store);
    assert_eq!(chain.faults.len(), 1);
    assert_eq!(
        (chain.faults[0].seq, chain.faults[0].kind),
        (6, FaultKind::BrokenLink)
    );
}

#[test]
fn sealed_report_records_the_tamper_and_detects_later_edits() {
    let mut store = ingest(4);
    store[2].envelope.push(' ');
    let key = AttestationKey::new("k1", b"an attestation secret of 32 byte");
    let sealed = report::generate(&metrics(&store), &Thresholds::default(), &key).unwrap();
    assert_eq!(sealed.body.integrity.faults.len(), 1);
    assert_eq!(sealed.body.overall, Outcome::Ineffective);
    assert_eq!(report::verify(&sealed, &key), Ok(()));

    // Hiding the fault in the sealed report breaks the attestation.
    let mut edited = sealed;
    edited.body.integrity.faults.clear();
    assert!(report::verify(&edited, &key).is_err());
}
