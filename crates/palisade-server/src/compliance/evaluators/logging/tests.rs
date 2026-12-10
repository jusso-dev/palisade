#![allow(clippy::indexing_slicing)]

use palisade_proto::events::{Event, Timestamp};
use serde_json::json;

use super::integrity::{
    ChainCheck, FaultKind, IntegrityStatus, StoredEventRow, envelope_digest, verify_device_chain,
};
use super::latency::{LatencySample, hourly_rollups, percentile};
use super::report::{self, AttestationError, AttestationKey};
use super::*;
use crate::compliance::Outcome;

const TENANT: &str = "019a0000-0000-7000-8000-00000000aaaa";
const DAY: i64 = MICROS_PER_DAY;
const HOUR: i64 = MICROS_PER_HOUR;
/// 2026-12-01T00:00:00Z.
const NOW: i64 = 1_796_083_200_000_000;

fn ts(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).unwrap()
}

fn host_id(n: u32) -> String {
    format!("019a0000-0000-7000-8000-{n:012x}")
}

/// A decision event from host `host` with `outcome`, `age` before [`NOW`].
fn decision(host: u32, seq: u64, outcome: &str, age: i64) -> Event {
    let mode = if outcome == "audited" {
        "audit"
    } else {
        "enforce"
    };
    let mut v = json!({
        "schema_version": "1.4.0",
        "event_id": format!("019a0000-0000-7000-8000-{:012x}", u64::from(host) * 1000 + seq),
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": outcome,
        "mode": mode,
        "severity": 3,
        "description": format!("Execution {outcome}."),
        "ts": ts(NOW - age).to_string(),
        "clock_synced": true,
        "tenant_id": TENANT,
        "host": {"id": host_id(host), "name": format!("pc{host}")},
        "user": {"name": "alice"},
        "process": {"pid": 4242, "image_path_normalised": "C:\\Windows\\explorer.exe"},
        "seq": seq,
        "file": {
            "path_normalised": format!("C:\\Users\\alice\\app{seq}.exe"),
            "device_type": "fixed",
            "user_writable_location": true,
            "hashes": {"sha256": "ab".repeat(32)},
        },
    });
    if seq > 0 {
        v["prev_hash"] = json!("cd".repeat(32));
    }
    Event::from_json(&v.to_string()).unwrap()
}

fn host(n: u32, class: &str) -> HostLogStats {
    let enabled = ForwardedSource {
        enabled: true,
        events_seen: 12,
    };
    HostLogStats {
        host_id: host_id(n),
        host_name: Some(format!("pc{n}")),
        host_class: class.to_owned(),
        allowed: 120,
        blocked: 3,
        audited: 0,
        clock_synced: Some(true),
        clock_skew_ms: Some(40),
        backlog_oldest: None,
        local_channel_protected: Some(true),
        tls_version: Some("TLSv1.3".to_owned()),
        script_logging: enabled,
        process_creation: enabled,
        privileged_access: enabled,
    }
}

/// A chain of `n` stored rows for one device.
fn chain(n: u64) -> Vec<StoredEventRow> {
    let mut rows: Vec<StoredEventRow> = Vec::new();
    for seq in 0..n {
        let envelope = decision(1, seq, "allowed", DAY)
            .to_canonical_json()
            .unwrap();
        rows.push(StoredEventRow {
            seq,
            digest: envelope_digest(&envelope),
            prev_hash: rows.last().map(|r| r.digest),
            envelope,
        });
    }
    rows
}

/// A lab tenant with all defaults: two hosts, TLS everywhere, an intact
/// chain, 400 days of retention and a fresh verified archive.
fn lab() -> LoggingMetrics {
    let hosts = vec![host(1, "workstation"), host(2, "server")];
    let latency = (0..40)
        .flat_map(|i| {
            [1, 2].map(|h| LatencySample {
                host_id: host_id(h),
                ts: ts(NOW - i * HOUR - 30_000_000),
                ingested_at: ts(NOW - i * HOUR),
                clock_skew_ms: Some(0),
            })
        })
        .collect();
    LoggingMetrics {
        now: ts(NOW),
        tenant_id: TENANT.to_owned(),
        hosts,
        policies: vec![PolicyLogging {
            policy: "baseline".to_owned(),
            allowed_events: AllowedEventMode::Full,
        }],
        harness_blocked_run: None,
        latency,
        destinations: vec![Destination {
            name: "soc-syslog".to_owned(),
            transport: Transport::SyslogTls,
            enabled: true,
            last_ack: Some(ts(NOW - 60_000_000)),
            consecutive_failures: 0,
            last_error: None,
        }],
        integrity: IntegrityStatus {
            chains: vec![verify_device_chain(&host_id(1), None, &chain(5))],
            anchors_verified: Some(true),
        },
        db_roles: vec![DbRoleGrant {
            role: "palisade_runtime".to_owned(),
            update: false,
            delete: false,
        }],
        rbac_enforced: true,
        events_read_principals: vec!["role:auditor".to_owned()],
        samples: vec![
            decision(1, 1, "allowed", HOUR),
            decision(1, 2, "blocked", 2 * HOUR),
            decision(2, 1, "allowed", HOUR),
            decision(2, 2, "audited", 3 * HOUR),
        ],
        schema_checked: 10_000,
        schema_failed: 0,
        server_time: ServerTime {
            synced: true,
            source: Some("ntp.example.net".to_owned()),
            offset_ms: Some(2),
        },
        retention: Retention {
            searchable_days: 400,
            tenant_created: ts(NOW - 500 * DAY),
            oldest_searchable: Some(ts(NOW - 399 * DAY)),
            cap_policy: CapPolicy::Uncapped,
            unarchived_deletions: 0,
        },
        archival: Archival {
            enabled: true,
            destination: Some("object-store://archive/tenant-a".to_owned()),
            retain_years: 7,
            history: vec![
                ArchiveRun {
                    at: ts(NOW - 2 * DAY),
                    events: 9_000,
                    succeeded: true,
                    verified: true,
                },
                ArchiveRun {
                    at: ts(NOW - DAY),
                    events: 9_100,
                    succeeded: true,
                    verified: true,
                },
            ],
        },
        last_ingest: Some(ts(NOW - 5_000_000)),
        alerting: Alerting {
            enabled: true,
            acknowledgements_tracked: true,
            rule_coverage: [("workstation".to_owned(), vec!["blocked-burst".to_owned()])]
                .into_iter()
                .collect(),
            ack_times_ms: vec![60_000, 120_000, 600_000],
            open_alert_ages_ms: vec![30_000],
            sla_ms: 4 * 3_600_000,
        },
    }
}

fn t() -> Thresholds {
    Thresholds::default()
}

fn has_reason(r: &ControlResult, needle: &str) -> bool {
    r.reasons.iter().any(|x| x.contains(needle))
}

// --- Acceptance criteria -------------------------------------------------

#[test]
fn lab_tenant_with_defaults_is_effective() {
    let m = lab();
    for r in evaluate_all(&m, &t()) {
        assert_eq!(r.outcome, Outcome::Effective, "{r:#?}");
    }
}

#[test]
fn udp_syslog_destination_flips_encryption_to_ineffective() {
    let mut m = lab();
    m.destinations[0].transport = Transport::SyslogUdp;
    let r = evaluate_encrypted_transit(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "`soc-syslog`"), "{r:#?}");
    assert!(has_reason(&r, "syslog/UDP"), "{r:#?}");
}

#[test]
fn searchable_days_90_flips_retention_to_ineffective() {
    let mut m = lab();
    m.retention.searchable_days = 90;
    let r = evaluate_retention(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "90 days"), "{r:#?}");
}

#[test]
fn tampering_with_one_stored_event_flips_protection_after_verification() {
    let mut rows = chain(6);
    let mut m = lab();
    m.integrity.chains = vec![verify_device_chain(&host_id(1), None, &rows)];
    assert_eq!(evaluate_protection(&m).outcome, Outcome::Effective);

    // Rewrite one stored event's description in place.
    rows[3].envelope = rows[3]
        .envelope
        .replace("Execution allowed.", "Nothing to see.");
    m.integrity.chains = vec![verify_device_chain(&host_id(1), None, &rows)];
    let r = evaluate_protection(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "modified"), "{r:#?}");
    assert!(has_reason(&r, "seq 3"), "{r:#?}");
}

// --- Integrity -----------------------------------------------------------

#[test]
fn intact_chain_verifies() {
    let c = verify_device_chain("d", None, &chain(4));
    assert!(c.is_intact(), "{c:#?}");
    assert_eq!((c.checked, c.first_seq, c.last_seq), (4, Some(0), Some(3)));
    assert!(c.head_digest.is_some());
}

#[test]
fn empty_chain_verifies_with_no_head() {
    let c = verify_device_chain("d", None, &[]);
    assert!(c.is_intact());
    assert_eq!((c.checked, c.head_digest), (0, None));
}

#[test]
fn rewritten_digest_breaks_the_next_link() {
    let mut rows = chain(4);
    rows[1].envelope.push(' ');
    rows[1].digest = envelope_digest(&rows[1].envelope);
    let c = verify_device_chain("d", None, &rows);
    assert_eq!(c.faults.len(), 1);
    assert_eq!(
        (c.faults[0].seq, c.faults[0].kind),
        (2, FaultKind::BrokenLink)
    );
}

#[test]
fn deleted_row_is_a_gap() {
    let mut rows = chain(6);
    rows.drain(2..4);
    let c = verify_device_chain("d", None, &rows);
    assert_eq!(c.faults.len(), 1);
    assert_eq!(
        (c.faults[0].seq, c.faults[0].kind, c.faults[0].missing),
        (4, FaultKind::Gap, 2)
    );
}

#[test]
fn reordered_or_repeated_rows_are_out_of_order() {
    let mut rows = chain(3);
    rows.swap(1, 2);
    let c = verify_device_chain("d", None, &rows);
    assert!(c.faults.iter().any(|f| f.kind == FaultKind::OutOfOrder));

    let mut rows = chain(2);
    rows.push(rows[1].clone());
    let c = verify_device_chain("d", None, &rows);
    assert_eq!(c.faults.last().unwrap().kind, FaultKind::OutOfOrder);
}

#[test]
fn genesis_with_a_link_is_broken() {
    let mut rows = chain(1);
    rows[0].prev_hash = Some([7; 32]);
    let c = verify_device_chain("d", None, &rows);
    assert_eq!(c.faults[0].kind, FaultKind::BrokenLink);
}

#[test]
fn anchor_checks_the_first_link_in_the_window() {
    let rows = chain(5);
    let window = &rows[2..];
    let good = (rows[1].seq, rows[1].digest);
    assert!(verify_device_chain("d", Some(good), window).is_intact());
    let bad = (rows[1].seq, [0; 32]);
    let c = verify_device_chain("d", Some(bad), window);
    assert_eq!(
        (c.faults[0].seq, c.faults[0].kind),
        (2, FaultKind::BrokenLink)
    );
    // Without an anchor, the window's first link is trusted.
    assert!(verify_device_chain("d", None, window).is_intact());
}

// --- Latency -------------------------------------------------------------

#[test]
fn latency_is_measured_on_the_server_clock() {
    // The agent's clock runs 10 minutes fast and it knows it.
    let s = LatencySample {
        host_id: "h".to_owned(),
        ts: ts(NOW + 600_000_000 - 2_000_000),
        ingested_at: ts(NOW),
        clock_skew_ms: Some(600_000),
    };
    assert_eq!(s.latency_ms(), 2_000);
}

#[test]
fn slow_agent_clock_does_not_inflate_latency_once_corrected() {
    // The agent's clock runs 3 minutes slow.
    let s = LatencySample {
        host_id: "h".to_owned(),
        ts: ts(NOW - 180_000_000 - 1_000_000),
        ingested_at: ts(NOW),
        clock_skew_ms: Some(-180_000),
    };
    assert_eq!(s.latency_ms(), 1_000);
    let uncorrected = LatencySample {
        clock_skew_ms: None,
        ..s
    };
    assert_eq!(uncorrected.latency_ms(), 181_000);
}

#[test]
fn uncorrected_fast_clock_clamps_to_zero() {
    let s = LatencySample {
        host_id: "h".to_owned(),
        ts: ts(NOW + 60_000_000),
        ingested_at: ts(NOW),
        clock_skew_ms: None,
    };
    assert_eq!(s.latency_ms(), 0);
}

#[test]
fn percentile_is_nearest_rank() {
    let v: Vec<i64> = (1..=100).collect();
    assert_eq!(percentile(&v, 95), Some(95));
    assert_eq!(percentile(&v, 50), Some(50));
    assert_eq!(percentile(&v, 100), Some(100));
    assert_eq!(percentile(&v, 0), Some(1));
    assert_eq!(percentile(&[7], 95), Some(7));
    assert_eq!(percentile(&[], 95), None);
    assert_eq!(percentile(&[3, 1, 2], 50), Some(2));
}

#[test]
fn hourly_rollups_bucket_by_class_and_ingest_hour() {
    let m = lab();
    let r = hourly_rollups(&m.latency, |h| m.class_of(h));
    assert_eq!(r.len(), 80);
    assert!(r.iter().all(|x| x.count == 1 && x.p95_ms == 30_000));
    assert!(r.iter().all(|x| x.hour_start.unix_micros() % HOUR == 0));
    let unknown = hourly_rollups(&m.latency, |_| None);
    assert!(unknown.iter().all(|x| x.host_class == "unknown"));
    assert_eq!(unknown.iter().map(|x| x.count).sum::<u64>(), 80);
}

// --- ISM-1660 ------------------------------------------------------------

#[test]
fn allowed_mode_off_is_ineffective() {
    let mut m = lab();
    m.policies[0].allowed_events = AllowedEventMode::Off;
    let r = evaluate_central_logging(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "`baseline`"));
}

#[test]
fn allowed_summary_mode_is_effective_with_a_note() {
    let mut m = lab();
    m.policies[0].allowed_events = AllowedEventMode::Summary;
    let r = evaluate_central_logging(&m, &t());
    assert_eq!(r.outcome, Outcome::Effective);
    assert!(r.notes.iter().any(|n| n.contains("summaries")));
}

#[test]
fn host_without_blocks_needs_a_harness_run() {
    let mut m = lab();
    m.hosts[1].blocked = 0;
    let r = evaluate_central_logging(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "pc2"));

    m.harness_blocked_run = Some(ts(NOW - DAY));
    let r = evaluate_central_logging(&m, &t());
    assert_eq!(r.outcome, Outcome::Effective);
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("no blocks occurred on pc2"))
    );

    // A harness run outside the window does not count.
    m.harness_blocked_run = Some(ts(NOW - 8 * DAY));
    assert_eq!(
        evaluate_central_logging(&m, &t()).outcome,
        Outcome::Ineffective
    );
}

#[test]
fn audited_events_count_as_blocked() {
    let mut m = lab();
    m.hosts[0].blocked = 0;
    m.hosts[0].audited = 4;
    assert_eq!(
        evaluate_central_logging(&m, &t()).outcome,
        Outcome::Effective
    );
}

#[test]
fn host_without_allowed_events_is_ineffective() {
    let mut m = lab();
    m.hosts[0].allowed = 0;
    let r = evaluate_central_logging(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "pc1"));
}

#[test]
fn no_hosts_is_no_visibility() {
    let mut m = lab();
    m.hosts.clear();
    assert_eq!(
        evaluate_central_logging(&m, &t()).outcome,
        Outcome::NoVisibility
    );
}

// --- ISM-1983 ------------------------------------------------------------

#[test]
fn slow_class_p95_is_ineffective() {
    let mut m = lab();
    for s in m.latency.iter_mut().filter(|s| s.host_id == host_id(2)) {
        s.ts = ts(s.ingested_at.unix_micros() - 10 * 60_000_000);
    }
    let r = evaluate_prompt_delivery(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "`server`"), "{r:#?}");
    assert!(!has_reason(&r, "`workstation`"), "{r:#?}");
}

#[test]
fn p95_threshold_is_configurable() {
    let m = lab();
    let strict = Thresholds {
        p95_latency_ms: 10_000,
        ..t()
    };
    assert_eq!(
        evaluate_prompt_delivery(&m, &strict).outcome,
        Outcome::Ineffective
    );
}

#[test]
fn hosts_backlogged_over_24h_are_listed() {
    let mut m = lab();
    m.hosts[0].backlog_oldest = Some(ts(NOW - 30 * HOUR));
    m.hosts[1].backlog_oldest = Some(ts(NOW - 2 * HOUR));
    let r = evaluate_prompt_delivery(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "pc1 (30.0 h)"), "{r:#?}");
    assert!(!has_reason(&r, "pc2"), "{r:#?}");
}

#[test]
fn no_latency_samples_is_no_visibility() {
    let mut m = lab();
    m.latency.clear();
    assert_eq!(
        evaluate_prompt_delivery(&m, &t()).outcome,
        Outcome::NoVisibility
    );
}

// --- ISM-1984 ------------------------------------------------------------

#[test]
fn tls_versions_parse() {
    for ok in ["1.2", "1.3", "TLSv1.2", "TLS1.3", "TLS 1.3", "2.0"] {
        assert!(tls_at_least_1_2(ok), "{ok}");
    }
    for bad in ["1.0", "1.1", "TLSv1.1", "SSLv3", "", "garbage"] {
        assert!(!tls_at_least_1_2(bad), "{bad}");
    }
}

#[test]
fn old_or_missing_agent_tls_is_ineffective() {
    let mut m = lab();
    m.hosts[0].tls_version = Some("TLSv1.1".to_owned());
    m.hosts[1].tls_version = None;
    let r = evaluate_encrypted_transit(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "pc1 (TLSv1.1)"));
    assert!(has_reason(&r, "pc2 (no TLS reported)"));
}

#[test]
fn plaintext_http_and_tcp_destinations_are_ineffective_but_disabled_and_files_are_not() {
    for transport in [Transport::Http, Transport::SyslogTcp] {
        let mut m = lab();
        m.destinations[0].transport = transport;
        assert_eq!(evaluate_encrypted_transit(&m).outcome, Outcome::Ineffective);
        m.destinations[0].enabled = false;
        assert_eq!(evaluate_encrypted_transit(&m).outcome, Outcome::Effective);
    }
    let mut m = lab();
    m.destinations[0].transport = Transport::File;
    assert_eq!(evaluate_encrypted_transit(&m).outcome, Outcome::Effective);
}

// --- ISM-1815 / ISM-1985 ------------------------------------------------

#[test]
fn db_role_with_update_or_delete_is_ineffective() {
    let mut m = lab();
    m.db_roles.push(DbRoleGrant {
        role: "reporting".to_owned(),
        update: true,
        delete: true,
    });
    let r = evaluate_protection(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "`reporting` can update and delete"));
}

#[test]
fn rbac_lists_principals_or_fails() {
    let m = lab();
    let r = evaluate_protection(&m);
    assert!(r.notes.iter().any(|n| n.contains("role:auditor")));
    let mut m = lab();
    m.rbac_enforced = false;
    assert_eq!(evaluate_protection(&m).outcome, Outcome::Ineffective);
}

#[test]
fn unprotected_local_channel_is_ineffective_and_unknown_is_noted() {
    let mut m = lab();
    m.hosts[0].local_channel_protected = Some(false);
    m.hosts[1].local_channel_protected = None;
    let r = evaluate_protection(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "pc1"));
    assert!(r.notes.iter().any(|n| n.contains("1 hosts did not report")));
}

#[test]
fn anchor_mismatch_is_ineffective() {
    let mut m = lab();
    m.integrity.anchors_verified = Some(false);
    assert_eq!(evaluate_protection(&m).outcome, Outcome::Ineffective);
}

#[test]
fn unverified_store_is_no_visibility() {
    let mut m = lab();
    m.integrity.chains.clear();
    assert_eq!(evaluate_protection(&m).outcome, Outcome::NoVisibility);
}

#[test]
fn external_siem_is_noted_as_equivalent() {
    let r = evaluate_protection(&lab());
    assert!(r.notes.iter().any(|n| n.contains("SIEM or equivalent")));
}

#[test]
fn gap_fault_names_the_missing_count() {
    let mut m = lab();
    m.integrity.chains = vec![ChainCheck {
        device_id: "d1".to_owned(),
        checked: 3,
        faults: vec![super::integrity::ChainFault {
            device_id: "d1".to_owned(),
            seq: 9,
            kind: FaultKind::Gap,
            missing: 4,
        }],
        ..ChainCheck::default()
    }];
    let r = evaluate_protection(&m);
    assert!(has_reason(&r, "sequence gap"), "{r:#?}");
    assert!(has_reason(&r, "d1 seq 9 (4 missing)"), "{r:#?}");
}

// --- ISM-0585 / ISM-1959 ------------------------------------------------

#[test]
fn lab_samples_are_schema_valid_and_complete() {
    for e in lab().samples {
        assert_eq!(e.validate(), Ok(()));
        assert!(missing_content(&e).is_empty());
    }
}

#[test]
fn schema_failures_are_ineffective() {
    let mut m = lab();
    m.schema_failed = 1;
    let r = evaluate_content(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "1 of 10004"), "{r:#?}");
}

#[test]
fn missing_user_process_and_filename_is_ineffective() {
    let mut m = lab();
    let e = &mut m.samples[0];
    e.user = None;
    e.process = None;
    e.file = None;
    assert_eq!(missing_content(e), vec!["user or process", "filename"]);
    let r = evaluate_content(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "lack filename"));
}

#[test]
fn process_image_supplies_the_filename() {
    let mut e = decision(1, 1, "blocked", 0);
    e.file = None;
    assert!(missing_content(&e).is_empty());
}

#[test]
fn no_samples_is_no_visibility() {
    let mut m = lab();
    m.samples.clear();
    m.schema_checked = 0;
    assert_eq!(evaluate_content(&m).outcome, Outcome::NoVisibility);
}

// --- ISM-0988 ------------------------------------------------------------

#[test]
fn unsynced_or_skewed_hosts_lower_the_share() {
    let mut m = lab();
    m.hosts[0].clock_skew_ms = Some(-6_000);
    let r = evaluate_time(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "1 of 2 hosts (50%)"), "{r:#?}");

    let lenient = Thresholds {
        min_synced_percent: 50,
        ..t()
    };
    assert_eq!(evaluate_time(&m, &lenient).outcome, Outcome::Effective);

    let mut m = lab();
    m.hosts[1].clock_synced = Some(false);
    assert_eq!(evaluate_time(&m, &t()).outcome, Outcome::Ineffective);
}

#[test]
fn unsynced_server_clock_is_ineffective() {
    let mut m = lab();
    m.server_time.synced = false;
    let r = evaluate_time(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "ntp.example.net"));
}

#[test]
fn server_ntp_status_is_reported() {
    let r = evaluate_time(&lab(), &t());
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("ntp.example.net, offset 2 ms"))
    );
}

// --- ISM-1988 ------------------------------------------------------------

#[test]
fn young_tenant_is_on_track() {
    let mut m = lab();
    m.retention.tenant_created = ts(NOW - 100 * DAY);
    m.retention.oldest_searchable = Some(ts(NOW - 100 * DAY));
    let r = evaluate_retention(&m, &t());
    assert_eq!(r.outcome, Outcome::OnTrack);
    assert!(has_reason(&r, "100 days old"));
}

#[test]
fn young_tenant_with_short_setting_is_still_ineffective() {
    let mut m = lab();
    m.retention.tenant_created = ts(NOW - 100 * DAY);
    m.retention.oldest_searchable = Some(ts(NOW - 90 * DAY));
    m.retention.searchable_days = 90;
    assert_eq!(evaluate_retention(&m, &t()).outcome, Outcome::Ineffective);
}

#[test]
fn old_tenant_missing_history_is_ineffective() {
    let mut m = lab();
    m.retention.oldest_searchable = Some(ts(NOW - 200 * DAY));
    let r = evaluate_retention(&m, &t());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "only 200 days old"));
    m.retention.oldest_searchable = None;
    assert_eq!(evaluate_retention(&m, &t()).outcome, Outcome::Ineffective);
}

#[test]
fn silent_deletion_is_ineffective() {
    let mut m = lab();
    m.retention.cap_policy = CapPolicy::DeleteOldest;
    assert_eq!(evaluate_retention(&m, &t()).outcome, Outcome::Ineffective);

    let mut m = lab();
    m.retention.unarchived_deletions = 17;
    let r = evaluate_retention(&m, &t());
    assert!(has_reason(&r, "17 events were deleted"));

    for ok in [CapPolicy::RejectAndAlert, CapPolicy::ArchiveThenPrune] {
        let mut m = lab();
        m.retention.cap_policy = ok;
        assert_eq!(evaluate_retention(&m, &t()).outcome, Outcome::Effective);
    }
}

// --- ISM-1989 ------------------------------------------------------------

#[test]
fn archival_disabled_or_without_destination_is_ineffective() {
    let mut m = lab();
    m.archival.enabled = false;
    assert_eq!(evaluate_archival(&m, &t()).outcome, Outcome::Ineffective);
    let mut m = lab();
    m.archival.destination = Some("  ".to_owned());
    assert_eq!(evaluate_archival(&m, &t()).outcome, Outcome::Ineffective);
}

#[test]
fn archival_needs_a_recent_verified_run() {
    let mut m = lab();
    for run in &mut m.archival.history {
        run.verified = false;
    }
    assert_eq!(evaluate_archival(&m, &t()).outcome, Outcome::Ineffective);

    let mut m = lab();
    for run in &mut m.archival.history {
        run.at = ts(NOW - 30 * DAY);
    }
    assert!(has_reason(
        &evaluate_archival(&m, &t()),
        "older than 7 days"
    ));
}

#[test]
fn last_verified_ignores_failed_runs() {
    let mut a = lab().archival;
    a.history.push(ArchiveRun {
        at: ts(NOW),
        events: 1,
        succeeded: false,
        verified: true,
    });
    assert_eq!(a.last_verified().unwrap().at, ts(NOW - DAY));
}

#[test]
fn retain_years_is_shown() {
    let r = evaluate_archival(&lab(), &t());
    assert!(r.notes.iter().any(|n| n.contains("7 years")));
}

// --- ISM-1405 ------------------------------------------------------------

#[test]
fn central_facility_needs_the_server_or_a_siem_receiving() {
    let mut m = lab();
    m.last_ingest = Some(ts(NOW - 48 * HOUR));
    assert_eq!(
        evaluate_central_facility(&m, &t()).outcome,
        Outcome::Effective,
        "SIEM still acknowledges"
    );
    m.destinations[0].last_ack = Some(ts(NOW - 48 * HOUR));
    assert_eq!(
        evaluate_central_facility(&m, &t()).outcome,
        Outcome::Ineffective
    );
    m.destinations[0].last_ack = Some(ts(NOW));
    m.destinations[0].transport = Transport::File;
    assert_eq!(
        evaluate_central_facility(&m, &t()).outcome,
        Outcome::Ineffective,
        "a local file is not a central facility"
    );
}

// --- Host log forwarding -------------------------------------------------

#[test]
fn enabled_source_without_central_events_is_ineffective() {
    let mut m = lab();
    m.hosts[1].script_logging.events_seen = 0;
    let r = evaluate_script_forwarding(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "pc2"));
    assert_eq!(
        evaluate_process_creation_forwarding(&m).outcome,
        Outcome::Effective
    );
}

#[test]
fn no_enabled_source_is_no_visibility() {
    let mut m = lab();
    for h in &mut m.hosts {
        h.privileged_access.enabled = false;
    }
    let r = evaluate_privileged_forwarding(&m);
    assert_eq!(r.outcome, Outcome::NoVisibility);
    assert_eq!(r.controls, vec!["ISM-1509", "ISM-1650"]);
}

#[test]
fn hosts_without_the_source_are_noted() {
    let mut m = lab();
    m.hosts[0].process_creation.enabled = false;
    let r = evaluate_process_creation_forwarding(&m);
    assert_eq!(r.outcome, Outcome::Effective);
    assert!(r.notes.iter().any(|n| n.contains("1 hosts do not have")));
}

// --- Analysis ------------------------------------------------------------

#[test]
fn analysis_without_tracked_acknowledgements_is_no_visibility() {
    let mut m = lab();
    m.alerting.acknowledgements_tracked = false;
    let r = evaluate_analysis(&m);
    assert_eq!(r.outcome, Outcome::NoVisibility);
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("`workstation`: 1 detections"))
    );
    m.alerting = Alerting::default();
    assert_eq!(evaluate_analysis(&m).outcome, Outcome::NoVisibility);
}

#[test]
fn analysis_reports_ack_times_and_overdue_alerts() {
    let mut m = lab();
    let r = evaluate_analysis(&m);
    assert_eq!(r.outcome, Outcome::Effective);
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("median 2.0 min, p95 10.0 min")),
        "{r:#?}"
    );
    m.alerting.open_alert_ages_ms.push(5 * 3_600_000);
    let r = evaluate_analysis(&m);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(has_reason(&r, "1 open alerts are older than the 4.0 h SLA"));
}

// --- Outcome model -------------------------------------------------------

#[test]
fn degrade_never_lifts_an_ineffective_result() {
    let mut r = ControlResult::new(&["X"], "x");
    r.fail("bad");
    r.degrade(Outcome::OnTrack, "later");
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert_eq!(r.reasons.len(), 2);
}

// --- Report and attestation ----------------------------------------------

fn key() -> AttestationKey {
    AttestationKey::new("report-key-1", b"0123456789abcdef0123456789abcdef")
}

#[test]
fn report_seals_and_verifies() {
    let r = report::generate(&lab(), &t(), &key()).unwrap();
    assert_eq!(r.body.overall, Outcome::Effective);
    assert_eq!(r.body.controls.len(), 13);
    assert_eq!(report::verify(&r, &key()), Ok(()));
    // The attestation survives a JSON round trip.
    let json = serde_json::to_string(&r).unwrap();
    let back: report::EvidenceReport = serde_json::from_str(&json).unwrap();
    assert_eq!(report::verify(&back, &key()), Ok(()));
}

#[test]
fn report_tampering_is_detected() {
    let sealed = report::generate(&lab(), &t(), &key()).unwrap();

    let mut r = sealed.clone();
    r.body.retention.searchable_days = 3650;
    assert_eq!(report::verify(&r, &key()), Err(AttestationError::Digest));

    let mut r = sealed.clone();
    r.body.controls[0].outcome = Outcome::Ineffective;
    r.attestation = report::seal(
        r.body.clone(),
        &AttestationKey::new("report-key-1", b"forged"),
    )
    .unwrap()
    .attestation;
    assert_eq!(report::verify(&r, &key()), Err(AttestationError::Mac));

    let mut r = sealed.clone();
    r.attestation.mac = "zz".to_owned();
    assert_eq!(report::verify(&r, &key()), Err(AttestationError::Mac));

    let mut r = sealed.clone();
    r.attestation.key_id = "other".to_owned();
    assert_eq!(report::verify(&r, &key()), Err(AttestationError::Algorithm));

    let other = AttestationKey::new("report-key-1", b"another secret");
    assert_eq!(report::verify(&sealed, &other), Err(AttestationError::Mac));
}

#[test]
fn attestation_key_debug_hides_the_secret() {
    let d = format!("{:?}", key());
    assert!(d.contains("report-key-1"));
    assert!(!d.contains("0123456789"));
}

#[test]
fn report_shows_the_worst_outcome() {
    let mut m = lab();
    m.retention.tenant_created = ts(NOW - 10 * DAY);
    m.retention.oldest_searchable = Some(ts(NOW - 10 * DAY));
    assert_eq!(report::build(&m, &t()).overall, Outcome::OnTrack);
    m.alerting.enabled = false;
    assert_eq!(report::build(&m, &t()).overall, Outcome::NoVisibility);
    m.destinations[0].transport = Transport::SyslogUdp;
    assert_eq!(report::build(&m, &t()).overall, Outcome::Ineffective);
}

#[test]
fn report_samples_take_the_latest_per_class() {
    let mut m = lab();
    m.samples.push(decision(1, 9, "allowed", 5 * HOUR));
    m.samples.push(decision(1, 10, "blocked", 10));
    let b = report::build(&m, &t());
    let ws = b
        .samples
        .iter()
        .find(|s| s.host_class == "workstation")
        .unwrap();
    assert!(ws.allowed.as_deref().unwrap().contains("app1.exe"));
    assert!(ws.blocked.as_deref().unwrap().contains("app10.exe"));
    // The server class has only an audited event: it stands in for blocked.
    let srv = b.samples.iter().find(|s| s.host_class == "server").unwrap();
    assert!(srv.blocked.as_deref().unwrap().contains("audited"));
}

#[test]
fn rendered_event_has_the_assessor_fields() {
    let text = report::render_event(&decision(1, 2, "blocked", 0));
    for field in [
        "Time",
        "Host         pc1",
        "Outcome      blocked",
        "Mode         enforce",
        "User         alice",
        "Process",
        "File",
        "Description",
        "Event ID",
    ] {
        assert!(text.contains(field), "{field} in\n{text}");
    }
}

#[test]
fn report_sections_are_populated() {
    let mut m = lab();
    m.destinations.push(Destination {
        name: "legacy".to_owned(),
        transport: Transport::SyslogUdp,
        enabled: true,
        last_ack: None,
        consecutive_failures: 3,
        last_error: Some("unreachable".to_owned()),
    });
    let b = report::build(&m, &t());
    assert_eq!(b.destinations[0].tls, "encrypted");
    assert_eq!(b.destinations[0].health, "healthy");
    assert_eq!(b.destinations[1].tls, "unencrypted");
    assert_eq!(b.destinations[1].health, "never delivered");
    assert_eq!((b.integrity.devices, b.integrity.events), (1, 5));
    assert_eq!(b.retention.oldest_age_days, Some(399));
    assert_eq!(b.retention.tenant_age_days, 500);
    assert_eq!(b.archive.history[0].at, ts(NOW - DAY), "newest first");
    assert_eq!((b.clock.reporting, b.clock.accurate), (2, 2));
    assert_eq!(b.clock.max_abs_skew_ms, Some(40));
    assert!(
        b.latency_chart
            .contains("workstation (p95 delivery latency per hour)")
    );
    assert!(b.latency_chart.contains("30000 ms (n=1)"));
}

#[test]
fn rendered_report_includes_every_section() {
    let r = report::generate(&lab(), &t(), &key()).unwrap();
    let text = report::render_text(&r);
    for section in [
        "Overall: Effective",
        "[Effective] ISM-1660",
        "== Samples by host class ==",
        "== Delivery latency ==",
        "== Destinations ==",
        "soc-syslog syslog/TLS encrypted healthy",
        "== Integrity ==",
        "anchors verified",
        "== Retention ==",
        "searchable 400 days",
        "== Archive ==",
        "kept 7 years",
        "== Clock ==",
        "2 of 2 hosts accurate",
        "== Attestation ==",
        "hmac-sha256 key report-key-1",
    ] {
        assert!(text.contains(section), "{section} in\n{text}");
    }
}

#[test]
fn latency_chart_scales_bars_to_the_worst_hour() {
    let rollups = vec![
        latency::HourlyLatency {
            host_class: "a".to_owned(),
            hour_start: ts(NOW),
            count: 2,
            p50_ms: 1,
            p95_ms: 100,
            max_ms: 100,
        },
        latency::HourlyLatency {
            host_class: "a".to_owned(),
            hour_start: ts(NOW + HOUR),
            count: 2,
            p50_ms: 1,
            p95_ms: 50,
            max_ms: 50,
        },
    ];
    let chart = report::latency_chart(&rollups);
    assert!(chart.contains(&"#".repeat(40)));
    assert!(chart.contains(&format!(" {} ", "#".repeat(20))));
    assert_eq!(report::latency_chart(&[]), "");
}
