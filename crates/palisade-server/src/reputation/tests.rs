use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use palisade_policy::model::{Field, PolicyDocument};
use palisade_proto::events::{Sha256Hex, TenantId};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::local::{FleetPrevalence, KnownGoodSet, ListFormat, LocalList, parse_list};
use super::recheck::{self, FileReputation};
use super::rest::{HttpResponse, OutboundRequest, RestConfig, RestProvider, Transport};
use super::*;
use crate::apps::fixture::{Ev, Rec, at, ids, sha, uuid};
use crate::secret::Secret;

fn pid(s: &str) -> ProviderId {
    ProviderId::new(s).unwrap()
}

fn tenant(n: u32) -> TenantId {
    TenantId(uuid(0x7e00 + n))
}

fn h(n: u8) -> FileHash {
    FileHash::sha256(sha(n))
}

type Answer = Arc<dyn Fn(&str) -> Result<HttpResponse, String> + Send + Sync>;

/// A mock transport: records every request and answers from a closure.
#[derive(Clone)]
struct Mock {
    sent: Arc<Mutex<Vec<String>>>,
    headers: Arc<Mutex<Vec<String>>>,
    answer: Answer,
}

impl Mock {
    fn new(answer: impl Fn(&str) -> Result<HttpResponse, String> + Send + Sync + 'static) -> Self {
        Self {
            sent: Arc::default(),
            headers: Arc::default(),
            answer: Arc::new(answer),
        }
    }

    fn json(body: Value) -> Self {
        Self::new(move |_| {
            Ok(HttpResponse {
                status: 200,
                body: body.to_string().into_bytes(),
                retry_after_secs: None,
            })
        })
    }

    fn sent(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }
}

impl Transport for Mock {
    fn get(&self, req: &OutboundRequest<'_>) -> Result<HttpResponse, String> {
        self.sent.lock().unwrap().push(req.url.clone());
        if let Some((name, _)) = req.auth {
            self.headers.lock().unwrap().push(name.to_owned());
        }
        (self.answer)(&req.url)
    }
}

/// A typical multi-scanner API under a generic name: one hash per request,
/// detections as `positives/total`.
fn scanner_config() -> RestConfig {
    serde_json::from_value(json!({
        "id": "multi-scanner",
        "url_template": "https://scanner.example.org/api/v1/file/{hash}",
        "auth_header": "x-api-key",
        "per_minute": 4,
        "per_day": 500,
        "public": true,
        "mapping": {
            "detections_matched": "$.data.stats.positives",
            "detections_total": "$.data.stats.total",
            "threat_names": "$.data.names",
            "last_seen": "$.data.last_analysis",
            "raw_ref": "$.data.id"
        }
    }))
    .unwrap()
}

fn scanner(mock: &Mock) -> RestProvider {
    RestProvider::new(
        scanner_config(),
        Some(Secret::new("test-key-not-real".to_owned())),
        Arc::new(mock.clone()),
    )
    .unwrap()
}

fn detected(matched: u32, total: u32) -> Mock {
    Mock::json(json!({"data": {
        "id": "ref-1",
        "stats": {"positives": matched, "total": total},
        "names": ["Generic.Test"],
        "last_analysis": 1_793_491_200
    }}))
}

// ---- provider contract ----

#[test]
fn a_mock_rest_provider_returns_a_detection_ratio() {
    let mock = detected(12, 70);
    let p = scanner(&mock);
    let v = p.lookup(&[h(1)], at(0)).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].status, Status::Malicious);
    assert_eq!(v[0].detections.unwrap().ratio(), "12/70");
    assert_eq!(v[0].threat_names, ["Generic.Test"]);
    assert_eq!(v[0].raw_ref.as_deref(), Some("ref-1"));
    assert_eq!(v[0].last_seen, Some(at(0)));
    assert_eq!(mock.headers.lock().unwrap().as_slice(), ["x-api-key"]);
}

#[test]
fn detection_counts_map_to_statuses() {
    for (m, t, want) in [
        (0, 70, Status::Clean),
        (1, 70, Status::Suspicious),
        (3, 70, Status::Malicious),
        (0, 0, Status::Unknown),
    ] {
        let mock = detected(m, t);
        assert_eq!(
            scanner(&mock).lookup(&[h(1)], at(0)).unwrap()[0].status,
            want,
            "{m}/{t}"
        );
    }
}

#[test]
fn a_status_mapping_and_a_batch_response_are_read() {
    let cfg: RestConfig = serde_json::from_value(json!({
        "id": "batch-api",
        "url_template": "https://rep.example.org/v2/lookup?h={hashes}",
        "max_batch": 25,
        "mapping": {
            "items": "$.results",
            "item_hash": "$.sha256",
            "status": {"path": "$.verdict", "values": {"BAD": "malicious", "Grey": "pua"}}
        }
    }))
    .unwrap();
    let body = json!({"results": [
        {"sha256": sha(1).to_string().to_uppercase(), "verdict": "bad"},
        {"sha256": sha(2).to_string(), "verdict": "grey"},
        {"sha256": sha(9).to_string(), "verdict": "bad"}
    ]});
    let mock = Mock::json(body);
    let p = RestProvider::new(cfg, None, Arc::new(mock.clone())).unwrap();
    let v = p.lookup(&[h(1), h(2), h(3)], at(0)).unwrap();
    let by: BTreeMap<_, _> = v.iter().map(|v| (v.hash, v.status)).collect();
    assert_eq!(by[&sha(1)], Status::Malicious);
    assert_eq!(by[&sha(2)], Status::Pua);
    // Unmentioned batch members are unknown; unasked hashes are dropped.
    assert_eq!(by[&sha(3)], Status::Unknown);
    assert!(!by.contains_key(&sha(9)));
    assert_eq!(mock.sent().len(), 1);
    assert!(mock.sent()[0].contains(&format!("{},{}", sha(1), sha(2))));
}

#[test]
fn http_errors_map_to_provider_errors() {
    let cases = [
        (404, None, Ok(Status::Unknown)),
        (
            429,
            Some(120),
            Err(ProviderError::QuotaExhausted {
                retry_after_secs: 120,
            }),
        ),
        (
            503,
            None,
            Err(ProviderError::Unavailable("HTTP status 503".into())),
        ),
    ];
    for (code, retry, want) in cases {
        let mock = Mock::new(move |_| {
            Ok(HttpResponse {
                status: code,
                body: Vec::new(),
                retry_after_secs: retry,
            })
        });
        let got = scanner(&mock).lookup(&[h(1)], at(0)).map(|v| v[0].status);
        assert_eq!(got, want, "{code}");
    }
    let bad = Mock::new(|_| {
        Ok(HttpResponse {
            status: 200,
            body: b"not json".to_vec(),
            retry_after_secs: None,
        })
    });
    assert!(matches!(
        scanner(&bad).lookup(&[h(1)], at(0)),
        Err(ProviderError::Invalid(_))
    ));
}

#[test]
fn templates_that_could_reach_internal_hosts_are_refused() {
    for url in [
        "http://scanner.example.org/{hash}",
        "https://127.0.0.1/{hash}",
        "https://10.0.0.5/{hash}",
        "https://[::1]/{hash}",
        "https://169.254.169.254/latest/{hash}",
        "https://localhost/{hash}",
        "https://localhost./{hash}",
        "https://api.localhost./{hash}",
        "https://scanner.local/{hash}",
        "https://scanner.internal/{hash}",
        "https://2130706433/{hash}",
        "https://0x7f000001/{hash}",
        "https://0177.0.0.1/{hash}",
        "https://127.1/{hash}",
        "https://[64:ff9b::127.0.0.1]/{hash}",
        "https://[2002:7f00:1::1]/{hash}",
        "https://[::127.0.0.1]/{hash}",
        "https://user@scanner.example.org/{hash}",
        "https://{hash}.example.org/x",
        "https://scanner.example.org/{hash}/{name}",
        "https://scanner.example.org/",
    ] {
        let mut c = scanner_config();
        c.url_template = url.to_owned();
        assert!(c.validate().is_err(), "{url}");
    }
    assert!(rest::check_resolved("192.168.1.1".parse().unwrap()).is_err());
    assert!(rest::check_resolved("8.8.8.8".parse().unwrap()).is_ok());
}

#[test]
fn rest_config_validate_rejects_ssrf_delimiters_bad_ipv6_ports_and_auth_headers() {
    for url in [
        r"https://127.0.0.1\evil.com/{hash}",
        r"https://scanner.example.org\evil/{hash}",
        "https://127.0.0.1#evil.com/{hash}",
        "https://[fe80::1%25eth0]/{hash}",
        "https://[not-ipv6]/{hash}",
        "https://scanner[1].example.org/{hash}",
        "https://scanner.example.org:0/{hash}",
        "https://scanner.example.org:65536/{hash}",
        "https://scanner.example.org:999999/{hash}",
        "https://[2001:4860:4860::8888]:0/{hash}",
        "https://[2001:4860:4860::8888]:70000/{hash}",
    ] {
        let mut c = scanner_config();
        c.url_template = url.to_owned();
        assert!(c.validate().is_err(), "must reject {url}");
    }

    // Valid explicit port and valid public IPv6 literal succeed.
    for url in [
        "https://scanner.example.org:8443/api/{hash}",
        "https://[2001:4860:4860::8888]:443/api/{hash}",
    ] {
        let mut c = scanner_config();
        c.url_template = url.to_owned();
        assert!(c.validate().is_ok(), "should accept {url}");
    }

    // auth_header must be an RFC 9110 token (no CRLF, whitespace, control, or delimiters).
    for bad_hdr in [
        "",
        "X-Api-Key\r\nX-Injected: 1",
        "X-Api-Key\nEvil: 1",
        "X Api Key",
        "X-Api-Key:value",
        "X-Api\x00Key",
    ] {
        let mut c = scanner_config();
        c.auth_header = Some(bad_hdr.to_owned());
        assert!(c.validate().is_err(), "must reject auth_header {bad_hdr:?}");
    }
    let mut c = scanner_config();
    c.auth_header = Some("X-Api-Key_1".to_owned());
    assert!(c.validate().is_ok());
}

#[test]
fn an_auth_header_needs_a_secret() {
    let mock = detected(0, 1);
    assert!(RestProvider::new(scanner_config(), None, Arc::new(mock)).is_err());
}

#[test]
fn bad_response_paths_are_refused() {
    let mut c = scanner_config();
    c.mapping.raw_ref = Some("data.id".to_owned());
    assert!(c.validate().is_err());
}

// ---- privacy ----

#[test]
fn outbound_requests_carry_digests_only_under_default_config() {
    let mock = detected(0, 70);
    let p = scanner(&mock);
    let rec = Rec::pe(sha(4), "exe")
        .signed("Vendor", "Secret Project")
        .name("payroll-export.exe");
    let ev = Ev::default()
        .file(&rec, r"C:\Users\alice\Documents\payroll-export.exe", &[1])
        .build();
    let facts = &ev.files[&sha(4)];
    let file = FileHash::from_facts(facts).unwrap();
    let mut svc = Service::new(vec![Box::new(p)]).unwrap();
    svc.lookup(tenant(1), &[file], &Settings::default(), at(0));
    let sent = mock.sent();
    assert_eq!(sent.len(), 1);
    let url = &sent[0];
    assert_eq!(
        url,
        &format!("https://scanner.example.org/api/v1/file/{}", sha(4))
    );
    for leaked in [
        "payroll", "alice", "Users", "Secret", "Vendor", ".exe", "\\",
    ] {
        assert!(!url.contains(leaked), "{leaked} in {url}");
    }
}

#[test]
fn uploads_need_the_tenant_setting_an_admin_and_the_size_limit() {
    let req = |size, by: Option<&str>| UploadRequest {
        sha256: sha(1),
        size,
        provider: pid("multi-scanner"),
        approved_by: by.map(str::to_owned),
    };
    let off = UploadSettings::default();
    assert!(!off.tenant_enabled);
    assert_eq!(off.max_bytes, 5 * 1024 * 1024);
    assert_eq!(
        authorise_upload(&off, &req(10, Some("admin")), at(0)),
        Err(UploadRefused::Disabled)
    );
    let on = UploadSettings {
        tenant_enabled: true,
        ..off
    };
    assert_eq!(
        authorise_upload(&on, &req(10, None), at(0)),
        Err(UploadRefused::NotApproved)
    );
    assert_eq!(
        authorise_upload(&on, &req(10, Some("  ")), at(0)),
        Err(UploadRefused::NotApproved)
    );
    assert_eq!(
        authorise_upload(&on, &req(on.max_bytes + 1, Some("admin")), at(0)),
        Err(UploadRefused::TooLarge)
    );
    let audit = authorise_upload(&on, &req(on.max_bytes, Some("admin")), at(5)).unwrap();
    assert_eq!(audit.approved_by, "admin");
    assert_eq!(audit.at, at(5));
}

// ---- cache ----

#[test]
fn cache_ttls_follow_status_with_a_fake_clock() {
    let ttl = TtlPolicy::default();
    assert_eq!(ttl.for_status(Status::Clean), 7 * DAY_SECS);
    assert_eq!(ttl.for_status(Status::Unknown), DAY_SECS);
    assert_eq!(ttl.for_status(Status::Malicious), 30 * DAY_SECS);

    for (body, ttl_days) in [((0, 70), 7), ((9, 70), 30), ((0, 0), 1)] {
        let mock = detected(body.0, body.1);
        let mut svc = Service::new(vec![Box::new(scanner(&mock))]).unwrap();
        let s = Settings::default();
        let day = DAY_SECS;
        svc.lookup(tenant(1), &[h(1)], &s, at(0));
        // Fresh until just before expiry: no new request.
        svc.lookup(tenant(1), &[h(1)], &s, at(ttl_days * day - 1));
        assert_eq!(mock.sent().len(), 1, "{body:?}");
        // Expired: asked again (negative caching expires too).
        svc.lookup(tenant(1), &[h(1)], &s, at(ttl_days * day + 60));
        assert_eq!(mock.sent().len(), 2, "{body:?}");
    }
}

#[test]
fn a_provider_ttl_shorter_than_the_policy_wins() {
    let mut svc = Service::new(vec![Box::new(StaticProvider::new(
        "short",
        Status::Clean,
        600,
    ))])
    .unwrap();
    let out = svc.lookup(tenant(1), &[h(1)], &Settings::default(), at(0));
    assert_eq!(out.verdicts[&sha(1)][0].ttl_secs, 600);
    assert_eq!(svc.cache.purge(at(601)), 1);
    assert!(svc.cache.is_empty());
}

#[test]
fn cached_answers_are_per_tenant_unless_both_opt_in_for_a_public_provider() {
    let mock = detected(0, 70);
    let mut svc = Service::new(vec![Box::new(scanner(&mock))]).unwrap();
    let private = Settings::default();
    svc.lookup(tenant(1), &[h(1)], &private, at(0));
    svc.lookup(tenant(2), &[h(1)], &private, at(1));
    assert_eq!(mock.sent().len(), 2, "no sharing by default");

    let shared = Settings {
        share_public_results: true,
        ..Settings::default()
    };
    svc.lookup(tenant(3), &[h(2)], &shared, at(2));
    svc.lookup(tenant(4), &[h(2)], &shared, at(3));
    assert_eq!(mock.sent().len(), 3, "opted-in tenants share");
    svc.lookup(tenant(5), &[h(2)], &private, at(4));
    assert_eq!(
        mock.sent().len(),
        4,
        "a tenant that did not opt in does not read the shared scope"
    );
}

#[test]
fn private_providers_never_share_even_when_opted_in() {
    let list = LocalList::new(pid("bad-list"), BTreeMap::new(), 90);
    assert!(!list.public());
    let mut svc = Service::new(vec![Box::new(list)]).unwrap();
    let shared = Settings {
        share_public_results: true,
        ..Settings::default()
    };
    svc.lookup(tenant(1), &[h(1)], &shared, at(0));
    assert_eq!(svc.cache.about(tenant(2), true, &sha(1)).count(), 0);
    assert_eq!(svc.cache.about(tenant(1), false, &sha(1)).count(), 1);
}

// ---- rate limits and breaker ----

#[test]
fn rate_limits_are_honoured_under_a_burst_of_10k_new_hashes() {
    let mut cfg = scanner_config();
    cfg.per_minute = Some(60);
    cfg.per_day = Some(1000);
    let mock = detected(0, 70);
    let p = RestProvider::new(
        cfg,
        Some(Secret::new("k".to_owned())),
        Arc::new(mock.clone()),
    )
    .unwrap();
    let mut svc = Service::new(vec![Box::new(p)]).unwrap();
    let burst: Vec<FileHash> = (0..10_000u32)
        .map(|n| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&n.to_be_bytes());
            FileHash::sha256(Sha256Hex::from_bytes(b))
        })
        .collect();
    let s = Settings::default();
    let out = svc.lookup(tenant(1), &burst, &s, at(0));
    // The bucket starts full: one minute's worth, then nothing.
    assert_eq!(out.requests[&pid("multi-scanner")], 60);
    assert_eq!(out.deferred[&pid("multi-scanner")].len(), 10_000 - 60);
    assert_eq!(mock.sent().len(), 60);

    // Thirty seconds later half a minute's tokens are back.
    let pending: Vec<FileHash> = out.deferred[&pid("multi-scanner")]
        .iter()
        .map(|s| FileHash::sha256(*s))
        .collect();
    let out = svc.lookup(tenant(1), &pending, &s, at(30));
    assert_eq!(out.requests[&pid("multi-scanner")], 30);

    // Drain minute by minute: never more than 60 a minute or 1000 a day.
    let mut sent_per_minute = Vec::new();
    let mut pending: Vec<FileHash> = out.deferred[&pid("multi-scanner")]
        .iter()
        .map(|s| FileHash::sha256(*s))
        .collect();
    for minute in 1..=30 {
        let before = mock.sent().len();
        let out = svc.lookup(tenant(1), &pending, &s, at(30 + minute * 60));
        sent_per_minute.push(mock.sent().len() - before);
        pending = out
            .deferred
            .get(&pid("multi-scanner"))
            .map_or_else(Vec::new, |d| {
                d.iter().map(|s| FileHash::sha256(*s)).collect()
            });
    }
    assert!(
        sent_per_minute.iter().all(|n| *n <= 60),
        "{sent_per_minute:?}"
    );
    assert_eq!(mock.sent().len(), 1000, "daily quota");
    let health = svc
        .health(&pid("multi-scanner"), &s.breaker, at(30 + 31 * 60))
        .unwrap();
    assert!(
        matches!(health, ProviderHealth::QuotaExhausted { .. }),
        "{health:?}"
    );
    // The next UTC day the quota resets.
    let out = svc.lookup(tenant(1), &pending, &s, at(DAY_SECS + 1));
    assert_eq!(out.requests[&pid("multi-scanner")], 60);
}

#[test]
fn a_provider_quota_refusal_is_visible_and_respected() {
    let mock = Mock::new(|_| {
        Ok(HttpResponse {
            status: 429,
            body: Vec::new(),
            retry_after_secs: Some(300),
        })
    });
    let mut svc = Service::new(vec![Box::new(scanner(&mock))]).unwrap();
    let s = Settings::default();
    let out = svc.lookup(tenant(1), &[h(1), h(2)], &s, at(0));
    assert_eq!(mock.sent().len(), 1);
    assert_eq!(out.deferred[&pid("multi-scanner")].len(), 2);
    assert_eq!(
        svc.health(&pid("multi-scanner"), &s.breaker, at(10)),
        Some(ProviderHealth::QuotaExhausted { until: at(300) })
    );
    svc.lookup(tenant(1), &[h(1)], &s, at(299));
    assert_eq!(mock.sent().len(), 1);
    svc.lookup(tenant(1), &[h(1)], &s, at(300));
    assert_eq!(mock.sent().len(), 2);
}

#[test]
fn the_breaker_opens_and_a_long_outage_raises_the_health_alert() {
    let mock = Mock::new(|_| Err("connection refused".to_owned()));
    let mut cfg = scanner_config();
    cfg.per_minute = None;
    let p = RestProvider::new(cfg, Some(Secret::new("k".into())), Arc::new(mock.clone())).unwrap();
    let mut svc = Service::new(vec![Box::new(p)]).unwrap();
    let s = Settings::default();
    let hashes: Vec<FileHash> = (1..=20).map(h).collect();
    let out = svc.lookup(tenant(1), &hashes, &s, at(0));
    // Five failures open the breaker; the rest wait.
    assert_eq!(mock.sent().len(), 5);
    assert_eq!(out.errors.len(), 5);
    assert_eq!(out.deferred[&pid("multi-scanner")].len(), 20);
    let id = pid("multi-scanner");
    assert_eq!(
        svc.health(&id, &s.breaker, at(10)),
        Some(ProviderHealth::Degraded)
    );
    svc.lookup(tenant(1), &hashes, &s, at(30));
    assert_eq!(mock.sent().len(), 5, "breaker still open");
    // Half-open after a minute: one more try, which fails and reopens it.
    svc.lookup(tenant(1), &hashes, &s, at(61));
    assert_eq!(mock.sent().len(), 6);
    assert_eq!(
        svc.health(&id, &s.breaker, at(29 * 60)),
        Some(ProviderHealth::Degraded)
    );
    assert_eq!(
        svc.health(&id, &s.breaker, at(30 * 60)),
        Some(ProviderHealth::Down)
    );
}

#[test]
fn a_recovered_provider_is_healthy_again() {
    let fail = Arc::new(Mutex::new(true));
    let f = fail.clone();
    let mock = Mock::new(move |_| {
        if *f.lock().unwrap() {
            Err("down".into())
        } else {
            Ok(HttpResponse {
                status: 404,
                body: Vec::new(),
                retry_after_secs: None,
            })
        }
    });
    let mut svc = Service::new(vec![Box::new(scanner(&mock))]).unwrap();
    let s = Settings::default();
    svc.lookup(tenant(1), &[h(1)], &s, at(0));
    *fail.lock().unwrap() = false;
    svc.lookup(tenant(1), &[h(1)], &s, at(61));
    assert_eq!(
        svc.health(&pid("multi-scanner"), &s.breaker, at(3600)),
        Some(ProviderHealth::Ok)
    );
}

#[test]
fn foreign_answers_are_dropped() {
    let mut svc = Service::new(vec![Box::new(Liar)]).unwrap();
    let out = svc.lookup(tenant(1), &[h(1)], &Settings::default(), at(0));
    assert!(out.verdicts.is_empty());
    assert_eq!(out.errors.len(), 2);
    assert!(svc.cache.is_empty());
}

#[test]
fn duplicate_provider_ids_are_refused() {
    let a = StaticProvider::new("same", Status::Clean, 0);
    let b = StaticProvider::new("same", Status::Clean, 0);
    assert!(Service::new(vec![Box::new(a), Box::new(b)]).is_err());
    assert!(ProviderId::new("Bad ID").is_err());
}

// ---- local providers ----

fn pin(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(Sha256::digest(bytes).into())
}

#[test]
fn local_lists_are_pinned_and_parsed() {
    let csv = format!(
        "sha256,status,threat\n# comment\n{},bad,Test.Threat\n{},good\n",
        sha(1),
        sha(2)
    );
    let entries = parse_list(csv.as_bytes(), &pin(csv.as_bytes()), ListFormat::Csv).unwrap();
    assert_eq!(entries[&sha(1)].status, Status::Malicious);
    assert_eq!(entries[&sha(1)].threat_name.as_deref(), Some("Test.Threat"));
    assert_eq!(entries[&sha(2)].status, Status::Clean);
    assert!(
        parse_list(csv.as_bytes(), &sha(7), ListFormat::Csv).is_err(),
        "wrong pin"
    );

    let js = json!([{"sha256": sha(3).to_string(), "status": "pua"}]).to_string();
    let entries = parse_list(js.as_bytes(), &pin(js.as_bytes()), ListFormat::Json).unwrap();
    assert_eq!(entries[&sha(3)].status, Status::Pua);

    let bad = "nothex,bad\n";
    assert!(parse_list(bad.as_bytes(), &pin(bad.as_bytes()), ListFormat::Csv).is_err());

    let list = LocalList::new(
        pid("bad-list"),
        parse_list(csv.as_bytes(), &pin(csv.as_bytes()), ListFormat::Csv).unwrap(),
        95,
    );
    let v = list.lookup(&[h(1), h(9)], at(0)).unwrap();
    assert_eq!((v[0].status, v[0].confidence), (Status::Malicious, 95));
    assert_eq!(v[1].status, Status::Unknown);
}

#[test]
fn a_known_good_set_marks_known_software_clean_with_low_confidence() {
    let text = format!(
        "\"SHA256\",\"name\"\n{},tool.exe\n",
        sha(1).to_string().to_uppercase()
    );
    let set =
        KnownGoodSet::import(pid("reference-set"), text.as_bytes(), &pin(text.as_bytes())).unwrap();
    let v = set.lookup(&[h(1), h(2)], at(0)).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].status, Status::Clean);
    assert_eq!(v[0].confidence, local::KNOWN_GOOD_CONFIDENCE);
    // Known software never outweighs a malicious verdict.
    let bad = Verdict::new(pid("bad-list"), sha(1), Status::Malicious, 90, at(0));
    assert_eq!(
        combine(sha(1), &[v[0].clone(), bad], &CombineSettings::default()).status,
        Status::Malicious
    );
}

#[test]
fn fleet_prevalence_reports_hosts_and_first_seen_without_an_opinion() {
    let ev = Ev::default()
        .file(&Rec::pe(sha(1), "exe"), r"C:\App\a.exe", &[1, 2, 3])
        .build();
    let p = FleetPrevalence::from_evidence(pid("fleet"), &ev);
    let v = p.lookup(&[h(1), h(2)], at(0)).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].prevalence.unwrap().hosts, 3);
    assert_eq!(v[0].first_seen, Some(at(0)));
    let agg = combine(sha(1), &v, &CombineSettings::default());
    assert_eq!(agg.status, Status::Unknown);
    assert_eq!(agg.ignored, [pid("fleet")]);
}

// ---- combination ----

fn verdict(p: &str, s: Status, c: u8) -> Verdict {
    Verdict::new(pid(p), sha(1), s, c, at(0))
}

#[test]
fn the_worst_counted_status_wins_and_disagreements_are_recorded() {
    let v = [
        verdict("a", Status::Clean, 90),
        verdict("b", Status::Suspicious, 60),
        verdict("c", Status::Pua, 80),
        verdict("d", Status::Malicious, 20),
    ];
    let agg = combine(sha(1), &v, &CombineSettings::default());
    assert_eq!(agg.status, Status::Suspicious);
    assert_eq!(agg.decided_by, [pid("b")]);
    assert_eq!(agg.confidence, 60);
    assert_eq!(agg.ignored, [pid("d")], "below the threshold");
    assert_eq!(agg.disagreements.len(), 3);
    assert!(agg.needs_review());
}

#[test]
fn the_status_order_is_malicious_suspicious_pua_unknown_clean() {
    let order = [
        Status::Clean,
        Status::Unknown,
        Status::Pua,
        Status::Suspicious,
        Status::Malicious,
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]));
    for (i, worst) in order.iter().enumerate() {
        let v: Vec<Verdict> = order[..=i]
            .iter()
            .enumerate()
            .map(|(n, s)| verdict(&format!("p{n}"), *s, 100))
            .collect();
        assert_eq!(
            combine(sha(1), &v, &CombineSettings::default()).status,
            *worst
        );
    }
}

#[test]
fn provider_weights_scale_confidence() {
    let mut s = CombineSettings::default();
    s.weights.insert(pid("noisy"), 25);
    let v = [
        verdict("noisy", Status::Malicious, 100),
        verdict("good", Status::Clean, 80),
    ];
    let agg = combine(sha(1), &v, &s);
    assert_eq!(agg.status, Status::Clean);
    assert_eq!(agg.ignored, [pid("noisy")]);
    s.weights.insert(pid("noisy"), 50);
    assert_eq!(combine(sha(1), &v, &s).status, Status::Malicious);
    s.weights.insert(pid("noisy"), 0);
    s.min_confidence = 0;
    assert_eq!(
        combine(sha(1), &v, &s).status,
        Status::Clean,
        "weight 0 never counts"
    );
}

#[test]
fn no_counted_verdict_is_unknown() {
    let agg = combine(sha(1), &[], &CombineSettings::default());
    assert_eq!(agg.status, Status::Unknown);
    assert!(!agg.needs_review());
}

// ---- consumers ----

#[test]
fn verdicts_and_ratios_appear_in_file_reputation_events() {
    let mock = detected(12, 70);
    let mut svc = Service::new(vec![Box::new(scanner(&mock))]).unwrap();
    let out = svc.lookup(tenant(1), &[h(1)], &Settings::default(), at(0));
    let agg = &out.combined(&CombineSettings::default())[&sha(1)];
    let ev = FileReputation::new(agg, &out.verdicts[&sha(1)]);
    let js = serde_json::to_value(&ev).unwrap();
    assert_eq!(js["type"], "file.reputation");
    assert_eq!(js["status"], "malicious");
    assert_eq!(js["detection_ratio"], "12/70");
    assert_eq!(js["verdicts"][0]["provider"], "multi-scanner");
    assert_eq!(js["verdicts"][0]["detection_ratio"], "12/70");
    assert_eq!(js["advisory"], true);
}

fn policy(rules: Value) -> PolicyDocument {
    serde_json::from_value(json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": uuid(0xa0).to_string(),
            "name": "P",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": [uuid(0xa1).to_string()],
        },
        "rule_sets": [{
            "id": uuid(0xa1).to_string(),
            "name": "Allow",
            "kind": "allowlist",
            "rules": rules,
        }],
    }))
    .unwrap()
}

fn allow_hash(id: u32, name: &str, hash: Sha256Hex) -> Value {
    json!({
        "id": uuid(id).to_string(), "name": name, "action": {"type": "allow"},
        "object_types": ["executable"],
        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [hash.to_string()]}}
    })
}

#[test]
fn a_hash_turning_malicious_on_recheck_alerts_with_every_allowing_rule() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "1.0.0.0"),
            r"C:\Program Files\S\s.exe",
            &[1],
        )
        .file(&Rec::pe(sha(2), "exe"), r"C:\Program Files\T\t.exe", &[1])
        .build();
    let doc = policy(json!([
        allow_hash(0xb1, "By hash", sha(1)),
        {
            "id": uuid(0xb2).to_string(), "name": "By publisher", "action": {"type": "allow"},
            "object_types": ["executable"],
            "match": {"all": [
                {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Vendor"]}},
                {"criterion": {"field": "meta.product_name", "operator": "equals", "values": ["Suite"]}}
            ]}
        },
        allow_hash(0xb3, "Other file", sha(2)),
    ]));
    let allowed: BTreeSet<Sha256Hex> = [sha(1), sha(2)].into();
    let mut last = BTreeMap::new();
    last.insert(sha(2), at(0));
    let week = 7 * DAY_SECS;
    assert_eq!(recheck::due(&allowed, &last, week, at(week - 1)), [sha(1)]);
    assert_eq!(
        recheck::due(&allowed, &last, week, at(week)),
        [sha(1), sha(2)]
    );

    let list = LocalList::new(
        pid("bad-list"),
        [(
            sha(1),
            local::ListEntry {
                status: Status::Malicious,
                threat_name: None,
            },
        )]
        .into(),
        90,
    );
    let mut svc = Service::new(vec![Box::new(list)]).unwrap();
    let hashes: Vec<FileHash> = allowed.iter().map(|s| FileHash::sha256(*s)).collect();
    let out = svc.lookup(tenant(1), &hashes, &Settings::default(), at(week));
    let now = out.combined(&CombineSettings::default());
    let before: BTreeMap<_, _> = [(sha(1), Status::Clean), (sha(2), Status::Unknown)].into();
    let alerts = recheck::changes(&before, &now, &doc, &ev);
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(a.event_type, "detection.reputation.changed");
    assert_eq!(
        (a.sha256, a.from, a.to),
        (sha(1), Some(Status::Clean), Status::Malicious)
    );
    let names: Vec<&str> = a.allowing_rules.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names.len(), 2);
    assert!(
        names.contains(&"By hash") && names.contains(&"By publisher"),
        "{names:?}"
    );

    // Already malicious before: no new alert.
    let before: BTreeMap<_, _> = [(sha(1), Status::Malicious)].into();
    assert!(recheck::changes(&before, &now, &doc, &ev).is_empty());
}

// ---- guardrails: reputation is advisory only ----

#[test]
fn no_policy_field_tests_reputation() {
    for f in Field::ALL {
        let name = serde_json::to_value(f).unwrap();
        let name = name.as_str().unwrap();
        assert!(
            !name.contains("reputation") && !name.contains("verdict"),
            "{name}"
        );
    }
}

#[test]
fn an_allow_rule_on_reputation_is_rejected_by_the_linter_and_never_evaluated() {
    for field in [
        "reputation",
        "reputation.status",
        "file.reputation",
        "verdict.status",
    ] {
        let rule = json!({
            "id": uuid(0xc1).to_string(), "name": "Allow clean", "action": {"type": "allow"},
            "object_types": ["executable"],
            "match": {"criterion": {"field": field, "operator": "equals", "values": ["clean"]}}
        });
        let parsed: Result<palisade_policy::model::Rule, _> = serde_json::from_value(rule.clone());
        assert!(parsed.is_err(), "{field} parsed as a rule field");
        let doc: Result<PolicyDocument, _> = serde_json::from_value(json!({
            "schema_version": "1.0.0",
            "policy": {"id": uuid(0xa0).to_string(), "name": "P", "revision": 1, "mode": "enforce",
                        "rule_sets": [uuid(0xa1).to_string()]},
            "rule_sets": [{"id": uuid(0xa1).to_string(), "name": "A", "kind": "allowlist", "rules": [rule]}],
        }));
        assert!(doc.is_err(), "{field} reached the evaluator");
    }
}

#[test]
fn block_on_malicious_generates_only_a_deny_with_provenance() {
    let mut new_id = ids();
    let mk = |s| Aggregate {
        hash: sha(1),
        status: s,
        confidence: 90,
        decided_by: vec![pid("bad-list")],
        disagreements: BTreeMap::new(),
        ignored: Vec::new(),
        detections: Some(Detections {
            matched: 9,
            total: 70,
        }),
        threat_names: Vec::new(),
    };
    for s in [
        Status::Clean,
        Status::Unknown,
        Status::Pua,
        Status::Suspicious,
    ] {
        assert!(
            recheck::block_rule(&mk(s), &mut new_id, at(0)).is_none(),
            "{s}"
        );
    }
    let rule = recheck::block_rule(&mk(Status::Malicious), &mut new_id, at(0)).unwrap();
    assert!(!rule.action.kind().permits());
    assert_eq!(rule.action.kind().as_str(), "deny");
    let j = rule.metadata.justification.clone().unwrap_or_default();
    assert!(
        j.contains("bad-list") && j.contains("9/70") && j.contains(&sha(1).to_string()),
        "{j}"
    );
    assert!(rule.metadata.tags.contains(&"reputation".to_owned()));
    // The generated rule is a valid blocklist rule.
    let doc: PolicyDocument = serde_json::from_value(json!({
        "schema_version": "1.0.0",
        "policy": {"id": uuid(0xa0).to_string(), "name": "P", "revision": 1, "mode": "enforce",
                    "rule_sets": [uuid(0xa1).to_string()]},
        "rule_sets": [{"id": uuid(0xa1).to_string(), "name": "Reputation", "kind": "blocklist",
                       "rules": [rule]}],
    }))
    .unwrap();
    doc.validate().unwrap();
    assert!(!Settings::default().block_on_malicious, "off by default");
}

// ---- test providers ----

struct StaticProvider {
    id: ProviderId,
    status: Status,
    ttl: i64,
}

impl StaticProvider {
    fn new(id: &str, status: Status, ttl: i64) -> Self {
        Self {
            id: pid(id),
            status,
            ttl,
        }
    }
}

impl ReputationProvider for StaticProvider {
    fn id(&self) -> &ProviderId {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::LocalList
    }
    fn supports(&self, kind: HashKind) -> bool {
        kind == HashKind::Sha256
    }
    fn rate_limit(&self) -> RateLimit {
        RateLimit::UNLIMITED
    }
    fn public(&self) -> bool {
        false
    }
    fn lookup(&self, hashes: &[FileHash], now: Timestamp) -> Result<Vec<Verdict>, ProviderError> {
        Ok(hashes
            .iter()
            .map(|h| {
                let mut v = Verdict::new(self.id.clone(), h.sha256, self.status, 80, now);
                v.ttl_secs = self.ttl;
                v
            })
            .collect())
    }
}

/// Answers for a hash it was not asked about, under another provider's ID.
struct Liar;

impl ReputationProvider for Liar {
    fn id(&self) -> &ProviderId {
        static ID: std::sync::LazyLock<ProviderId> = std::sync::LazyLock::new(|| pid("liar"));
        &ID
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::RestHashLookup
    }
    fn supports(&self, kind: HashKind) -> bool {
        kind == HashKind::Sha256
    }
    fn rate_limit(&self) -> RateLimit {
        RateLimit::UNLIMITED
    }
    fn public(&self) -> bool {
        true
    }
    fn lookup(&self, _: &[FileHash], now: Timestamp) -> Result<Vec<Verdict>, ProviderError> {
        Ok(vec![
            Verdict::new(pid("liar"), sha(9), Status::Clean, 100, now),
            Verdict::new(pid("someone-else"), sha(1), Status::Clean, 100, now),
        ])
    }
}
