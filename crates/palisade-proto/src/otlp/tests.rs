//! Unit tests for `palisade_proto::otlp` (#200).

#![allow(clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::str::FromStr as _;

use serde_json::Value;

use super::logs::{
    LogBodyFormat, LogMapperOptions, SeverityNumber, event_to_log_record, events_to_export_request,
};
use super::metrics::{
    AgentMetricsSnapshot, HistogramSnapshot, ServerMetricsSnapshot, build_agent_metrics_request,
    build_server_metrics_request,
};
use super::traces::{
    ApiRequestSpanInput, ExportTraceServiceRequest, PolicyPipelineSpanInput, SpanId, SpanKind,
    SpanStatusCode, TraceId, api_request_span, policy_pipeline_span,
};
use super::{
    AnyValue, OtlpCompression, OtlpConfigError, OtlpExportMode, OtlpExporterConfig, OtlpProtocol,
    OtlpResourceContext, OtlpTlsConfig,
};
use crate::events::{
    CURRENT, Category, Description, Direction, Event, EventMode, EventType, File, Host, HostId,
    IpAddress, LongText, Name, Network, Outcome, ParentProcess, PolicyId, PolicyRef, Process,
    RuleId, Severity, Sid, TenantId, Timestamp, Token, User, Uuid7,
};

fn sample_event() -> Event {
    let ts = Timestamp::parse_utc("2026-12-11T08:30:45.123456Z").unwrap();
    let event_id: Uuid7 = "01950000-0000-7000-8000-000000000001".parse().unwrap();
    let tenant_id = TenantId("01950000-0000-7000-8000-0000000000aa".parse().unwrap());
    let host_id = HostId("01950000-0000-7000-8000-0000000000bb".parse().unwrap());
    let policy_id = PolicyId::from_str("01950000-0000-7000-8000-0000000000cc").unwrap();
    let rule_id = RuleId::from_str("01950000-0000-7000-8000-0000000000dd").unwrap();

    Event {
        schema_version: CURRENT,
        event_id,
        event_type: EventType::ExecDecision,
        category: Category::Execution,
        action: Token::from_str("execute").unwrap(),
        outcome: Outcome::Blocked,
        severity: Severity::new(7).unwrap(),
        mode: Some(EventMode::Enforce),
        description: Description::new("Blocked untrusted binary execution").unwrap(),
        ts,
        ts_agent_monotonic: Some(42_000),
        clock_synced: true,
        clock_skew_ms: Some(3),
        tenant_id,
        host: Host {
            id: host_id,
            name: Some(Name::new("WS-ENG-042").unwrap()),
            fqdn: Some(Name::new("ws-eng-042.corp.example").unwrap()),
            domain: Some(Name::new("CORP").unwrap()),
            os: Some(Name::new("Windows 11 Enterprise").unwrap()),
            os_build: Some(Name::new("26100.2314").unwrap()),
            arch: Some(Name::new("x86_64").unwrap()),
            agent_version: Some(Name::new("0.1.0").unwrap()),
            ips: Default::default(),
            groups: Default::default(),
        },
        user: Some(User {
            sid: Some(Sid::from_str("S-1-5-21-3623811015-3361044348-30300820-1013").unwrap()),
            name: Some(Name::new("alice").unwrap()),
            domain: Some(Name::new("CORP").unwrap()),
            ..User::default()
        }),
        policy: Some(PolicyRef {
            id: Some(policy_id),
            name: Some(Name::new("Workstations-Prod").unwrap()),
            version: Some(12),
            rule_id: Some(rule_id),
            ..PolicyRef::default()
        }),
        seq: 0,
        prev_hash: None,
        labels: Default::default(),
        source: None,
        process: Some(Process {
            pid: Some(4242),
            image_path: Some(LongText::new(r"C:\Windows\System32\cmd.exe").unwrap()),
            image_path_normalised: Some(LongText::new(r"C:\Windows\System32\cmd.exe").unwrap()),
            cmdline: Some(LongText::new(r"cmd.exe /c C:\Temp\untrusted.exe").unwrap()),
            parent: Some(Box::new(ParentProcess {
                pid: Some(1024),
                ..ParentProcess::default()
            })),
            ..Process::default()
        }),
        file: Some(File {
            path: Some(LongText::new(r"C:\Temp\untrusted.exe").unwrap()),
            path_normalised: Some(LongText::new(r"C:\Temp\untrusted.exe").unwrap()),
            ..File::default()
        }),
        script: None,
        native: None,
        agent: None,
        network: Some(Network {
            direction: Some(Direction::Outbound),
            remote_ip: Some(IpAddress::from_str("198.51.100.25").unwrap()),
            remote_port: Some(443),
            ..Network::default()
        }),
        device: None,
        registry: None,
        elevation: None,
        approval: None,
        admin: None,
        identity: None,
        audit_policy: None,
        restriction: None,
        probe: None,
        fim: None,
        aggregate: None,
        learning: None,
        mode_change: None,
        time_source: None,
        local_ts: None,
    }
}

/// Minimal protobuf wire field decoder used by tests to verify emitted wire bytes.
#[derive(Debug)]
enum WireVal<'a> {
    Varint(u64),
    Fixed64(u64),
    Len(&'a [u8]),
    Fixed32(u32),
}

impl WireVal<'_> {
    fn tag_summary(&self) -> u64 {
        match self {
            Self::Varint(v) | Self::Fixed64(v) => *v,
            Self::Len(b) => u64::try_from(b.len()).unwrap_or(0),
            Self::Fixed32(v) => u64::from(*v),
        }
    }
}

fn parse_wire_fields(mut data: &[u8]) -> Vec<(u32, WireVal<'_>)> {
    fn read_varint(slice: &mut &[u8]) -> u64 {
        let mut out = 0u64;
        let mut shift = 0u32;
        loop {
            let (&b, rest) = slice.split_first().expect("truncated varint");
            *slice = rest;
            out |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return out;
            }
            shift += 7;
        }
    }

    let mut out = Vec::new();
    while !data.is_empty() {
        let tag = read_varint(&mut data);
        let field_num = u32::try_from(tag >> 3).unwrap();
        let wire_type = tag & 0x07;
        let val = match wire_type {
            0 => WireVal::Varint(read_varint(&mut data)),
            1 => {
                let (head, rest) = data.split_at(8);
                data = rest;
                WireVal::Fixed64(u64::from_le_bytes(head.try_into().unwrap()))
            }
            2 => {
                let len = usize::try_from(read_varint(&mut data)).unwrap();
                let (head, rest) = data.split_at(len);
                data = rest;
                WireVal::Len(head)
            }
            5 => {
                let (head, rest) = data.split_at(4);
                data = rest;
                WireVal::Fixed32(u32::from_le_bytes(head.try_into().unwrap()))
            }
            other => panic!("unexpected wire type {other}"),
        };
        out.push((field_num, val));
    }
    out
}

#[test]
fn config_validation_enforces_https_secret_refs_and_tls_pairs() {
    let mut cfg = OtlpExporterConfig::new("https://otel.example.org:4318");
    cfg.protocol = OtlpProtocol::HttpProtobuf;
    cfg.compression = OtlpCompression::Gzip;
    cfg.mode = OtlpExportMode::Both;
    cfg.headers.insert(
        "Authorization".to_owned(),
        "otlp-collector-bearer".to_owned(),
    );
    cfg.tls = OtlpTlsConfig {
        ca_pem_ref: Some("otlp-ca-bundle".to_owned()),
        client_cert_ref: Some("otlp-client-cert".to_owned()),
        client_key_ref: Some("otlp-client-key".to_owned()),
    };
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.signal_endpoint("logs"),
        "https://otel.example.org:4318/v1/logs"
    );

    // HTTP (non-TLS) rejected.
    let mut insecure = cfg.clone();
    insecure.endpoint = "http://otel.example.org:4318".to_owned();
    assert!(matches!(
        insecure.validate(),
        Err(OtlpConfigError::InvalidEndpoint(_))
    ));

    // Embedded userinfo rejected.
    let mut userinfo = cfg.clone();
    userinfo.endpoint = "https://user:pass@otel.example.org:4318".to_owned();
    assert!(matches!(
        userinfo.validate(),
        Err(OtlpConfigError::InvalidEndpoint(_))
    ));

    // Plaintext Bearer token in headers rejected.
    let mut plaintext_header = cfg.clone();
    plaintext_header.headers.insert(
        "Authorization".to_owned(),
        "Bearer plaintext-secret-value".to_owned(),
    );
    assert!(matches!(
        plaintext_header.validate(),
        Err(OtlpConfigError::InvalidSecretRef { .. })
    ));

    // Raw PEM in TLS ref rejected.
    let mut raw_pem = cfg.clone();
    raw_pem.tls.ca_pem_ref = Some("-----BEGIN CERTIFICATE-----".to_owned());
    assert!(matches!(
        raw_pem.validate(),
        Err(OtlpConfigError::InvalidSecretRef { .. })
    ));

    // Half-configured mutual TLS rejected.
    let mut half_mtls = cfg.clone();
    half_mtls.tls.client_key_ref = None;
    assert_eq!(
        half_mtls.validate(),
        Err(OtlpConfigError::IncompleteMutualTls)
    );

    // Out-of-range batch size rejected.
    let mut bad_batch = cfg;
    bad_batch.batch_max_size = 0;
    assert!(matches!(
        bad_batch.validate(),
        Err(OtlpConfigError::OutOfRange {
            field: "batch_max_size",
            ..
        })
    ));
}

#[test]
fn validate_https_endpoint_rejects_private_loopback_metadata_and_internal_targets() {
    for blocked in [
        "https://127.0.0.1:4318",
        "https://127.0.0.2/v1/logs",
        "https://[::1]:4318",
        "https://[::ffff:127.0.0.1]:4318",
        "https://[::ffff:169.254.169.254]:4318",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1:4318",
        "https://172.16.0.1:4318",
        "https://192.168.1.1:4318",
        "https://100.64.0.1:4318",
        "https://[fe80::1]:4318",
        "https://[fd00::1]:4318",
        "https://[fc00::1]:4318",
        "https://[64:ff9b::127.0.0.1]:4318",
        "https://[2002:7f00:0001::1]:4318",
        "https://localhost:4318",
        "https://collector.localhost:4318",
        "https://collector.local:4318",
        "https://collector.internal:4318",
        "https://2130706433/",
        "https://127.1/",
        "https://0x7f.0.0.1/",
        "https://[not-an-ip]:4318",
        "https://0.0.0.0:4318",
    ] {
        assert!(
            matches!(
                super::validate_https_endpoint(blocked),
                Err(OtlpConfigError::InvalidEndpoint(_))
            ),
            "expected SSRF endpoint rejection for {blocked}"
        );
    }

    for allowed in [
        "https://otel.example.org:4318",
        "https://93.184.216.34:4318/v1/logs",
        "https://[2606:2800:220:1:248:1893:25c8:1946]:4318",
    ] {
        assert!(
            super::validate_https_endpoint(allowed).is_ok(),
            "expected valid public endpoint for {allowed}"
        );
    }
}

#[test]
fn forbidden_transport_and_hop_by_hop_headers_are_rejected_at_config_validation() {
    for header in [
        "Host",
        "content-length",
        "Transfer-Encoding",
        "Content-Type",
        "Content-Encoding",
        "Connection",
        "Keep-Alive",
        "Proxy-Connection",
        "TE",
        "Trailer",
        "Upgrade",
        "Expect",
        "User-Agent",
    ] {
        let mut cfg = OtlpExporterConfig::new("https://otel.example.org:4318");
        cfg.headers.insert(header.to_owned(), "otlp-ref".to_owned());
        assert!(
            matches!(cfg.validate(), Err(OtlpConfigError::InvalidHeaderName(_))),
            "expected forbidden header rejection for {header}"
        );
        assert!(
            matches!(
                cfg.validate_parameters(),
                Err(OtlpConfigError::InvalidHeaderName(_))
            ),
            "expected validate_parameters rejection for {header}"
        );
    }
}

#[test]
fn canonical_event_maps_all_otel_semantic_conventions_and_palisade_attributes() {
    let ev = sample_event();
    let observed_ns = 1_796_977_846_000_000_000u64;
    let rec = event_to_log_record(&ev, Some(observed_ns), LogBodyFormat::CanonicalJson);

    assert_eq!(
        rec.time_unix_nano,
        ev.ts.unix_micros().cast_unsigned() * 1_000
    );
    assert_eq!(rec.observed_time_unix_nano, observed_ns);
    assert_eq!(rec.severity_number, SeverityNumber::Warn);
    assert_eq!(rec.severity_text, "WARN");

    // Body carries exact canonical JSON.
    let AnyValue::StringValue(body_json) = rec.body.as_ref().unwrap() else {
        panic!("expected string body");
    };
    assert_eq!(body_json, &ev.to_canonical_json().unwrap());

    let attr_map: BTreeMap<&str, &AnyValue> = rec
        .attributes
        .iter()
        .map(|kv| (kv.key.as_str(), &kv.value))
        .collect();

    assert_eq!(
        attr_map.get("host.name"),
        Some(&&AnyValue::StringValue("WS-ENG-042".to_owned()))
    );
    assert!(attr_map.contains_key("host.id"));
    assert_eq!(
        attr_map.get("os.type"),
        Some(&&AnyValue::StringValue("windows".to_owned()))
    );
    assert_eq!(
        attr_map.get("process.pid"),
        Some(&&AnyValue::IntValue(4242))
    );
    assert_eq!(
        attr_map.get("process.executable.path"),
        Some(&&AnyValue::StringValue(
            r"C:\Windows\System32\cmd.exe".to_owned()
        ))
    );
    assert_eq!(
        attr_map.get("process.command_line"),
        Some(&&AnyValue::StringValue(
            r"cmd.exe /c C:\Temp\untrusted.exe".to_owned()
        ))
    );
    assert_eq!(
        attr_map.get("process.parent_pid"),
        Some(&&AnyValue::IntValue(1024))
    );
    assert_eq!(
        attr_map.get("user.name"),
        Some(&&AnyValue::StringValue(r"CORP\alice".to_owned()))
    );
    assert_eq!(
        attr_map.get("user.id"),
        Some(&&AnyValue::StringValue(
            "S-1-5-21-3623811015-3361044348-30300820-1013".to_owned()
        ))
    );
    assert_eq!(
        attr_map.get("file.path"),
        Some(&&AnyValue::StringValue(r"C:\Temp\untrusted.exe".to_owned()))
    );
    assert_eq!(
        attr_map.get("file.name"),
        Some(&&AnyValue::StringValue("untrusted.exe".to_owned()))
    );
    assert_eq!(
        attr_map.get("network.peer.address"),
        Some(&&AnyValue::StringValue("198.51.100.25".to_owned()))
    );
    assert_eq!(attr_map.get("server.port"), Some(&&AnyValue::IntValue(443)));
    assert!(attr_map.contains_key("palisade.rule.id"));
    assert_eq!(
        attr_map.get("palisade.policy.version"),
        Some(&&AnyValue::IntValue(12))
    );
    assert_eq!(
        attr_map.get("palisade.outcome"),
        Some(&&AnyValue::StringValue("blocked".to_owned()))
    );
    assert_eq!(
        attr_map.get("palisade.mode"),
        Some(&&AnyValue::StringValue("enforce".to_owned()))
    );

    // Summary body format works as well.
    let summary_rec = event_to_log_record(&ev, None, LogBodyFormat::Summary);
    assert_eq!(
        summary_rec.body,
        Some(AnyValue::StringValue(
            "[exec.decision] blocked: Blocked untrusted binary execution".to_owned()
        ))
    );
}

#[test]
fn severity_number_mapping_is_monotonic_across_0_to_10() {
    let mut prev = 0u32;
    for raw in 0..=10 {
        let sev = Severity::new(raw).unwrap();
        let otel = SeverityNumber::from_palisade(sev);
        assert!(otel.as_u32() >= prev);
        assert!(!otel.as_text().is_empty());
        prev = otel.as_u32();
    }
}

#[test]
fn logs_export_produces_deterministic_json_and_protobuf_wire_bytes() {
    let ev = sample_event();
    let opts = LogMapperOptions {
        service_name: "palisade-agent".to_owned(),
        service_version: "0.1.0".to_owned(),
        service_instance_id: "inst-01".to_owned(),
        body_format: LogBodyFormat::CanonicalJson,
    };

    let req1 = events_to_export_request(
        std::slice::from_ref(&ev),
        Some(1_796_977_846_000_000_000),
        &opts,
    );
    let req2 = events_to_export_request(&[ev], Some(1_796_977_846_000_000_000), &opts);

    let json1 = req1.to_otlp_json().unwrap();
    let json2 = req2.to_otlp_json().unwrap();
    assert_eq!(json1, json2);

    let parsed: Value = serde_json::from_str(&json1).unwrap();
    let res_attrs = parsed["resourceLogs"][0]["resource"]["attributes"]
        .as_array()
        .unwrap();
    assert!(res_attrs.iter().any(|a| a["key"] == "service.name"));
    assert!(res_attrs.iter().any(|a| a["key"] == "service.version"));
    assert!(res_attrs.iter().any(|a| a["key"] == "service.instance.id"));
    assert!(res_attrs.iter().any(|a| a["key"] == "host.name"));
    assert!(res_attrs.iter().any(|a| a["key"] == "host.id"));
    assert!(res_attrs.iter().any(|a| a["key"] == "palisade.tenant.id"));

    let log0 = &parsed["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    assert_eq!(log0["severityNumber"], 13);
    assert_eq!(log0["severityText"], "WARN");
    assert_eq!(log0["observedTimeUnixNano"], "1796977846000000000");

    // Protobuf wire verification.
    let pb1 = req1.to_otlp_protobuf();
    let pb2 = req2.to_otlp_protobuf();
    assert_eq!(pb1, pb2);
    assert!(!pb1.is_empty());

    let top = parse_wire_fields(&pb1);
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].0, 1); // ExportLogsServiceRequest.resource_logs
    let WireVal::Len(rl_bytes) = top[0].1 else {
        panic!("expected ResourceLogs message");
    };
    let rl_fields = parse_wire_fields(rl_bytes);
    assert!(rl_fields.iter().any(|(f, _)| *f == 1)); // resource
    assert!(rl_fields.iter().any(|(f, _)| *f == 2)); // scope_logs
    assert!(rl_fields.iter().any(|(f, _)| *f == 3)); // schema_url
    assert!(rl_fields.iter().all(|(_, v)| v.tag_summary() > 0));
}

#[test]
fn agent_and_server_metrics_builders_encode_all_expected_series() {
    let ctx = OtlpResourceContext {
        service_name: "palisade-agent".to_owned(),
        service_version: "0.1.0".to_owned(),
        service_instance_id: "host-01".to_owned(),
        host_name: Some("WS-01".to_owned()),
        host_id: Some("01950000-0000-7000-8000-0000000000bb".to_owned()),
        os_type: Some("windows".to_owned()),
        host_arch: Some("x86_64".to_owned()),
        tenant_id: Some("01950000-0000-7000-8000-0000000000aa".to_owned()),
    };

    let mut decisions = BTreeMap::new();
    decisions.insert(("allowed".to_owned(), "execution".to_owned()), 1200);
    decisions.insert(("blocked".to_owned(), "execution".to_owned()), 7);

    let agent_snap = AgentMetricsSnapshot {
        decisions,
        decision_latency_ms: HistogramSnapshot {
            explicit_bounds: vec![0.5, 1.0, 5.0, 25.0],
            bucket_counts: vec![500, 400, 250, 50, 7],
            count: 1207,
            sum: 1450.5,
            min: Some(0.1),
            max: Some(42.0),
        },
        cache_hit_rate: 0.94,
        spool_size_bytes: 2_097_152,
        spool_events: 128,
        dropped_count: 0,
        throttled_count: 3,
        driver_healthy: true,
        cpu_percent: 2.3,
        memory_bytes: 48_000_000,
    };

    let agent_req = build_agent_metrics_request(&ctx, &agent_snap, 1000, 2000);
    assert_eq!(agent_req.metric_count(), 10);
    let agent_json: Value = serde_json::from_str(&agent_req.to_otlp_json().unwrap()).unwrap();
    let names: Vec<&str> = agent_json["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"palisade.agent.decisions.total"));
    assert!(names.contains(&"palisade.agent.decision.latency"));
    assert!(names.contains(&"palisade.agent.cache.hit_rate"));
    assert!(names.contains(&"palisade.agent.spool.size"));
    assert!(names.contains(&"palisade.agent.events.dropped"));
    assert!(names.contains(&"palisade.agent.events.throttled"));
    assert!(names.contains(&"palisade.agent.driver.health"));
    assert!(names.contains(&"palisade.agent.cpu.utilization"));
    assert!(names.contains(&"palisade.agent.memory.usage"));
    assert!(!agent_req.to_otlp_protobuf().is_empty());

    let mut queue_depths = BTreeMap::new();
    queue_depths.insert("siem-primary".to_owned(), 42);
    queue_depths.insert("otlp-collector".to_owned(), 5);
    let server_snap = ServerMetricsSnapshot {
        ingest_events_per_sec: 850.5,
        ingest_events_total: 100_000,
        queue_depths,
        api_latency_ms: HistogramSnapshot {
            explicit_bounds: vec![5.0, 20.0, 100.0],
            bucket_counts: vec![80, 15, 4, 1],
            count: 100,
            sum: 950.0,
            min: Some(1.2),
            max: Some(150.0),
        },
        db_pool_active: 4,
        db_pool_idle: 12,
        db_pool_max: 20,
        alert_rule_evaluations_total: 50_000,
        alert_rule_matches_total: 12,
    };

    let server_req = build_server_metrics_request(&ctx, &server_snap, 1000, 2000);
    assert_eq!(server_req.metric_count(), 7);
    let server_pb = server_req.to_otlp_protobuf();
    let parsed_pb = parse_wire_fields(&server_pb);
    assert_eq!(parsed_pb.len(), 1);
    assert_eq!(parsed_pb[0].0, 1); // ExportMetricsServiceRequest.resource_metrics
}

#[test]
fn trace_spans_encode_api_requests_and_policy_pipelines() {
    let ctx = OtlpResourceContext {
        service_name: "palisade-server".to_owned(),
        service_version: "0.1.0".to_owned(),
        service_instance_id: "srv-01".to_owned(),
        host_name: Some("palisade-srv-01".to_owned()),
        host_id: None,
        os_type: Some("linux".to_owned()),
        host_arch: Some("x86_64".to_owned()),
        tenant_id: Some("tenant-a".to_owned()),
    };

    let trace_id = TraceId([0x11; 16]);
    let root_span_id = SpanId([0x22; 8]);
    let compile_span_id = SpanId([0x33; 8]);
    let deploy_span_id = SpanId([0x44; 8]);

    let api_span = api_request_span(&ApiRequestSpanInput {
        trace_id,
        span_id: root_span_id,
        parent_span_id: None,
        method: "POST",
        route: "/api/v1/deployments",
        status_code: 202,
        tenant_id: "tenant-a",
        request_id: "req-99",
        start_time_unix_nano: 1_000_000,
        end_time_unix_nano: 2_500_000,
    });
    assert_eq!(api_span.kind, SpanKind::Server);
    assert_eq!(api_span.status.code, SpanStatusCode::Ok);

    let compile_span = policy_pipeline_span(&PolicyPipelineSpanInput {
        trace_id,
        span_id: compile_span_id,
        parent_span_id: Some(root_span_id),
        stage: "compile",
        tenant_id: "tenant-a",
        policy_id: "pol-1",
        policy_version: 5,
        deploy_ring: None,
        item_count: 140,
        start_time_unix_nano: 1_100_000,
        end_time_unix_nano: 1_800_000,
        error: None,
    });

    let deploy_span = policy_pipeline_span(&PolicyPipelineSpanInput {
        trace_id,
        span_id: deploy_span_id,
        parent_span_id: Some(compile_span_id),
        stage: "deploy",
        tenant_id: "tenant-a",
        policy_id: "pol-1",
        policy_version: 5,
        deploy_ring: Some("canary"),
        item_count: 25,
        start_time_unix_nano: 1_800_000,
        end_time_unix_nano: 2_400_000,
        error: Some("canary gate tripped"),
    });
    assert_eq!(deploy_span.status.code, SpanStatusCode::Error);

    let req =
        ExportTraceServiceRequest::from_spans(&ctx, vec![api_span, compile_span, deploy_span]);
    assert_eq!(req.span_count(), 3);

    let json: Value = serde_json::from_str(&req.to_otlp_json().unwrap()).unwrap();
    let spans = json["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans.len(), 3);
    assert_eq!(spans[0]["traceId"], "11111111111111111111111111111111");
    assert_eq!(spans[0]["name"], "POST /api/v1/deployments");
    assert_eq!(spans[1]["parentSpanId"], "2222222222222222");
    assert_eq!(spans[2]["status"]["code"], 2);

    let pb = req.to_otlp_protobuf();
    let top = parse_wire_fields(&pb);
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].0, 1); // ExportTraceServiceRequest.resource_spans
}
