//! Unit tests for `palisade_agent::os_eventlog` (#200).

use std::collections::BTreeSet;
use std::str::FromStr as _;

use palisade_proto::events::{
    CURRENT, Description, Event, EventMode, EventType, File, Host, HostId, LongText, Name, Outcome,
    PolicyId, PolicyRef, Process, RuleId, Severity, Sid, TenantId, Timestamp, Token, User, Uuid7,
};

use super::channel::{
    AGENT_SERVICE_SID, CallerIdentity, ChannelAclDescriptor, ChannelOperation,
    ChannelRetentionMode, DEFAULT_MAX_CHANNEL_SIZE_BYTES, E17_RETENTION_SCHEMA_ID,
    TRACELOGGING_PROVIDER_NAME, TraceLoggingDescriptor, default_channels,
};
use super::manifest::{
    ManifestConfig, ManifestValidationError, generate_manifest_xml, validate_manifest_xml,
};
use super::wef::{
    ChannelSink as _, ChannelSinkError, EventViewerQueryConfig, InMemoryChannelSink,
    OsEventLogEmitter, WefContentFormat, WefSubscriptionConfig, WefSubscriptionType,
    render_event_viewer_query_xml, render_wef_subscription_xml,
};
use super::{
    CHANNEL_ADMIN, CHANNEL_DEBUG, CHANNEL_OPERATIONAL, FALLBACK_APPLICATION_CHANNEL,
    FALLBACK_APPLICATION_SOURCE, MAX_PAYLOAD_BYTES, OsEventLogRoutingPolicy,
    PAYLOAD_TRUNCATION_SUFFIX, PROVIDER_NAME, WindowsEventLevel, event_id_for, render_event,
    truncate_utf8_payload,
};

fn make_event(event_type: EventType, severity: u8, description: &str) -> Event {
    let ts = Timestamp::parse_utc("2026-12-11T09:15:00.000000Z").unwrap();
    let event_id: Uuid7 = "01950000-0000-7000-8000-000000000101".parse().unwrap();
    let tenant_id = TenantId("01950000-0000-7000-8000-0000000001aa".parse().unwrap());
    let host_id = HostId("01950000-0000-7000-8000-0000000001bb".parse().unwrap());

    Event {
        schema_version: CURRENT,
        event_id,
        event_type,
        category: event_type.category(),
        action: Token::from_str("execute").unwrap(),
        outcome: Outcome::Blocked,
        severity: Severity::new(severity).unwrap(),
        mode: Some(EventMode::Enforce),
        description: Description::new(description).unwrap(),
        ts,
        ts_agent_monotonic: Some(1_000),
        clock_synced: true,
        clock_skew_ms: Some(0),
        tenant_id,
        host: Host {
            id: host_id,
            name: Some(Name::new("WS-LAB-01").unwrap()),
            fqdn: None,
            domain: Some(Name::new("LAB").unwrap()),
            os: Some(Name::new("Windows 11 Enterprise").unwrap()),
            os_build: None,
            arch: Some(Name::new("x86_64").unwrap()),
            agent_version: Some(Name::new("0.1.0").unwrap()),
            ips: Default::default(),
            groups: Default::default(),
        },
        user: Some(User {
            sid: Some(Sid::from_str("S-1-5-21-3623811015-3361044348-30300820-1001").unwrap()),
            name: Some(Name::new("bob").unwrap()),
            domain: Some(Name::new("LAB").unwrap()),
            ..User::default()
        }),
        policy: Some(PolicyRef {
            id: Some(PolicyId::from_str("01950000-0000-7000-8000-0000000001cc").unwrap()),
            version: Some(7),
            rule_id: Some(RuleId::from_str("01950000-0000-7000-8000-0000000001dd").unwrap()),
            ..PolicyRef::default()
        }),
        seq: 0,
        prev_hash: None,
        labels: Default::default(),
        source: None,
        process: Some(Process {
            pid: Some(2048),
            image_path_normalised: Some(LongText::new(r"C:\Windows\System32\cmd.exe").unwrap()),
            ..Process::default()
        }),
        file: Some(File {
            path_normalised: Some(LongText::new(r"C:\Users\bob\Downloads\sample.exe").unwrap()),
            ..File::default()
        }),
        script: None,
        native: None,
        agent: None,
        network: None,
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

/// Pinned stability test: FAILS if ANY existing canonical EventType changes its
/// numeric Windows Event ID, or if a duplicate or zero ID is introduced.
#[test]
fn pinned_event_id_stability_table_never_changes() {
    const PINNED: &[(EventType, u16)] = &[
        (EventType::ExecDecision, 1001),
        (EventType::LibraryDecision, 1002),
        (EventType::DriverDecision, 1003),
        (EventType::ScriptDecision, 1004),
        (EventType::InstallerDecision, 1005),
        (EventType::PackagedAppDecision, 1006),
        (EventType::ComDecision, 1007),
        (EventType::ExecOriginCheck, 1008),
        (EventType::PolicyApplied, 1009),
        (EventType::PolicyFailed, 1010),
        (EventType::PolicyActivated, 1011),
        (EventType::AgentStarted, 1012),
        (EventType::AgentStopped, 1013),
        (EventType::AgentHealth, 1014),
        (EventType::AgentTamper, 1015),
        (EventType::AgentThrottled, 1016),
        (EventType::AgentDropped, 1017),
        (EventType::AgentClockUnsynced, 1018),
        (EventType::ProcessCreated, 1019),
        (EventType::ScriptBlockLogged, 1020),
        (EventType::ScriptLanguageAudit, 1021),
        (EventType::ContainmentDecision, 1022),
        (EventType::DeviceAttached, 1023),
        (EventType::DeviceDetached, 1024),
        (EventType::StorageDecision, 1025),
        (EventType::NetworkAppDecision, 1026),
        (EventType::NetworkHostDecision, 1027),
        (EventType::WebDecision, 1028),
        (EventType::ElevationRequested, 1029),
        (EventType::ElevationDecision, 1030),
        (EventType::ElevationEnded, 1031),
        (EventType::ApprovalRequested, 1032),
        (EventType::ApprovalDecided, 1033),
        (EventType::ExceptionCreated, 1034),
        (EventType::ExceptionChanged, 1035),
        (EventType::ExceptionRemoved, 1036),
        (EventType::ExceptionExpired, 1037),
        (EventType::OtpSessionStarted, 1038),
        (EventType::OtpSessionEnded, 1039),
        (EventType::AdminAction, 1040),
        (EventType::AdminLogin, 1041),
        (EventType::AdminLoginFailed, 1042),
        (EventType::IdentityLogon, 1043),
        (EventType::IdentityLogonFailed, 1044),
        (EventType::IdentityLocalGroupChanged, 1045),
        (EventType::IdentityGroupChanged, 1046),
        (EventType::DetectionLogCleared, 1047),
        (EventType::DetectionAuditPolicyChanged, 1048),
        (EventType::IntegrityFimChanged, 1049),
        (EventType::ComplianceProbeResult, 1050),
        (EventType::PolicySignatureInvalid, 1051),
        (EventType::PolicyRollbackRejected, 1052),
        (EventType::PolicyTargetMismatch, 1053),
        (EventType::PolicyStale, 1054),
        (EventType::PolicyLkgLoaded, 1055),
        (EventType::PolicyEmergencyLoaded, 1056),
        (EventType::PolicySchemaUnsupported, 1057),
        (EventType::TamperPolicyRollbackSuspected, 1058),
        (EventType::LearningItem, 1059),
        (EventType::PolicyModeChanged, 1060),
        (EventType::PolicyNativeDiagnostic, 1061),
        (EventType::AgentChainReset, 1062),
        (EventType::AgentIngestLagging, 1063),
        (EventType::ProcessExited, 1064),
        (EventType::IdentityPrivilegeAssigned, 1065),
        (EventType::IdentityAccountChanged, 1066),
        (EventType::DetectionServiceChanged, 1067),
        (EventType::ScriptHostActivity, 1068),
        (EventType::CredentialAccessDenied, 1069),
        (EventType::CredentialAccessDetected, 1070),
        (EventType::CredentialLsassAccess, 1071),
        (EventType::CredentialLureUsed, 1072),
        (EventType::BootTamperDenied, 1073),
        (EventType::PrivilegeAdminRemoved, 1074),
        (EventType::PrivilegeAdminRestored, 1075),
        (EventType::PrivilegeGroupChangeReverted, 1076),
        (EventType::PrivilegeAccountCreationReverted, 1077),
        (EventType::WebDenied, 1078),
        (EventType::WebRedirected, 1079),
        (EventType::WebAllowed, 1080),
        (EventType::WebRequestCreated, 1081),
        (EventType::BrowserExtensionBlocked, 1082),
        (EventType::BrowserExtensionAllowed, 1083),
        (EventType::BrowserExtensionAudited, 1084),
        (EventType::BrowserExtensionTampered, 1085),
    ];

    assert_eq!(
        PINNED.len(),
        EventType::ALL.len(),
        "every EventType in EventType::ALL must be pinned in the stability table"
    );

    let mut seen_ids = BTreeSet::new();
    for &(ty, expected_id) in PINNED {
        let actual = event_id_for(ty);
        assert_eq!(
            actual,
            expected_id,
            "Event ID stability violation for `{}`: expected {expected_id}, got {actual}",
            ty.as_str()
        );
        assert_ne!(actual, 0, "Event ID must be non-zero");
        assert!(
            seen_ids.insert(actual),
            "duplicate Event ID {actual} for `{}`",
            ty.as_str()
        );
    }
}

#[test]
fn severity_maps_to_windows_event_levels() {
    assert_eq!(
        WindowsEventLevel::from_severity(Severity::new(0).unwrap()),
        WindowsEventLevel::Verbose
    );
    for s in 1..=5 {
        assert_eq!(
            WindowsEventLevel::from_severity(Severity::new(s).unwrap()),
            WindowsEventLevel::Informational
        );
    }
    for s in 6..=7 {
        assert_eq!(
            WindowsEventLevel::from_severity(Severity::new(s).unwrap()),
            WindowsEventLevel::Warning
        );
    }
    assert_eq!(
        WindowsEventLevel::from_severity(Severity::new(8).unwrap()),
        WindowsEventLevel::Error
    );
    for s in 9..=10 {
        assert_eq!(
            WindowsEventLevel::from_severity(Severity::new(s).unwrap()),
            WindowsEventLevel::Critical
        );
    }
}

#[test]
fn mutually_exclusive_application_fallback_prevents_duplication() {
    let sink = InMemoryChannelSink::with_defaults();
    let mut routing = OsEventLogRoutingPolicy::new();
    routing.route_to_application_fallback(EventType::ExecDecision);

    let emitter = OsEventLogEmitter::new(sink, routing);

    // ExecDecision goes ONLY to Application under source Palisade.
    let exec_ev = make_event(EventType::ExecDecision, 7, "Blocked sample");
    emitter.emit(&exec_ev).unwrap();

    // AgentTamper remains on Palisade/Admin.
    let tamper_ev = make_event(EventType::AgentTamper, 9, "Tamper detected");
    emitter.emit(&tamper_ev).unwrap();

    let op_records = emitter
        .sink()
        .read_records(CallerIdentity::Administrator, CHANNEL_OPERATIONAL)
        .unwrap();
    let admin_records = emitter
        .sink()
        .read_records(CallerIdentity::Administrator, CHANNEL_ADMIN)
        .unwrap();
    let app_records = emitter
        .sink()
        .read_records(CallerIdentity::Administrator, FALLBACK_APPLICATION_CHANNEL)
        .unwrap();

    assert!(
        op_records.is_empty(),
        "fallback event must NOT be duplicated in Palisade/Operational"
    );
    assert_eq!(app_records.len(), 1);
    assert_eq!(app_records[0].source, FALLBACK_APPLICATION_SOURCE);
    assert_eq!(app_records[0].channel, FALLBACK_APPLICATION_CHANNEL);
    assert_eq!(app_records[0].event_id, 1001);

    assert_eq!(admin_records.len(), 1);
    assert_eq!(admin_records[0].provider, PROVIDER_NAME);
    assert_eq!(admin_records[0].event_id, 1015);
    assert_eq!(admin_records[0].level, WindowsEventLevel::Critical);
}

#[test]
fn utf8_payload_truncation_respects_31_kib_limit_and_char_boundaries() {
    // Below limit: untouched.
    let small = "hello world";
    let (out, trunc) = truncate_utf8_payload(small, MAX_PAYLOAD_BYTES);
    assert_eq!(out, small);
    assert!(!trunc);

    // Multi-byte UTF-8 right across the 31 KiB (31,744 byte) boundary.
    // Each 4-byte emoji forces boundary alignment tests.
    let emoji_payload: String = "🔒".repeat(9_000); // 36,000 bytes
    assert!(emoji_payload.len() > MAX_PAYLOAD_BYTES);
    let (truncated, was_truncated) = truncate_utf8_payload(&emoji_payload, MAX_PAYLOAD_BYTES);
    assert!(was_truncated);
    assert!(truncated.len() <= MAX_PAYLOAD_BYTES);
    assert!(truncated.ends_with(PAYLOAD_TRUNCATION_SUFFIX));
    assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());

    // 3-byte CJK characters across boundary.
    let cjk_payload: String = "中".repeat(12_000); // 36,000 bytes
    let (truncated_cjk, was_truncated_cjk) = truncate_utf8_payload(&cjk_payload, MAX_PAYLOAD_BYTES);
    assert!(was_truncated_cjk);
    assert!(truncated_cjk.len() <= MAX_PAYLOAD_BYTES);
    assert!(truncated_cjk.ends_with(PAYLOAD_TRUNCATION_SUFFIX));
}

#[test]
fn channel_sink_enforces_acl_and_rejects_non_admin_write_and_clear() {
    let sink = InMemoryChannelSink::with_defaults();
    let routing = OsEventLogRoutingPolicy::new();
    let rec = render_event(&make_event(EventType::ExecDecision, 6, "Blocked"), &routing);

    // Standard user, EventLogReader, and even Administrator cannot write.
    for caller in [
        CallerIdentity::StandardUser,
        CallerIdentity::EventLogReader,
        CallerIdentity::Administrator,
    ] {
        let err = sink.write_record(caller, rec.clone()).unwrap_err();
        assert_eq!(
            err,
            ChannelSinkError::AccessDenied {
                channel: CHANNEL_OPERATIONAL.to_owned(),
                caller,
                operation: ChannelOperation::Write,
            }
        );
    }

    // AgentService can write.
    let record_id = sink
        .write_record(CallerIdentity::AgentService, rec)
        .unwrap();
    assert_eq!(record_id, 1);

    // Administrators and Event Log Readers can read; StandardUser cannot.
    assert_eq!(
        sink.read_records(CallerIdentity::Administrator, CHANNEL_OPERATIONAL)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        sink.read_records(CallerIdentity::EventLogReader, CHANNEL_OPERATIONAL)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        sink.read_records(CallerIdentity::StandardUser, CHANNEL_OPERATIONAL)
            .unwrap_err(),
        ChannelSinkError::AccessDenied {
            channel: CHANNEL_OPERATIONAL.to_owned(),
            caller: CallerIdentity::StandardUser,
            operation: ChannelOperation::Read,
        }
    );

    // Non-agent callers (including StandardUser, EventLogReader, Administrator) cannot clear.
    for caller in [
        CallerIdentity::StandardUser,
        CallerIdentity::EventLogReader,
        CallerIdentity::Administrator,
    ] {
        assert_eq!(
            sink.clear_channel(caller, CHANNEL_OPERATIONAL).unwrap_err(),
            ChannelSinkError::AccessDenied {
                channel: CHANNEL_OPERATIONAL.to_owned(),
                caller,
                operation: ChannelOperation::Clear,
            }
        );
    }

    // Debug channel is disabled by default and rejects writes until enabled.
    let debug_rec = render_event(
        &make_event(EventType::ExecOriginCheck, 1, "Origin probe"),
        &routing,
    );
    assert_eq!(debug_rec.channel, CHANNEL_DEBUG);
    assert_eq!(
        sink.write_record(CallerIdentity::AgentService, debug_rec.clone())
            .unwrap_err(),
        ChannelSinkError::ChannelDisabled(CHANNEL_DEBUG.to_owned())
    );
    sink.set_channel_enabled(CHANNEL_DEBUG, true).unwrap();
    assert_eq!(
        sink.write_record(CallerIdentity::AgentService, debug_rec)
            .unwrap(),
        1
    );
}

#[test]
fn channel_defaults_acl_e17_retention_evidence_and_tracelogging_descriptor() {
    let channels = default_channels();
    assert_eq!(channels.len(), 3);
    for ch in &channels {
        assert_eq!(ch.max_size_bytes, DEFAULT_MAX_CHANNEL_SIZE_BYTES);
        assert_eq!(ch.retention, ChannelRetentionMode::OverwriteAsNeeded);
        assert!(!ch.auto_backup);
        assert!(ch.acl.is_compliant());
        assert!(ch.acl.sddl.contains(AGENT_SERVICE_SID));
    }
    assert!(channels[0].enabled);
    assert!(channels[1].enabled);
    assert!(!channels[2].enabled); // Palisade/Debug disabled by default

    // Weakened ACL fails compliance check.
    let mut weak = ChannelAclDescriptor::hardened_default();
    weak.sddl.push_str("(A;;0x7;;;WD)");
    assert!(!weak.is_compliant());

    // E17 retention-evidence snapshot.
    let sink = InMemoryChannelSink::with_defaults();
    let routing = OsEventLogRoutingPolicy::new();
    let emitter = OsEventLogEmitter::new(sink, routing);
    emitter
        .emit(&make_event(EventType::ExecDecision, 6, "Decision 1"))
        .unwrap();

    let ev_ok = emitter.retention_evidence(
        "host-1",
        "2026-12-11T09:20:00Z",
        DEFAULT_MAX_CHANNEL_SIZE_BYTES,
    );
    assert_eq!(ev_ok.schema_id, E17_RETENTION_SCHEMA_ID);
    assert!(ev_ok.compliant);
    assert!(!ev_ok.fallback_routing_active);

    // Lowering Operational max size below threshold fails compliance.
    emitter
        .sink()
        .set_channel_max_size(CHANNEL_OPERATIONAL, 1024 * 1024)
        .unwrap();
    let ev_bad = emitter.retention_evidence(
        "host-1",
        "2026-12-11T09:20:00Z",
        DEFAULT_MAX_CHANNEL_SIZE_BYTES,
    );
    assert!(!ev_bad.compliant);

    // TraceLogging diagnostic provider descriptor.
    let tl = TraceLoggingDescriptor::new();
    assert_eq!(tl.provider_name, TRACELOGGING_PROVIDER_NAME);
    assert!(!tl.enabled_by_default);
    assert!(!tl.keywords.is_empty());
}

#[test]
fn manifest_generator_is_deterministic_and_validator_detects_regressions() {
    let cfg = ManifestConfig::default();
    let xml1 = generate_manifest_xml(&cfg);
    let xml2 = generate_manifest_xml(&cfg);
    assert_eq!(xml1, xml2);

    let report = validate_manifest_xml(&xml1).unwrap();
    assert_eq!(report.channel_count, 3);
    assert_eq!(report.event_count, EventType::ALL.len());
    assert_eq!(report.string_count, EventType::ALL.len());

    // Enabling Debug channel by default fails validation.
    let mut bad_cfg = cfg;
    bad_cfg.channels[2].enabled = true;
    let bad_xml = generate_manifest_xml(&bad_cfg);
    assert_eq!(
        validate_manifest_xml(&bad_xml).unwrap_err(),
        ManifestValidationError::DebugChannelEnabledByDefault
    );

    // Duplicate event ID fails validation.
    let dup_xml = xml1.replacen("value=\"1002\"", "value=\"1001\"", 1);
    assert_eq!(
        validate_manifest_xml(&dup_xml).unwrap_err(),
        ManifestValidationError::DuplicateEventId(1001)
    );
}

#[test]
fn wef_subscription_and_event_viewer_query_xml_are_deterministic() {
    let q_cfg = EventViewerQueryConfig {
        channels: vec![CHANNEL_OPERATIONAL.to_owned(), CHANNEL_ADMIN.to_owned()],
        max_level: Some(WindowsEventLevel::Warning),
        event_ids: vec![1015, 1001, 1001],
    };
    let q_xml = render_event_viewer_query_xml(&q_cfg);
    assert!(q_xml.contains("<QueryList>"));
    assert!(q_xml.contains("Path=\"Palisade/Operational\""));
    assert!(q_xml.contains("Path=\"Palisade/Admin\""));
    assert!(q_xml.contains("Level&lt;=3"));
    assert!(q_xml.contains("(EventID=1001 or EventID=1015)"));

    let wef_cfg = WefSubscriptionConfig {
        subscription_type: WefSubscriptionType::SourceInitiated,
        content_format: WefContentFormat::Events,
        query: q_cfg,
        ..WefSubscriptionConfig::default()
    };
    let wef1 = render_wef_subscription_xml(&wef_cfg);
    let wef2 = render_wef_subscription_xml(&wef_cfg);
    assert_eq!(wef1, wef2);
    assert!(wef1.contains("<Subscription xmlns=\""));
    assert!(wef1.contains("<SubscriptionType>SourceInitiated</SubscriptionType>"));
    assert!(wef1.contains("<TransportName>HTTPS</TransportName>"));
    assert!(wef1.contains("<ContentFormat>Events</ContentFormat>"));
    assert!(wef1.contains("<AllowedSourceDomainComputers>"));
}
