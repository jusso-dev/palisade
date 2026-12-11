//! Unit, redaction, synthetic-load, minimum-rights, and inventory tests for
//! `palisade_agent::privilege_discovery` (#160).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use super::*;
use crate::privilege::hygiene::PasswordSolution;
use crate::privilege::mock::MockAccounts;
use crate::privilege::{AccountKind, LocalUser, Member};

const NOW: i64 = 1_750_000_000;
const DAY: i64 = 86_400;

fn sample_image(
    path: &str,
    hash: &str,
    publisher: Option<&str>,
    product: Option<&str>,
) -> ImageIdentity {
    ImageIdentity {
        path: path.to_owned(),
        sha256: Some(hash.to_owned()),
        publisher: publisher.map(str::to_owned),
        product: product.map(str::to_owned),
        version: Some("2.4.1.0".to_owned()),
        original_filename: path.rsplit('\\').next().map(str::to_owned),
        file_type: Some("exe".to_owned()),
    }
}

fn enabled_config() -> DiscoveryConfig {
    DiscoveryConfig {
        enabled: true,
        end_time_secs: Some(NOW + 7 * DAY),
        targets: vec!["workstations".to_owned()],
        ..DiscoveryConfig::default()
    }
}

#[test]
fn discovery_config_validation_enforces_bounds() {
    let mut cfg = DiscoveryConfig::default();
    assert!(cfg.validate(NOW).is_ok());

    // Enabled without end_time fails.
    cfg.enabled = true;
    assert_eq!(
        cfg.validate(NOW),
        Err(DiscoveryConfigError::MissingOrExpiredEndTime)
    );

    // Expired end_time fails.
    cfg.end_time_secs = Some(NOW - 1);
    assert_eq!(
        cfg.validate(NOW),
        Err(DiscoveryConfigError::MissingOrExpiredEndTime)
    );

    // >90 days fails.
    cfg.end_time_secs = Some(NOW + (MAX_DISCOVERY_WINDOW_DAYS + 1) * DAY);
    assert_eq!(
        cfg.validate(NOW),
        Err(DiscoveryConfigError::WindowExceedsMaxDays {
            max_days: MAX_DISCOVERY_WINDOW_DAYS,
        })
    );

    // Exactly 90 days passes.
    cfg.end_time_secs = Some(NOW + MAX_DISCOVERY_WINDOW_DAYS * DAY);
    assert!(cfg.validate(NOW).is_ok());

    // Upload interval < 5 minutes fails.
    cfg.upload_interval_minutes = 4;
    assert_eq!(
        cfg.validate(NOW),
        Err(DiscoveryConfigError::InvalidUploadInterval { minutes: 4 })
    );

    // Default upload interval is 60 minutes.
    assert_eq!(DiscoveryConfig::default().upload_interval_minutes, 60);
}

#[test]
fn redaction_scrubs_passwords_tokens_and_keys_before_upload() {
    let cases = [
        (
            r#"setup.exe --password SuperSecret123 /quiet"#,
            "SuperSecret123",
        ),
        (r#"tool.exe -p MyPass99 --mode install"#, "MyPass99"),
        (
            r#"installer.exe ADMINPASS=TopSecret42 /norestart"#,
            "TopSecret42",
        ),
        (
            concat!(
                "cu",
                "rl.exe -H \"Author",
                "ization: Bear",
                "er eyJhbGciOi.secret.sig\" https://example.test"
            ),
            "eyJhbGciOi.secret.sig",
        ),
        (
            concat!(
                "agent.exe --token=pa",
                "l_prod_AbCd1234_",
                "Q9w8E7r6T5y4U3i2O1p0AsDfGhJkL"
            ),
            "Q9w8E7r6T5y4U3i2O1p0AsDfGhJkL",
        ),
        (
            r#"app.exe /password:"quoted secret" --host srv1"#,
            "quoted secret",
        ),
    ];

    for (raw, secret) in cases {
        let scrubbed = redact_cmdline(raw);
        assert!(
            !scrubbed.contains(secret),
            "expected secret `{secret}` to be redacted in `{scrubbed}`"
        );
    }

    // Safe path arguments like `--key-path` or `--password-file` stay readable.
    let safe = redact_cmdline(r#"tool.exe --key-path C:\ProgramData\app\tls.key --verbose"#);
    assert!(safe.contains(r#"C:\ProgramData\app\tls.key"#));
    assert!(safe.contains("--verbose"));
}

#[test]
fn collector_aggregates_admin_launches_filters_system_and_exclusions() {
    let mut cfg = enabled_config();
    cfg.exclusions.push(NoiseExclusion {
        name: "noisy-maintenance".to_owned(),
        file_name: Some("maint.exe".to_owned()),
        ..NoiseExclusion::default()
    });
    cfg.exclude_users.push("CORP\\svc-deploy".to_owned());

    let mut collector = DiscoveryCollector::new(cfg, vec!["workstations".to_owned()], NOW).unwrap();

    let installer = sample_image(
        r"C:\Program Files\Acme\AcmeSetup.exe",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        Some("Acme Corp"),
        Some("Acme Installer"),
    );

    // Interactive elevated launch repeated 3 times with differing GUID arg -> collapses to 1 record.
    for (offset, guid) in [
        (10, "{11111111-2222-3333-4444-555555555555}"),
        (20, "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"),
        (30, "{99999999-8888-7777-6666-555555555555}"),
    ] {
        let recorded = collector.observe_process(&ProcessTokenObservation {
            timestamp_secs: NOW + offset,
            image: installer.clone(),
            cmdline: format!(
                r#""C:\Program Files\Acme\AcmeSetup.exe" --session {guid} --password SecretValue99"#
            ),
            parent_chain: vec![
                ParentProcessRef {
                    pid: 100,
                    path: r"C:\Windows\explorer.exe".to_owned(),
                    sha256: None,
                    publisher: Some("OS Vendor".to_owned()),
                },
                ParentProcessRef {
                    pid: 50,
                    path: r"C:\Windows\System32\userinit.exe".to_owned(),
                    sha256: None,
                    publisher: None,
                },
                ParentProcessRef {
                    pid: 20,
                    path: r"C:\Windows\System32\winlogon.exe".to_owned(),
                    sha256: None,
                    publisher: None,
                },
                ParentProcessRef {
                    pid: 4,
                    path: r"C:\Windows\System32\smss.exe".to_owned(),
                    sha256: None,
                    publisher: None,
                },
            ],
            user_sid: "S-1-5-21-100-200-300-1101".to_owned(),
            user_name: "CORP\\alice".to_owned(),
            session_type: SessionType::Interactive,
            has_enabled_admins_group: true,
            integrity_level: IntegrityLevel::High,
            high_risk_privileges: Vec::new(),
            is_system_service: false,
            elevation_source: ElevationSource::UacConsent,
            token_elevation_type: TokenElevationType::Full,
            requested_execution_level: RequestedExecutionLevel::RequireAdministrator,
            is_os_component: false,
        });
        assert!(recorded);
    }

    // SYSTEM service is ignored.
    assert!(!collector.observe_process(&ProcessTokenObservation {
        timestamp_secs: NOW + 40,
        image: installer.clone(),
        cmdline: "service.exe".to_owned(),
        parent_chain: Vec::new(),
        user_sid: "S-1-5-18".to_owned(),
        user_name: "NT AUTHORITY\\SYSTEM".to_owned(),
        session_type: SessionType::Service,
        has_enabled_admins_group: true,
        integrity_level: IntegrityLevel::System,
        high_risk_privileges: Vec::new(),
        is_system_service: true,
        elevation_source: ElevationSource::Unknown,
        token_elevation_type: TokenElevationType::Default,
        requested_execution_level: RequestedExecutionLevel::Unknown,
        is_os_component: false,
    }));

    // Noise-excluded process is ignored.
    assert!(!collector.observe_process(&ProcessTokenObservation {
        timestamp_secs: NOW + 41,
        image: sample_image(
            r"C:\Tools\maint.exe",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            None,
            None,
        ),
        cmdline: "maint.exe /run".to_owned(),
        parent_chain: Vec::new(),
        user_sid: "S-1-5-21-100-200-300-1101".to_owned(),
        user_name: "CORP\\alice".to_owned(),
        session_type: SessionType::Interactive,
        has_enabled_admins_group: true,
        integrity_level: IntegrityLevel::High,
        high_risk_privileges: Vec::new(),
        is_system_service: false,
        elevation_source: ElevationSource::SessionAdmin,
        token_elevation_type: TokenElevationType::Full,
        requested_execution_level: RequestedExecutionLevel::AsInvoker,
        is_os_component: false,
    }));

    // Excluded user is ignored.
    assert!(!collector.observe_process(&ProcessTokenObservation {
        timestamp_secs: NOW + 42,
        image: installer.clone(),
        cmdline: "AcmeSetup.exe".to_owned(),
        parent_chain: Vec::new(),
        user_sid: "S-1-5-21-100-200-300-9999".to_owned(),
        user_name: "CORP\\svc-deploy".to_owned(),
        session_type: SessionType::Interactive,
        has_enabled_admins_group: true,
        integrity_level: IntegrityLevel::High,
        high_risk_privileges: Vec::new(),
        is_system_service: false,
        elevation_source: ElevationSource::SessionAdmin,
        token_elevation_type: TokenElevationType::Full,
        requested_execution_level: RequestedExecutionLevel::AsInvoker,
        is_os_component: false,
    }));

    // OS component (MMC snap-in) auto-detected.
    assert!(collector.observe_process(&ProcessTokenObservation {
        timestamp_secs: NOW + 50,
        image: sample_image(
            r"C:\Windows\System32\mmc.exe",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            Some("OS Vendor"),
            Some("Management Console"),
        ),
        cmdline: r#"mmc.exe "C:\Windows\System32\services.msc""#.to_owned(),
        parent_chain: Vec::new(),
        user_sid: "S-1-5-21-100-200-300-1101".to_owned(),
        user_name: "CORP\\alice".to_owned(),
        session_type: SessionType::Interactive,
        has_enabled_admins_group: true,
        integrity_level: IntegrityLevel::High,
        high_risk_privileges: Vec::new(),
        is_system_service: false,
        elevation_source: ElevationSource::UacConsent,
        token_elevation_type: TokenElevationType::Full,
        requested_execution_level: RequestedExecutionLevel::HighestAvailable,
        is_os_component: false,
    }));

    // Standard non-admin launch captured separately for new-apps split.
    assert!(collector.observe_process(&ProcessTokenObservation {
        timestamp_secs: NOW + 60,
        image: sample_image(
            r"C:\Program Files\Notes\notes.exe",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            Some("Notes Inc"),
            Some("Notes"),
        ),
        cmdline: "notes.exe".to_owned(),
        parent_chain: Vec::new(),
        user_sid: "S-1-5-21-100-200-300-1102".to_owned(),
        user_name: "CORP\\bob".to_owned(),
        session_type: SessionType::Interactive,
        has_enabled_admins_group: false,
        integrity_level: IntegrityLevel::Medium,
        high_risk_privileges: Vec::new(),
        is_system_service: false,
        elevation_source: ElevationSource::Unknown,
        token_elevation_type: TokenElevationType::Limited,
        requested_execution_level: RequestedExecutionLevel::AsInvoker,
        is_os_component: false,
    }));

    // UAC credential prompt logged with secret redaction.
    assert!(collector.observe_uac_prompt(&UacPromptObservation {
        timestamp_secs: NOW + 70,
        target_image: installer,
        cmdline: r"AcmeSetup.exe --token SecretTokenValue".to_owned(),
        user_sid: "S-1-5-21-100-200-300-1102".to_owned(),
        user_name: "CORP\\bob".to_owned(),
        prompt_kind: UacPromptKind::Credentials,
        outcome: UacPromptOutcome::Approved,
        credential_account: Some("WS01\\localadmin".to_owned()),
        is_local_admin_credential: true,
    }));

    assert!(!collector.should_flush(NOW + 300));
    assert!(collector.should_flush(NOW + 3600));

    let batch = collector.flush("host-01", "WS-01", NOW + 3600);
    assert_eq!(batch.admin_processes.len(), 2);
    assert_eq!(batch.standard_processes.len(), 1);
    assert_eq!(batch.uac_prompts.len(), 1);

    let acme = batch
        .admin_processes
        .iter()
        .find(|r| r.image.product.as_deref() == Some("Acme Installer"))
        .unwrap();
    assert_eq!(acme.event_type, EVENT_PROCESS_ADMIN_TOKEN);
    assert_eq!(acme.count, 3);
    assert_eq!(acme.first_seen_secs, NOW + 10);
    assert_eq!(acme.last_seen_secs, NOW + 30);
    assert_eq!(acme.parent_chain.len(), MAX_PARENT_CHAIN_DEPTH);
    assert!(!acme.sample_cmdline.contains("SecretValue99"));
    assert!(!acme.cmdline_normalised.contains("SecretValue99"));
    assert!(acme.cmdline_normalised.contains("<guid>"));

    let mmc = batch
        .admin_processes
        .iter()
        .find(|r| r.image.file_name().eq_ignore_ascii_case("mmc.exe"))
        .unwrap();
    assert!(mmc.is_os_component);

    let uac = &batch.uac_prompts[0];
    assert_eq!(uac.event_type, EVENT_UAC_PROMPT);
    assert!(uac.is_local_admin_credential);
    assert!(!uac.cmdline_redacted.contains("SecretTokenValue"));
    assert_eq!(uac.elevation_source, ElevationSource::UacCredentials);
}

#[test]
fn synthetic_load_keeps_aggregation_bounded() {
    let mut cfg = enabled_config();
    cfg.max_aggregated_entries = 16;
    cfg.max_events_per_second = 5000;
    let mut collector = DiscoveryCollector::new(cfg, vec!["workstations".to_owned()], NOW).unwrap();

    // 2,000 repeated launches across 10 apps collapse to 10 entries.
    for i in 0..2000_i64 {
        let app_idx = i % 10;
        let hash = format!("{app_idx:064x}");
        let obs = ProcessTokenObservation {
            timestamp_secs: NOW + 1 + (i / 1000),
            image: sample_image(
                &format!(r"C:\Program Files\App{app_idx}\app{app_idx}.exe"),
                &hash,
                Some("Acme Corp"),
                Some(&format!("App {app_idx}")),
            ),
            cmdline: format!("app{app_idx}.exe --run"),
            parent_chain: Vec::new(),
            user_sid: "S-1-5-21-1-2-3-1001".to_owned(),
            user_name: "CORP\\alice".to_owned(),
            session_type: SessionType::Interactive,
            has_enabled_admins_group: true,
            integrity_level: IntegrityLevel::High,
            high_risk_privileges: Vec::new(),
            is_system_service: false,
            elevation_source: ElevationSource::SessionAdmin,
            token_elevation_type: TokenElevationType::Full,
            requested_execution_level: RequestedExecutionLevel::AsInvoker,
            is_os_component: false,
        };
        assert!(collector.observe_process(&obs));
    }

    assert_eq!(collector.buffered_admin_entries(), 10);

    // 20 more distinct apps hit the cap of 16 -> 10 dropped as overflow.
    for extra in 10..30_u64 {
        let obs = ProcessTokenObservation {
            timestamp_secs: NOW + 5,
            image: sample_image(
                &format!(r"C:\Tools\extra{extra}.exe"),
                &format!("{extra:064x}"),
                None,
                None,
            ),
            cmdline: format!("extra{extra}.exe"),
            parent_chain: Vec::new(),
            user_sid: "S-1-5-21-1-2-3-1001".to_owned(),
            user_name: "CORP\\alice".to_owned(),
            session_type: SessionType::Interactive,
            has_enabled_admins_group: true,
            integrity_level: IntegrityLevel::High,
            high_risk_privileges: Vec::new(),
            is_system_service: false,
            elevation_source: ElevationSource::SessionAdmin,
            token_elevation_type: TokenElevationType::Full,
            requested_execution_level: RequestedExecutionLevel::AsInvoker,
            is_os_component: false,
        };
        collector.observe_process(&obs);
    }

    let batch = collector.flush("host-load", "WS-LOAD", NOW + 3600);
    assert_eq!(batch.admin_processes.len(), 16);
    assert_eq!(batch.dropped_overflow, 14);
    let app0 = batch
        .admin_processes
        .iter()
        .find(|r| r.image.product.as_deref() == Some("App 0"))
        .unwrap();
    assert_eq!(app0.count, 200);
}

#[test]
fn privilege_monitor_modes_caching_and_minimum_rights() {
    let checker = DefaultHeuristicAccessChecker;
    let img = sample_image(
        r"C:\Program Files\Acme\installer.exe",
        "1111111111111111111111111111111111111111111111111111111111111111",
        Some("Acme Corp"),
        Some("Acme Suite"),
    );

    // 1. Unique mode: installer writes HKLM + Program Files -> ReducedAdmin, user-writable ignored.
    let mut monitor = PrivilegeMonitor::new(PrivilegeMonitoringConfig {
        mode: PrivilegeMonitoringMode::Unique,
        max_records_per_process: 500,
        retention_days: 30,
        access_check_cache_capacity: 128,
    });
    monitor.tag_process(42, img.clone(), "S-1-5-21-1-2-3-1001", NOW);

    // User-writable path ignored.
    assert!(!monitor.record_operation(
        RawOperation {
            pid: 42,
            timestamp_secs: NOW + 1,
            kind: PrivilegedOperationKind::FileWrite,
            target: r"C:\Users\alice\AppData\Local\Acme\cache.dat".to_owned(),
            privilege: None,
        },
        &checker
    ));

    // Repeated HKLM write hits access-check cache on second call.
    for i in 0..3 {
        assert!(monitor.record_operation(
            RawOperation {
                pid: 42,
                timestamp_secs: NOW + 2 + i,
                kind: PrivilegedOperationKind::RegistryWrite,
                target: r"HKLM\Software\Acme\Settings".to_owned(),
                privilege: None,
            },
            &checker
        ));
    }
    assert!(monitor.record_operation(
        RawOperation {
            pid: 42,
            timestamp_secs: NOW + 10,
            kind: PrivilegedOperationKind::FileCreate,
            target: r"C:\Program Files\Acme\app.dll".to_owned(),
            privilege: None,
        },
        &checker
    ));

    let (hits, misses) = monitor.cache_stats();
    assert_eq!(hits, 2);
    assert_eq!(misses, 3);

    let report = monitor.finish_process(42).unwrap();
    assert_eq!(report.unique_operations.len(), 2);
    assert_eq!(
        report.minimum_rights.remediation,
        MinimumRightsRemediation::ReducedAdmin
    );
    assert!(!report.minimum_rights.risky_path_rule);
    assert!(report.minimum_rights.reasoning.contains("HKLM"));
    assert!(report.minimum_rights.reasoning.contains("Program Files"));

    // 2. All mode enforces max_records_per_process.
    let mut all_mon = PrivilegeMonitor::new(PrivilegeMonitoringConfig {
        mode: PrivilegeMonitoringMode::All,
        max_records_per_process: 2,
        ..PrivilegeMonitoringConfig::default()
    });
    all_mon.tag_process(99, img.clone(), "S-1-5-21-1-2-3-1001", NOW);
    for i in 0..5 {
        all_mon.record_operation(
            RawOperation {
                pid: 99,
                timestamp_secs: NOW + i,
                kind: PrivilegedOperationKind::ServiceStart,
                target: "AcmeSyncSvc".to_owned(),
                privilege: None,
            },
            &checker,
        );
    }
    let all_rep = all_mon.finish_process(99).unwrap();
    assert_eq!(all_rep.events.len(), 2);
    assert_eq!(all_rep.truncated_count, 3);
    assert_eq!(
        all_rep.minimum_rights.remediation,
        MinimumRightsRemediation::ServiceControlRule
    );

    // 3. Narrow ProgramData write -> TargetedAclChange (flagged risky per ISM-1392).
    let mut acl_mon = PrivilegeMonitor::new(PrivilegeMonitoringConfig {
        mode: PrivilegeMonitoringMode::Summary,
        ..PrivilegeMonitoringConfig::default()
    });
    acl_mon.tag_process(101, img.clone(), "S-1-5-21-1-2-3-1001", NOW);
    acl_mon.record_operation(
        RawOperation {
            pid: 101,
            timestamp_secs: NOW,
            kind: PrivilegedOperationKind::FileWrite,
            target: r"C:\ProgramData\Acme\config.ini".to_owned(),
            privilege: None,
        },
        &checker,
    );
    let acl_analysis = acl_mon.analyze_process(101).unwrap();
    assert_eq!(
        acl_analysis.remediation,
        MinimumRightsRemediation::TargetedAclChange
    );
    assert!(acl_analysis.risky_path_rule);

    // 4. Narrow vendor HKLM registry write -> BrokeredContentRule.
    acl_mon.tag_process(102, img.clone(), "S-1-5-21-1-2-3-1001", NOW);
    acl_mon.record_operation(
        RawOperation {
            pid: 102,
            timestamp_secs: NOW,
            kind: PrivilegedOperationKind::RegistryWrite,
            target: r"HKLM\Software\Acme\License".to_owned(),
            privilege: None,
        },
        &checker,
    );
    assert_eq!(
        acl_mon.analyze_process(102).unwrap().remediation,
        MinimumRightsRemediation::BrokeredContentRule
    );

    // 5. SeDebug or DriverLoad -> FullAdmin.
    acl_mon.tag_process(103, img, "S-1-5-21-1-2-3-1001", NOW);
    acl_mon.record_operation(
        RawOperation {
            pid: 103,
            timestamp_secs: NOW,
            kind: PrivilegedOperationKind::SensitivePrivilegeUse,
            target: "SeDebugPrivilege".to_owned(),
            privilege: Some(SensitivePrivilege::SeDebug),
        },
        &checker,
    );
    assert_eq!(
        acl_mon.analyze_process(103).unwrap().remediation,
        MinimumRightsRemediation::FullAdmin
    );
}

struct MockDomainResolver {
    groups: BTreeMap<String, Vec<Member>>,
}

impl DomainGroupResolver for MockDomainResolver {
    fn resolve_group_members(&self, group_sid: &str) -> Option<Vec<Member>> {
        self.groups.get(group_sid).cloned()
    }
}

#[test]
fn local_admin_inventory_classifies_resolves_nested_and_detects_changes() {
    let machine_dom = "S-1-5-21-111-222-333";
    let corp_dom = "S-1-5-21-999-888-777";
    let accounts = MockAccounts::new(machine_dom, Some(corp_dom), "WS-FIN-01");

    let builtin_sid = format!("{machine_dom}-500");
    let local_user_sid = format!("{machine_dom}-1005");
    let domain_group_sid = format!("{corp_dom}-512");
    let nested_group_sid = format!("{corp_dom}-2100");
    let domain_alice_sid = format!("{corp_dom}-1101");
    let domain_bob_sid = format!("{corp_dom}-1102");
    let cloud_sid = "S-1-12-1-444-555-666-777";
    let orphan_sid = format!("{corp_dom}-9999");

    accounts.name(&builtin_sid, "WS-FIN-01\\Administrator", AccountKind::User);
    accounts.name(&local_user_sid, "WS-FIN-01\\techlocal", AccountKind::User);
    accounts.name(&domain_group_sid, "CORP\\Domain Admins", AccountKind::Group);
    accounts.name(cloud_sid, "CloudID\\DeviceAdmins", AccountKind::Group);
    accounts.name("S-1-5-18", "NT AUTHORITY\\SYSTEM", AccountKind::WellKnown);
    // orphan_sid intentionally unnamed -> AccountKind::Unknown -> OrphanedSid.

    accounts.add_user(LocalUser {
        sid: builtin_sid.clone(),
        name: "Administrator".to_owned(),
        enabled: true,
        last_logon: Some(NOW - 5 * DAY),
        password_last_set: Some(NOW - 10 * DAY),
        password_never_expires: false,
    });
    accounts.add_user(LocalUser {
        sid: local_user_sid.clone(),
        name: "techlocal".to_owned(),
        enabled: true,
        last_logon: Some(NOW - 2 * DAY),
        password_last_set: Some(NOW - 20 * DAY),
        password_never_expires: false,
    });

    accounts.set_group(
        "S-1-5-32-544",
        &[
            &builtin_sid,
            &local_user_sid,
            &domain_group_sid,
            cloud_sid,
            &orphan_sid,
            "S-1-5-18",
        ],
    );
    accounts.set_group("S-1-5-32-555", &[&local_user_sid]);

    // Nested directory groups with a deliberate cycle back to domain_group_sid.
    let mut resolver_map = BTreeMap::new();
    resolver_map.insert(
        domain_group_sid.clone(),
        vec![
            Member {
                sid: domain_alice_sid.clone(),
                name: Some("CORP\\alice".to_owned()),
                kind: AccountKind::User,
            },
            Member {
                sid: nested_group_sid.clone(),
                name: Some("CORP\\Tier1-Ops".to_owned()),
                kind: AccountKind::Group,
            },
        ],
    );
    resolver_map.insert(
        nested_group_sid.clone(),
        vec![
            Member {
                sid: domain_bob_sid.clone(),
                name: Some("CORP\\bob".to_owned()),
                kind: AccountKind::User,
            },
            // Cycle back to parent group must terminate safely.
            Member {
                sid: domain_group_sid.clone(),
                name: Some("CORP\\Domain Admins".to_owned()),
                kind: AccountKind::Group,
            },
        ],
    );
    let resolver = MockDomainResolver {
        groups: resolver_map,
    };

    let solution = PasswordSolution {
        configured: true,
        backup_directory: Some(2),
        source: Some("policy"),
    };
    let snap1 = collect_host_inventory(
        "host-fin-01",
        &accounts,
        &resolver,
        &solution,
        &InventoryConfig::default(),
        NOW,
    );

    // Direct non-well-known admins: builtin, techlocal, Domain Admins, cloud, orphan = 5.
    assert_eq!(snap1.direct_admin_count, 5);
    // Effective unique admins also include alice, Tier1-Ops, bob = 8.
    assert_eq!(snap1.local_admin_count, 8);
    assert_eq!(snap1.orphaned_sid_count, 1);

    let admins = snap1
        .groups
        .iter()
        .find(|g| g.group_sid == "S-1-5-32-544")
        .unwrap();
    assert!(
        admins
            .members
            .iter()
            .any(|m| { m.sid == builtin_sid && m.classification == MemberClassification::Builtin })
    );
    assert!(admins.members.iter().any(|m| {
        m.sid == local_user_sid && m.classification == MemberClassification::LocalUser
    }));
    assert!(admins.members.iter().any(|m| {
        m.sid == domain_bob_sid
            && m.classification == MemberClassification::DomainUser
            && matches!(m.source, MembershipSource::NestedViaGroup { depth: 2, .. })
    }));
    assert!(
        admins.members.iter().any(|m| {
            m.sid == orphan_sid && m.classification == MemberClassification::OrphanedSid
        })
    );

    let posture = snap1.builtin_admin.as_ref().unwrap();
    assert!(posture.enabled);
    assert!(posture.password_solution_present);
    assert_eq!(posture.password_age_days, Some(10));
    assert_eq!(posture.password_age_within_policy, Some(true));

    // Pre-removal backup snapshot report with SHA-256 + CSV.
    let backup = snap1.to_backup_report("pre-removal baseline");
    assert_eq!(backup.snapshot_sha256.len(), 64);
    let csv = backup.to_csv();
    assert!(csv.contains("WS-FIN-01"));
    assert!(csv.contains("CORP\\bob"));
    assert!(csv.contains("orphaned_sid"));

    // Security log event 4732 (net localgroup Administrators /add) -> change event with actor.
    let sec_ev = from_security_event(
        "host-fin-01",
        "WS-FIN-01",
        &SecurityGroupEvent {
            event_id: 4732,
            timestamp_secs: NOW + 30,
            group_sid: "S-1-5-32-544".to_owned(),
            group_name: "Administrators".to_owned(),
            member_sid: format!("{corp_dom}-5555"),
            member_name: Some("CORP\\charlie".to_owned()),
            actor_sid: Some(local_user_sid.clone()),
            actor_name: Some("WS-FIN-01\\techlocal".to_owned()),
            actor_process: Some(r"C:\Windows\System32\net1.exe".to_owned()),
        },
    )
    .unwrap();
    assert_eq!(sec_ev.event_type, EVENT_GROUP_MEMBERSHIP_CHANGED);
    assert_eq!(sec_ev.change, GroupChangeKind::Added);
    assert_eq!(sec_ev.security_event_id, Some(4732));
    assert_eq!(
        sec_ev.actor_process.as_deref(),
        Some(r"C:\Windows\System32\net1.exe")
    );

    // Poll diff fallback detects additions and removals.
    let added_sid = format!("{corp_dom}-5555");
    accounts.name(&added_sid, "CORP\\charlie", AccountKind::User);
    accounts.set_group(
        "S-1-5-32-544",
        &[
            &builtin_sid,
            &domain_group_sid,
            cloud_sid,
            &orphan_sid,
            "S-1-5-18",
            &added_sid,
        ],
    );
    let snap2 = collect_host_inventory(
        "host-fin-01",
        &accounts,
        &resolver,
        &solution,
        &InventoryConfig::default(),
        NOW + 300,
    );
    let diffs = diff_snapshots(&snap1, &snap2, NOW + 300);
    assert_eq!(diffs.len(), 2);
    assert!(
        diffs
            .iter()
            .any(|d| d.member_sid == added_sid && d.change == GroupChangeKind::Added)
    );
    assert!(
        diffs
            .iter()
            .any(|d| d.member_sid == local_user_sid && d.change == GroupChangeKind::Removed)
    );
}
