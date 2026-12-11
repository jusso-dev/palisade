use std::sync::{Arc, Mutex};

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::brokered_access::{
    ContentDecision, ContentOperation, ContentPathEntry, ContentPolicy, ContentRuleAction,
    ContentVerdict, ControllingProcess, FileAccessRequest, FileAccessRule, ProcessMatcher,
    PromptConfig, RegistryAccessRequest, RegistryAccessRule, RegistryContentOperation,
    ServiceBinaryInfo, ServiceConfigField, ServiceControlAction, ServiceControlPolicy,
    ServiceControlRule, ServiceControlVerdict, ServiceDecisionReason, ServiceDeliveryMode,
    ServiceRuleAction, ServiceRuleScope, SupportToken, events,
};
use palisade_policy::containment_access::env::{DeviceType, Environment, NoResolve};
use palisade_proto::events::Outcome;

use super::*;

#[derive(Clone, Debug)]
struct FakeClock {
    secs: Arc<Mutex<i64>>,
}

impl FakeClock {
    fn new(secs: i64) -> Self {
        Self {
            secs: Arc::new(Mutex::new(secs)),
        }
    }

    fn advance(&self, delta: i64) {
        let mut g = self
            .secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *g += delta;
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> UtcTime {
        let s = *self
            .secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        UtcTime(s * 1_000_000)
    }

    fn monotonic(&self) -> MonotonicTime {
        let s = *self
            .secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        MonotonicTime(u64::try_from(s.max(0)).unwrap_or(0) * 1_000_000)
    }
}

struct FixedPrompt(PromptDecision);

impl PromptHandler for FixedPrompt {
    fn prompt(&self, _subject: &str, _prompt: &PromptConfig) -> PromptDecision {
        self.0.clone()
    }
}

fn setup_scm() -> Arc<MockScmBackend> {
    let scm = Arc::new(MockScmBackend::default());
    scm.register_service(ScmServiceInfo {
        service_name: "Spooler".to_owned(),
        display_name: "Print Spooler".to_owned(),
        binary: Some(ServiceBinaryInfo {
            image_path: r"C:\Windows\System32\spoolsv.exe".to_owned(),
            sha256: None,
            publisher: Some("OS Vendor".to_owned()),
            product: Some("Print Spooler".to_owned()),
            signed: true,
        }),
        dacl: "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)".to_owned(),
    });
    scm.register_service(ScmServiceInfo {
        service_name: "PalisadeAgent".to_owned(),
        display_name: "Palisade Endpoint Agent".to_owned(),
        binary: None,
        dacl: "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)".to_owned(),
    });
    scm
}

fn spooler_rule(
    outcome: ServiceRuleAction,
    delivery_mode: ServiceDeliveryMode,
) -> ServiceControlRule {
    ServiceControlRule {
        id: "spooler-rule".to_owned(),
        service_name: Some("Spooler".to_owned()),
        display_name: None,
        binary: None,
        actions: vec![
            ServiceControlAction::Start,
            ServiceControlAction::Stop,
            ServiceControlAction::Restart,
            ServiceControlAction::ConfigureStartup,
            ServiceControlAction::ConfigureAll,
        ],
        outcome,
        delivery_mode,
        scope: ServiceRuleScope::StandardUsers,
        allowed_config_fields: vec![
            ServiceConfigField::StartType,
            ServiceConfigField::Description,
        ],
        dacl_ttl_seconds: Some(60),
        prompt: Some(PromptConfig {
            message: "Reason for service change?".to_owned(),
            require_reason: true,
            allow_run_as_authoriser: true,
        }),
        users: Vec::new(),
    }
}

fn notepad_process(pid: u32, create_time: u64) -> ControllingProcess {
    ControllingProcess {
        pid,
        create_time,
        image_path: r"C:\Windows\System32\notepad.exe".to_owned(),
        publisher: Some("OS Vendor".to_owned()),
        product: Some("Text Editor".to_owned()),
        sha256: None,
        signed: true,
    }
}

fn notepad_matcher() -> ProcessMatcher {
    ProcessMatcher {
        publisher: Some("OS Vendor".to_owned()),
        product: Some("Text Editor".to_owned()),
        path_pattern: Some(r"%SYSTEMROOT%\System32\notepad.exe".to_owned()),
        sha256: None,
        require_signed: true,
        match_any_parent_in_tree: false,
    }
}

// ---------------------------------------------------------------------------
// Service broker tests
// ---------------------------------------------------------------------------

#[test]
fn standard_user_restarts_spooler_brokered_and_admin_stop_of_protected_fails() {
    let scm = setup_scm();
    let sink = Arc::new(MemoryEventSink::default());
    let clock = FakeClock::new(1_700_000_000);
    let policy = ServiceControlPolicy {
        rules: vec![spooler_rule(
            ServiceRuleAction::AllowBrokered,
            ServiceDeliveryMode::Brokered,
        )],
        protected_services: vec!["CorpVault".to_owned()],
    };

    let mut broker = ServiceBroker::new(
        policy,
        scm.clone(),
        sink.clone(),
        None,
        clock,
        DaclRollbackJournal::in_memory(),
    );

    // 1. Standard user restarts Print Spooler under allow_brokered rule.
    let res = broker.execute(
        &BrokeredServiceRequest {
            service_name: "Spooler".to_owned(),
            action: ServiceControlAction::Restart,
            config_changes: Vec::new(),
            raw_config_fields: Vec::new(),
            caller_is_admin: false,
            user_name: Some(r"CORP\alice".to_owned()),
            user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
        },
        &[],
    );
    assert!(matches!(res, ServiceBrokerResult::Executed { .. }));
    assert_eq!(scm.performed_actions().len(), 1);
    assert_eq!(scm.performed_actions()[0].0, "Spooler");
    assert_eq!(scm.performed_actions()[0].1, ServiceControlAction::Restart);
    assert!(scm.dacl_history().is_empty()); // Brokered mode makes NO ACL change.

    // 2. Native `sc stop PalisadeAgent` by a local admin fails with a Palisade event!
    let native = broker
        .intercept_native_command(
            "sc.exe stop PalisadeAgent",
            true,
            Some(r"CORP\localadmin"),
            Some("S-1-5-21-1-2-3-500"),
            &[],
        )
        .unwrap();
    assert_eq!(native.verdict, ServiceControlVerdict::Block);
    assert_eq!(native.reason, ServiceDecisionReason::SelfProtected);
    assert!(native.enforced_for_admins);

    // 3. Native `sc config Spooler binPath= evil.exe` is blocked by hard-coded binPath ban.
    let binpath_native = broker
        .intercept_native_command(
            r"sc config Spooler binPath= C:\Temp\evil.exe",
            false,
            Some(r"CORP\alice"),
            Some("S-1-5-21-1-2-3-1001"),
            &[],
        )
        .unwrap();
    assert_eq!(binpath_native.verdict, ServiceControlVerdict::Block);
    assert_eq!(
        binpath_native.reason,
        ServiceDecisionReason::BinPathForbidden
    );

    // 4. Support token allows stopping PalisadeAgent.
    let tok = SupportToken {
        token_id: "sup-123".to_owned(),
        service_pattern: "PalisadeAgent".to_owned(),
        expires_at: 1_700_000_500,
        verified: true,
    };
    let stop_with_tok = broker.execute(
        &BrokeredServiceRequest {
            service_name: "PalisadeAgent".to_owned(),
            action: ServiceControlAction::Stop,
            config_changes: Vec::new(),
            raw_config_fields: Vec::new(),
            caller_is_admin: true,
            user_name: Some(r"CORP\localadmin".to_owned()),
            user_sid: Some("S-1-5-21-1-2-3-500".to_owned()),
        },
        &[tok],
    );
    assert!(matches!(
        stop_with_tok,
        ServiceBrokerResult::Executed { .. }
    ));

    let evts = sink.events();
    assert_eq!(evts[0].event_type, events::SERVICE_CONTROL_ALLOWED);
    assert_eq!(evts[0].field("delivery_mode"), Some("brokered"));
    assert_eq!(evts[1].event_type, events::SERVICE_CONTROL_BLOCKED);
    assert_eq!(evts[1].field("service_name"), Some("PalisadeAgent"));
    assert_eq!(evts[2].event_type, events::SERVICE_CONTROL_BLOCKED);
    assert_eq!(evts[2].field("reason"), Some("bin_path_forbidden"));
    assert_eq!(evts[3].event_type, events::SERVICE_CONTROL_ALLOWED);
    assert_eq!(evts[3].field("support_token_id"), Some("sup-123"));
}

#[test]
fn service_dacl_mode_reverts_on_expiry_and_after_agent_restart() {
    let temp_dir =
        std::env::temp_dir().join(format!("palisade-dacl-journal-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let journal_path = temp_dir.join("dacl-rollback.jsonl");

    let scm = setup_scm();
    let original_dacl = scm.get_service_dacl("Spooler").unwrap();
    let sink = Arc::new(MemoryEventSink::default());
    let clock = FakeClock::new(1_700_000_000);
    let policy = ServiceControlPolicy {
        rules: vec![spooler_rule(
            ServiceRuleAction::AllowBrokered,
            ServiceDeliveryMode::Dacl,
        )],
        protected_services: Vec::new(),
    };

    // Part 1: Grant temporary DACL and revert upon expiry.
    {
        let journal = DaclRollbackJournal::open(&journal_path).unwrap();
        let mut broker = ServiceBroker::new(
            policy.clone(),
            scm.clone(),
            sink.clone(),
            None,
            clock.clone(),
            journal,
        );
        let res = broker.execute(
            &BrokeredServiceRequest {
                service_name: "Spooler".to_owned(),
                action: ServiceControlAction::Restart,
                config_changes: Vec::new(),
                raw_config_fields: Vec::new(),
                caller_is_admin: false,
                user_name: Some(r"CORP\alice".to_owned()),
                user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
            },
            &[],
        );
        assert!(matches!(res, ServiceBrokerResult::DaclGranted { .. }));
        let temp_dacl = scm.get_service_dacl("Spooler").unwrap();
        assert!(temp_dacl.contains("(A;;RPWP;;;S-1-5-21-1-2-3-1001)"));
        assert_eq!(broker.journal().active_grants().len(), 1);

        // Before expiry: nothing reverted.
        clock.advance(30);
        assert!(broker.reconcile_expired().is_empty());

        // After expiry (60s TTL): DACL reverted to original.
        clock.advance(35);
        let outcomes = broker.reconcile_expired();
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].result.is_ok());
        assert_eq!(scm.get_service_dacl("Spooler").unwrap(), original_dacl);
        assert!(broker.journal().active_grants().is_empty());
    }

    // Part 2: Grant temporary DACL, simulate agent crash/restart, and verify startup recovery reverts it!
    {
        let journal = DaclRollbackJournal::open(&journal_path).unwrap();
        let mut broker = ServiceBroker::new(
            policy.clone(),
            scm.clone(),
            sink.clone(),
            None,
            clock.clone(),
            journal,
        );
        let res = broker.execute(
            &BrokeredServiceRequest {
                service_name: "Spooler".to_owned(),
                action: ServiceControlAction::Start,
                config_changes: Vec::new(),
                raw_config_fields: Vec::new(),
                caller_is_admin: false,
                user_name: Some(r"CORP\bob".to_owned()),
                user_sid: Some("S-1-5-21-1-2-3-1002".to_owned()),
            },
            &[],
        );
        assert!(matches!(res, ServiceBrokerResult::DaclGranted { .. }));
        assert_ne!(scm.get_service_dacl("Spooler").unwrap(), original_dacl);
        // Drop broker WITHOUT calling shutdown_revert to simulate abrupt crash/restart.
    }

    // New agent instance opens the persisted journal and runs startup recovery.
    {
        let reopened = DaclRollbackJournal::open(&journal_path).unwrap();
        assert_eq!(reopened.active_grants().len(), 1);
        let mut restarted_broker =
            ServiceBroker::new(policy, scm.clone(), sink, None, clock, reopened);
        let recovered = restarted_broker.recover_on_startup();
        assert_eq!(recovered.len(), 1);
        assert!(recovered[0].result.is_ok());
        assert_eq!(scm.get_service_dacl("Spooler").unwrap(), original_dacl);
        assert!(restarted_broker.journal().active_grants().is_empty());
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn service_prompt_cancelled_and_run_as_authoriser_and_passive_and_config() {
    let scm = setup_scm();
    let sink = Arc::new(MemoryEventSink::default());
    let clock = FakeClock::new(1_700_000_000);
    let policy = ServiceControlPolicy {
        rules: vec![spooler_rule(
            ServiceRuleAction::Prompt,
            ServiceDeliveryMode::Brokered,
        )],
        protected_services: Vec::new(),
    };

    // Cancelled prompt emits service.control.cancelled.
    let mut broker_cancel = ServiceBroker::new(
        policy.clone(),
        scm.clone(),
        sink.clone(),
        Some(Arc::new(FixedPrompt(PromptDecision::Cancelled))),
        clock.clone(),
        DaclRollbackJournal::in_memory(),
    );
    let req = BrokeredServiceRequest {
        service_name: "Spooler".to_owned(),
        action: ServiceControlAction::ConfigureStartup,
        config_changes: vec![ServiceConfigChange::StartType(ServiceStartType::Manual)],
        raw_config_fields: Vec::new(),
        caller_is_admin: false,
        user_name: Some(r"CORP\alice".to_owned()),
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
    };
    assert!(matches!(
        broker_cancel.execute(&req, &[]),
        ServiceBrokerResult::Cancelled { .. }
    ));

    // RunAsAuthoriser executes and emits service.control.run_as_authoriser.
    let mut broker_auth = ServiceBroker::new(
        policy,
        scm.clone(),
        sink.clone(),
        Some(Arc::new(FixedPrompt(PromptDecision::RunAsAuthoriser {
            authoriser: r"CORP\helpdesk".to_owned(),
            reason: Some("CHG-42".to_owned()),
        }))),
        clock.clone(),
        DaclRollbackJournal::in_memory(),
    );
    let res = broker_auth.execute(&req, &[]);
    assert!(matches!(
        res,
        ServiceBrokerResult::Executed {
            authoriser: Some(_),
            ..
        }
    ));

    // Passive rule audits without calling SCM.
    let passive_policy = ServiceControlPolicy {
        rules: vec![spooler_rule(
            ServiceRuleAction::Passive,
            ServiceDeliveryMode::Brokered,
        )],
        protected_services: Vec::new(),
    };
    let mut broker_passive = ServiceBroker::new(
        passive_policy,
        scm,
        sink.clone(),
        None,
        clock,
        DaclRollbackJournal::in_memory(),
    );
    assert!(matches!(
        broker_passive.execute(&req, &[]),
        ServiceBrokerResult::Passive { .. }
    ));

    let evts = sink.events();
    assert_eq!(evts[0].event_type, events::SERVICE_CONTROL_CANCELLED);
    assert_eq!(evts[0].outcome, Outcome::Cancelled);
    assert_eq!(
        evts[1].event_type,
        events::SERVICE_CONTROL_RUN_AS_AUTHORISER
    );
    assert_eq!(evts[1].field("authoriser"), Some(r"CORP\helpdesk"));
    assert_eq!(evts[2].event_type, events::SERVICE_CONTROL_ALLOWED);
    assert_eq!(evts[2].outcome, Outcome::Audited);
}

// ---------------------------------------------------------------------------
// Content broker tests
// ---------------------------------------------------------------------------

#[test]
fn notepad_saves_hosts_with_before_after_hashes_while_other_editor_and_exe_refused() {
    let env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    let backend = Arc::new(MockHandleBrokerBackend::default());
    let sink = Arc::new(MemoryEventSink::default());
    let clock = FakeClock::new(1_700_000_000);

    let hosts_path = r"C:\Windows\System32\drivers\etc\hosts";
    let before_bytes = b"127.0.0.1 localhost\n".to_vec();
    let after_bytes = b"127.0.0.1 localhost\n10.0.0.5 app.internal\n".to_vec();
    backend.write_file(hosts_path, before_bytes.clone());
    backend.register_process(5001, 999_001);
    backend.register_process(5002, 999_002);

    let policy = ContentPolicy {
        file_rules: vec![FileAccessRule {
            id: "hosts-editor".to_owned(),
            paths: vec![
                ContentPathEntry::file(r"%SYSTEMROOT%\System32\drivers\etc\hosts"),
                ContentPathEntry::folder(r"%SYSTEMROOT%\System32"),
            ],
            drive_types: vec![DeviceType::Fixed],
            operations: vec![
                ContentOperation::Read,
                ContentOperation::Write,
                ContentOperation::Create,
            ],
            controlling_process: notepad_matcher(),
            action: ContentRuleAction::ElevateAccess,
            allow_library_content: false,
            library_content_justification: None,
            strict_expiry: true,
            grant_ttl_seconds: Some(60),
            prompt: Some(PromptConfig {
                message: "Reason for editing hosts?".to_owned(),
                require_reason: true,
                allow_run_as_authoriser: false,
            }),
            max_hash_bytes: None,
        }],
        ..Default::default()
    };

    let mut broker = ContentBroker::new(
        policy,
        env,
        Box::new(NoResolve),
        backend.clone(),
        sink.clone(),
        Some(Arc::new(FixedPrompt(PromptDecision::Approved {
            reason: Some("Add staging host entry".to_owned()),
        }))),
        clock,
    );

    // 1. Notepad requests write access to hosts -> handle duplicated with minimal mask!
    let res = broker.request_file_access(&FileAccessRequest {
        path: hosts_path.to_owned(),
        destination_path: None,
        operation: ContentOperation::Write,
        process: notepad_process(5001, 999_001),
        ancestors: Vec::new(),
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
    });
    let grant_id = match res {
        ContentBrokerResult::Elevated {
            grant_id,
            handle: Some(h),
            before_hash,
            ..
        } => {
            assert_eq!(h.target_pid, 5001);
            assert_eq!(h.target_create_time, 999_001);
            assert_eq!(
                h.access_mask,
                HandleAccessMask::for_operation(ContentOperation::Write)
            );
            assert_eq!(
                before_hash,
                FileHashSample::Hashed {
                    sha256: sha256_hex(&before_bytes),
                    size_bytes: u64::try_from(before_bytes.len()).unwrap(),
                }
            );
            grant_id
        }
        other => panic!("expected Elevated, got {other:?}"),
    };

    // Simulate Notepad writing the updated hosts content, then completing the grant.
    backend.write_file(hosts_path, after_bytes.clone());
    let audit = broker.complete_grant(&grant_id).unwrap();
    assert_eq!(
        audit.before_hash,
        FileHashSample::Hashed {
            sha256: sha256_hex(&before_bytes),
            size_bytes: u64::try_from(before_bytes.len()).unwrap(),
        }
    );
    assert_eq!(
        audit.after_hash,
        FileHashSample::Hashed {
            sha256: sha256_hex(&after_bytes),
            size_bytes: u64::try_from(after_bytes.len()).unwrap(),
        }
    );

    // 2. Another editor cannot edit hosts.
    let mut other_proc = notepad_process(5002, 999_002);
    other_proc.image_path = r"C:\Tools\other.exe".to_owned();
    other_proc.product = Some("Other Editor".to_owned());
    let other_res = broker.request_file_access(&FileAccessRequest {
        path: hosts_path.to_owned(),
        destination_path: None,
        operation: ContentOperation::Write,
        process: other_proc,
        ancestors: Vec::new(),
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
    });
    assert!(matches!(other_res, ContentBrokerResult::NoMatch { .. }));

    // 3. Writing evil.exe into System32 through the same rule is refused!
    let exe_res = broker.request_file_access(&FileAccessRequest {
        path: r"C:\Windows\System32\evil.exe".to_owned(),
        destination_path: None,
        operation: ContentOperation::Create,
        process: notepad_process(5001, 999_001),
        ancestors: Vec::new(),
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
    });
    assert!(matches!(
        exe_res,
        ContentBrokerResult::Blocked {
            runtime_reason: None,
            ..
        }
    ));

    let evts = sink.events();
    assert_eq!(evts[0].event_type, events::CONTENT_ELEVATED);
    assert_eq!(
        evts[0].field("before_sha256"),
        Some(sha256_hex(&before_bytes).as_str())
    );
    assert_eq!(evts[1].event_type, events::CONTENT_ELEVATED);
    assert_eq!(evts[1].field("phase"), Some("completed"));
    assert_eq!(
        evts[1].field("before_sha256"),
        Some(sha256_hex(&before_bytes).as_str())
    );
    assert_eq!(
        evts[1].field("after_sha256"),
        Some(sha256_hex(&after_bytes).as_str())
    );
    assert_eq!(evts[2].event_type, events::CONTENT_BLOCKED);
    assert_eq!(evts[2].field("reason"), Some("executable_content_refused"));
}

#[test]
fn content_pid_reuse_refused_and_strict_expiry_teardown_and_large_hash_cap() {
    let env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    let backend = Arc::new(MockHandleBrokerBackend::default());
    let sink = Arc::new(MemoryEventSink::default());
    let clock = FakeClock::new(1_700_000_000);

    // PID 7000 is now a DIFFERENT process with create_time 888_999 (reused PID!).
    backend.register_process(7000, 888_999);
    // PID 7001 is genuine with create_time 777_001.
    backend.register_process(7001, 777_001);
    backend.write_large_file_stub(r"\\srv\cfg\big.bin", 12 * 1024 * 1024);

    let policy = ContentPolicy {
        file_rules: vec![FileAccessRule {
            id: "cfg-share".to_owned(),
            paths: vec![ContentPathEntry::recursive_folder(r"\\srv\cfg")],
            drive_types: vec![DeviceType::Network],
            operations: vec![ContentOperation::Write, ContentOperation::RenameMove],
            controlling_process: notepad_matcher(),
            action: ContentRuleAction::ElevateAccess,
            allow_library_content: false,
            library_content_justification: None,
            strict_expiry: true,
            grant_ttl_seconds: Some(30),
            prompt: None,
            max_hash_bytes: None, // default 10 MB
        }],
        ..Default::default()
    };

    let mut broker = ContentBroker::new(
        policy,
        env,
        Box::new(NoResolve),
        backend.clone(),
        sink.clone(),
        None,
        clock.clone(),
    );

    // 1. PID-reuse attempt (caller claims create_time 111_000, OS has 888_999) -> BLOCKED!
    let reuse = broker.request_file_access(&FileAccessRequest {
        path: r"\\srv\cfg\big.bin".to_owned(),
        destination_path: None,
        operation: ContentOperation::Write,
        process: notepad_process(7000, 111_000),
        ancestors: Vec::new(),
        user_sid: None,
    });
    assert!(matches!(
        reuse,
        ContentBrokerResult::Blocked {
            runtime_reason: Some("pid_reuse_detected"),
            ..
        }
    ));
    assert!(backend.duplicated_handles().is_empty());

    // 2. Genuine process writes >10 MB file -> hash skipped cleanly without error, handle duplicated.
    let ok = broker.request_file_access(&FileAccessRequest {
        path: r"\\srv\cfg\big.bin".to_owned(),
        destination_path: None,
        operation: ContentOperation::Write,
        process: notepad_process(7001, 777_001),
        ancestors: Vec::new(),
        user_sid: None,
    });
    assert!(matches!(
        ok,
        ContentBrokerResult::Elevated {
            before_hash: FileHashSample::SkippedTooLarge { size_bytes },
            ..
        } if size_bytes == 12 * 1024 * 1024
    ));
    assert_eq!(broker.active_grant_count(), 1);

    // 3. Advance past 30s TTL -> strict_expiry terminates PID 7001 (verified by create_time!).
    clock.advance(35);
    let enforced = broker.enforce_expirations();
    assert_eq!(enforced.len(), 1);
    assert!(enforced[0].terminated);
    assert_eq!(backend.terminated_processes(), vec![(7001, 777_001)]);
    assert_eq!(broker.active_grant_count(), 0);

    let evts = sink.events();
    assert_eq!(evts[0].event_type, events::CONTENT_BLOCKED);
    assert_eq!(evts[0].field("reason"), Some("pid_reuse_detected"));
    assert_eq!(evts[1].event_type, events::CONTENT_ELEVATED);
    assert_eq!(
        evts[1].field("before_hash_skipped"),
        Some("exceeds_limit:12582912")
    );
}

#[test]
fn content_rename_move_prompt_cancel_and_registry_access() {
    let env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    let backend = Arc::new(MockHandleBrokerBackend::default());
    let sink = Arc::new(MemoryEventSink::default());
    let clock = FakeClock::new(1_700_000_000);

    backend.register_process(8001, 555_001);
    backend.write_file(r"\\srv\in\doc.cfg", b"hello".to_vec());

    let policy = ContentPolicy {
        file_rules: vec![
            FileAccessRule {
                id: "in-dir".to_owned(),
                paths: vec![ContentPathEntry::recursive_folder(r"\\srv\in")],
                drive_types: Vec::new(),
                operations: vec![ContentOperation::RenameMove],
                controlling_process: notepad_matcher(),
                action: ContentRuleAction::ElevateAccess,
                allow_library_content: false,
                library_content_justification: None,
                strict_expiry: false,
                grant_ttl_seconds: None,
                prompt: None,
                max_hash_bytes: None,
            },
            FileAccessRule {
                id: "out-dir".to_owned(),
                paths: vec![ContentPathEntry::recursive_folder(r"\\srv\out")],
                drive_types: Vec::new(),
                operations: vec![ContentOperation::RenameMove],
                controlling_process: notepad_matcher(),
                action: ContentRuleAction::ElevateAccess,
                allow_library_content: false,
                library_content_justification: None,
                strict_expiry: false,
                grant_ttl_seconds: None,
                prompt: None,
                max_hash_bytes: None,
            },
            FileAccessRule {
                id: "prompt-file".to_owned(),
                paths: vec![ContentPathEntry::file(r"\\srv\prompt\a.cfg")],
                drive_types: Vec::new(),
                operations: vec![ContentOperation::Write],
                controlling_process: notepad_matcher(),
                action: ContentRuleAction::ElevateAccess,
                allow_library_content: false,
                library_content_justification: None,
                strict_expiry: false,
                grant_ttl_seconds: None,
                prompt: Some(PromptConfig {
                    message: "Reason?".to_owned(),
                    require_reason: true,
                    allow_run_as_authoriser: false,
                }),
                max_hash_bytes: None,
            },
        ],
        registry_rules: vec![RegistryAccessRule {
            id: "reg-write".to_owned(),
            keys: vec![r"HKLM\SOFTWARE\ExampleApp\Settings".to_owned()],
            values: vec!["Endpoint".to_owned()],
            operations: vec![RegistryContentOperation::Write],
            controlling_process: notepad_matcher(),
            action: ContentRuleAction::ElevateAccess,
            prompt: None,
        }],
        ..Default::default()
    };

    let mut broker = ContentBroker::new(
        policy,
        env,
        Box::new(NoResolve),
        backend.clone(),
        sink.clone(),
        Some(Arc::new(FixedPrompt(PromptDecision::Cancelled))),
        clock,
    );

    // 1. Move to unmatched destination -> Blocked.
    let bad_move = broker.request_file_access(&FileAccessRequest {
        path: r"\\srv\in\doc.cfg".to_owned(),
        destination_path: Some(r"\\srv\rogue\doc.cfg".to_owned()),
        operation: ContentOperation::RenameMove,
        process: notepad_process(8001, 555_001),
        ancestors: Vec::new(),
        user_sid: None,
    });
    assert!(matches!(bad_move, ContentBrokerResult::Blocked { .. }));

    // 2. Move to matched destination -> Elevated with before & after SHA-256.
    let good_move = broker.request_file_access(&FileAccessRequest {
        path: r"\\srv\in\doc.cfg".to_owned(),
        destination_path: Some(r"\\srv\out\doc.cfg".to_owned()),
        operation: ContentOperation::RenameMove,
        process: notepad_process(8001, 555_001),
        ancestors: Vec::new(),
        user_sid: None,
    });
    assert!(matches!(
        good_move,
        ContentBrokerResult::Elevated {
            after_hash: Some(FileHashSample::Hashed { .. }),
            ..
        }
    ));

    // 3. Cancelled prompt emits content.cancelled.
    let cancelled = broker.request_file_access(&FileAccessRequest {
        path: r"\\srv\prompt\a.cfg".to_owned(),
        destination_path: None,
        operation: ContentOperation::Write,
        process: notepad_process(8001, 555_001),
        ancestors: Vec::new(),
        user_sid: None,
    });
    assert!(matches!(cancelled, ContentBrokerResult::Cancelled { .. }));

    // 4. Registry access rule elevated for verified process, blocked for PID mismatch.
    let reg_ok = broker.request_registry_access(&RegistryAccessRequest {
        key: r"HKLM\SOFTWARE\ExampleApp\Settings".to_owned(),
        value_name: Some("Endpoint".to_owned()),
        operation: RegistryContentOperation::Write,
        process: notepad_process(8001, 555_001),
        ancestors: Vec::new(),
    });
    assert!(matches!(
        reg_ok,
        RegistryBrokerResult::Elevated {
            decision: ContentDecision {
                verdict: ContentVerdict::ElevateAccess,
                ..
            }
        }
    ));

    let reg_bad_pid = broker.request_registry_access(&RegistryAccessRequest {
        key: r"HKLM\SOFTWARE\ExampleApp\Settings".to_owned(),
        value_name: Some("Endpoint".to_owned()),
        operation: RegistryContentOperation::Write,
        process: notepad_process(8001, 123_456),
        ancestors: Vec::new(),
    });
    assert!(matches!(reg_bad_pid, RegistryBrokerResult::Blocked { .. }));

    let evts = sink.events();
    assert!(
        evts.iter()
            .any(|e| e.event_type == events::CONTENT_CANCELLED)
    );
    assert!(evts.iter().any(|e| e.field("registry_key").is_some()));
}
