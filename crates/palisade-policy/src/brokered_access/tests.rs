use proptest::prelude::*;

use super::*;
use crate::containment_access::env::{DeviceType, Environment, NoResolve, TableResolver};
use crate::validate::Severity;

fn valid_sha(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn editor_process() -> ControllingProcess {
    ControllingProcess {
        pid: 4242,
        create_time: 133_000_000_000,
        image_path: r"C:\Windows\System32\notepad.exe".to_owned(),
        publisher: Some("OS Vendor".to_owned()),
        product: Some("Text Editor".to_owned()),
        sha256: Some(valid_sha('a')),
        signed: true,
    }
}

fn editor_matcher() -> ProcessMatcher {
    ProcessMatcher {
        publisher: Some("OS Vendor".to_owned()),
        product: Some("Text Editor".to_owned()),
        path_pattern: Some(r"%SYSTEMROOT%\System32\notepad.exe".to_owned()),
        sha256: None,
        require_signed: true,
        match_any_parent_in_tree: false,
    }
}

fn sample_service_rule(id: &str, name: &str, outcome: ServiceRuleAction) -> ServiceControlRule {
    ServiceControlRule {
        id: id.to_owned(),
        service_name: Some(name.to_owned()),
        display_name: None,
        binary: None,
        actions: vec![
            ServiceControlAction::Start,
            ServiceControlAction::Stop,
            ServiceControlAction::Restart,
        ],
        outcome,
        delivery_mode: ServiceDeliveryMode::Brokered,
        scope: ServiceRuleScope::StandardUsers,
        allowed_config_fields: vec![ServiceConfigField::StartType],
        dacl_ttl_seconds: None,
        prompt: None,
        users: Vec::new(),
    }
}

fn sample_service_req(name: &str, action: ServiceControlAction) -> ServiceControlRequest {
    ServiceControlRequest {
        service_name: name.to_owned(),
        display_name: format!("{name} Display"),
        binary: Some(ServiceBinaryInfo {
            image_path: format!(r"C:\Windows\System32\{name}.exe"),
            sha256: Some(valid_sha('b')),
            publisher: Some("OS Vendor".to_owned()),
            product: Some("System Service".to_owned()),
            signed: true,
        }),
        action,
        requested_config_fields: Vec::new(),
        caller_is_admin: false,
        user_name: Some(r"CORP\alice".to_owned()),
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
        now: 1_700_000_000,
    }
}

// ---------------------------------------------------------------------------
// Service control tests
// ---------------------------------------------------------------------------

#[test]
fn service_enum_helpers_and_names() {
    let actions = [
        (ServiceControlAction::Start, "start", false, false),
        (ServiceControlAction::Stop, "stop", false, true),
        (ServiceControlAction::Pause, "pause", false, true),
        (ServiceControlAction::Resume, "resume", false, false),
        (ServiceControlAction::Restart, "restart", false, true),
        (
            ServiceControlAction::ConfigureStartup,
            "configure_startup",
            true,
            true,
        ),
        (
            ServiceControlAction::ConfigureAll,
            "configure_all",
            true,
            true,
        ),
    ];
    for (act, name, is_cfg, is_disrupt) in actions {
        assert_eq!(act.as_str(), name);
        assert_eq!(act.is_configure(), is_cfg);
        assert_eq!(act.is_disruptive(), is_disrupt);
    }

    assert_eq!(ServiceRuleAction::AllowBrokered.as_str(), "allow_brokered");
    assert_eq!(ServiceRuleAction::Block.as_str(), "block");
    assert_eq!(ServiceRuleAction::Prompt.as_str(), "prompt");
    assert_eq!(ServiceRuleAction::Passive.as_str(), "passive");

    assert_eq!(ServiceDeliveryMode::Brokered.as_str(), "brokered");
    assert_eq!(ServiceDeliveryMode::Dacl.as_str(), "dacl");

    assert_eq!(ServiceConfigField::StartType.as_str(), "start_type");
    assert_eq!(ServiceConfigField::DisplayName.as_str(), "display_name");
    assert_eq!(ServiceConfigField::Description.as_str(), "description");
    assert_eq!(
        ServiceConfigField::FailureActions.as_str(),
        "failure_actions"
    );
    assert_eq!(
        ServiceConfigField::DelayedAutoStart.as_str(),
        "delayed_auto_start"
    );
    assert_eq!(ServiceConfigField::Dependencies.as_str(), "dependencies");
    assert_eq!(ServiceConfigField::BinPath.as_str(), "bin_path");
    assert_eq!(events::ALL.len(), 7);
}

#[test]
fn service_allow_brokered_and_dacl_modes() {
    let mut dacl_rule =
        sample_service_rule("dacl-spool", "Spool*", ServiceRuleAction::AllowBrokered);
    dacl_rule.delivery_mode = ServiceDeliveryMode::Dacl;
    dacl_rule.dacl_ttl_seconds = Some(600);

    let policy = ServiceControlPolicy {
        rules: vec![
            sample_service_rule("broker-spool", "Spooler", ServiceRuleAction::AllowBrokered),
            dacl_rule,
        ],
        protected_services: Vec::new(),
    };

    // Exact match "Spooler" is more specific than "Spool*".
    let dec = evaluate_service_control(
        &policy,
        &sample_service_req("Spooler", ServiceControlAction::Restart),
        &[],
    );
    assert_eq!(dec.verdict, ServiceControlVerdict::AllowBrokered);
    assert_eq!(dec.delivery_mode, Some(ServiceDeliveryMode::Brokered));
    assert_eq!(dec.matched_rule_id.as_deref(), Some("broker-spool"));
    assert_eq!(dec.event_kind, events::SERVICE_CONTROL_ALLOWED);
    assert_eq!(dec.reason, ServiceDecisionReason::RuleMatched);

    // Another spool service hits the DACL rule.
    let dec2 = evaluate_service_control(
        &policy,
        &sample_service_req("SpoolWorker", ServiceControlAction::Start),
        &[],
    );
    assert_eq!(dec2.verdict, ServiceControlVerdict::AllowDacl);
    assert_eq!(dec2.delivery_mode, Some(ServiceDeliveryMode::Dacl));
    assert_eq!(dec2.dacl_ttl_seconds, Some(600));
}

#[test]
fn service_block_scope_all_users_blocks_admins() {
    let mut block_rule = sample_service_rule("block-custom", "CustomSvc", ServiceRuleAction::Block);
    block_rule.scope = ServiceRuleScope::AllUsers;

    let policy = ServiceControlPolicy {
        rules: vec![block_rule],
        protected_services: Vec::new(),
    };

    let mut admin_req = sample_service_req("CustomSvc", ServiceControlAction::Stop);
    admin_req.caller_is_admin = true;
    let dec = evaluate_service_control(&policy, &admin_req, &[]);
    assert_eq!(dec.verdict, ServiceControlVerdict::Block);
    assert!(dec.enforced_for_admins);
    assert_eq!(dec.matched_rule_id.as_deref(), Some("block-custom"));

    // StandardUsers scope does not match an admin caller.
    let std_policy = ServiceControlPolicy {
        rules: vec![sample_service_rule(
            "std-allow",
            "CustomSvc",
            ServiceRuleAction::AllowBrokered,
        )],
        protected_services: Vec::new(),
    };
    let dec_no_match = evaluate_service_control(&std_policy, &admin_req, &[]);
    assert_eq!(dec_no_match.verdict, ServiceControlVerdict::Block);
    assert_eq!(dec_no_match.reason, ServiceDecisionReason::NoRuleMatched);
}

#[test]
fn service_bin_path_change_is_hard_coded_forbidden() {
    let mut cfg_all = sample_service_rule("cfg-all", "Spooler", ServiceRuleAction::AllowBrokered);
    cfg_all.actions = vec![ServiceControlAction::ConfigureAll];
    cfg_all.allowed_config_fields = vec![
        ServiceConfigField::StartType,
        ServiceConfigField::Description,
        ServiceConfigField::BinPath, // even if misconfigured in policy!
    ];
    assert!(
        !cfg_all
            .permitted_config_fields(ServiceControlAction::ConfigureAll)
            .contains(&ServiceConfigField::BinPath)
    );
    assert_eq!(
        cfg_all.permitted_config_fields(ServiceControlAction::ConfigureStartup),
        vec![ServiceConfigField::StartType]
    );
    assert!(
        cfg_all
            .permitted_config_fields(ServiceControlAction::Start)
            .is_empty()
    );

    let policy = ServiceControlPolicy {
        rules: vec![cfg_all],
        protected_services: Vec::new(),
    };

    let mut req = sample_service_req("Spooler", ServiceControlAction::ConfigureAll);
    req.requested_config_fields = vec![ServiceConfigField::StartType, ServiceConfigField::BinPath];
    let token = SupportToken {
        token_id: "tok-1".to_owned(),
        service_pattern: "*".to_owned(),
        expires_at: 2_000_000_000,
        verified: true,
    };
    // Refused even with a verified wildcard support token!
    let dec = evaluate_service_control(&policy, &req, &[token]);
    assert_eq!(dec.verdict, ServiceControlVerdict::Block);
    assert_eq!(dec.reason, ServiceDecisionReason::BinPathForbidden);
    assert_eq!(dec.event_kind, events::SERVICE_CONTROL_BLOCKED);
    assert!(dec.enforced_for_admins);

    // Non-binPath allowed fields succeed.
    req.requested_config_fields = vec![ServiceConfigField::Description];
    let ok = evaluate_service_control(&policy, &req, &[]);
    assert_eq!(ok.verdict, ServiceControlVerdict::AllowBrokered);

    // Disallowed non-binPath field (Dependencies) is refused.
    req.requested_config_fields = vec![ServiceConfigField::Dependencies];
    let denied = evaluate_service_control(&policy, &req, &[]);
    assert_eq!(denied.verdict, ServiceControlVerdict::Block);
    assert_eq!(denied.reason, ServiceDecisionReason::ConfigFieldForbidden);
}

#[test]
fn service_self_protection_and_support_token_override() {
    let policy = ServiceControlPolicy {
        rules: Vec::new(),
        protected_services: vec!["CorpVault*".to_owned()],
    };

    // Every built-in protected service blocks even local admins on disruptive actions.
    for svc in BUILTIN_PROTECTED_SERVICES {
        assert!(is_builtin_protected_service(svc));
        let mut req = sample_service_req(svc, ServiceControlAction::Stop);
        req.caller_is_admin = true;
        let dec = evaluate_service_control(&policy, &req, &[]);
        assert_eq!(dec.verdict, ServiceControlVerdict::Block);
        assert_eq!(dec.reason, ServiceDecisionReason::SelfProtected);
        assert!(dec.enforced_for_admins);
    }

    // Tenant protected service blocks local admins too.
    let mut tenant_req = sample_service_req("CorpVaultSync", ServiceControlAction::Pause);
    tenant_req.caller_is_admin = true;
    let dec = evaluate_service_control(&policy, &tenant_req, &[]);
    assert_eq!(dec.verdict, ServiceControlVerdict::Block);
    assert_eq!(dec.reason, ServiceDecisionReason::TenantProtected);

    // Unverified or expired support tokens do not override.
    let bad_tokens = vec![
        SupportToken {
            token_id: "unverified".to_owned(),
            service_pattern: "PalisadeAgent".to_owned(),
            expires_at: 1_800_000_000,
            verified: false,
        },
        SupportToken {
            token_id: "expired".to_owned(),
            service_pattern: "PalisadeAgent".to_owned(),
            expires_at: 1_600_000_000,
            verified: true,
        },
    ];
    let mut stop_agent = sample_service_req("PalisadeAgent", ServiceControlAction::Stop);
    stop_agent.caller_is_admin = true;
    assert_eq!(
        evaluate_service_control(&policy, &stop_agent, &bad_tokens).verdict,
        ServiceControlVerdict::Block
    );

    // Verified, non-expired support token overrides self-protection.
    let valid_token = SupportToken {
        token_id: "sup-99".to_owned(),
        service_pattern: "PalisadeAgent".to_owned(),
        expires_at: 1_800_000_000,
        verified: true,
    };
    let overridden =
        evaluate_service_control(&policy, &stop_agent, std::slice::from_ref(&valid_token));
    assert_eq!(overridden.verdict, ServiceControlVerdict::AllowBrokered);
    assert_eq!(
        overridden.reason,
        ServiceDecisionReason::SupportTokenOverride
    );
    assert_eq!(overridden.support_token_id.as_deref(), Some("sup-99"));

    // Starting a protected service is not disruptive, so it goes through normal rules.
    let mut start_rule = sample_service_rule(
        "start-agent",
        "PalisadeAgent",
        ServiceRuleAction::AllowBrokered,
    );
    start_rule.actions = vec![ServiceControlAction::Start];
    let start_policy = ServiceControlPolicy {
        rules: vec![start_rule],
        protected_services: Vec::new(),
    };
    let start_dec = evaluate_service_control(
        &start_policy,
        &sample_service_req("PalisadeAgent", ServiceControlAction::Start),
        &[],
    );
    assert_eq!(start_dec.verdict, ServiceControlVerdict::AllowBrokered);

    // Support token + explicit matching rule records SupportTokenOverride when non-block.
    let mut stop_rule =
        sample_service_rule("stop-agent", "PalisadeAgent", ServiceRuleAction::Prompt);
    stop_rule.scope = ServiceRuleScope::AllUsers;
    stop_rule.prompt = Some(PromptConfig {
        message: "Confirm stop".to_owned(),
        require_reason: true,
        allow_run_as_authoriser: true,
    });
    let prompt_policy = ServiceControlPolicy {
        rules: vec![stop_rule],
        protected_services: Vec::new(),
    };
    let prompted = evaluate_service_control(&prompt_policy, &stop_agent, &[valid_token]);
    assert_eq!(prompted.verdict, ServiceControlVerdict::Prompt);
    assert_eq!(prompted.reason, ServiceDecisionReason::SupportTokenOverride);
    assert!(prompted.prompt.is_some());
}

#[test]
fn service_binary_display_user_and_tiebreak_matching() {
    let mut bin_rule = sample_service_rule("bin-match", "App*", ServiceRuleAction::Passive);
    bin_rule.display_name = Some("App* Display".to_owned());
    bin_rule.users = vec![r"CORP\alice".to_owned()];
    bin_rule.binary = Some(ServiceBinaryMatcher {
        sha256: Some(valid_sha('b')),
        publisher: Some("OS Vendor".to_owned()),
        product: Some("System Service".to_owned()),
        path_pattern: Some(r"C:\Windows\System32\App*.exe".to_owned()),
        require_signed: true,
    });

    // Empty matcher rule should never match.
    let mut empty_rule = sample_service_rule("empty", "ignored", ServiceRuleAction::AllowBrokered);
    empty_rule.service_name = None;

    let policy = ServiceControlPolicy {
        rules: vec![empty_rule, bin_rule.clone()],
        protected_services: Vec::new(),
    };

    let mut req = sample_service_req("AppSvc", ServiceControlAction::Start);
    let dec = evaluate_service_control(&policy, &req, &[]);
    assert_eq!(dec.verdict, ServiceControlVerdict::Passive);
    assert_eq!(dec.matched_rule_id.as_deref(), Some("bin-match"));

    // User SID matching works too.
    let mut sid_rule = bin_rule.clone();
    sid_rule.users = vec!["S-1-5-21-1-2-3-1001".to_owned()];
    let sid_policy = ServiceControlPolicy {
        rules: vec![sid_rule],
        protected_services: Vec::new(),
    };
    req.user_name = None;
    assert_eq!(
        evaluate_service_control(&sid_policy, &req, &[]).verdict,
        ServiceControlVerdict::Passive
    );

    // Negative binary checks: unsigned, wrong sha, wrong publisher, wrong product, wrong path, missing binary.
    let m = bin_rule.binary.as_ref().unwrap();
    assert!(!m.is_empty());
    assert!(ServiceBinaryMatcher::default().is_empty());

    let mut bad = req.binary.clone().unwrap();
    bad.signed = false;
    assert!(!m.matches(&bad));

    let mut bad_pub_unsigned = ServiceBinaryMatcher {
        publisher: Some("OS Vendor".to_owned()),
        ..Default::default()
    };
    assert!(!bad_pub_unsigned.matches(&bad));
    bad.signed = true;
    bad.publisher = Some("Other".to_owned());
    assert!(!bad_pub_unsigned.matches(&bad));
    bad_pub_unsigned.publisher = None;
    bad_pub_unsigned.sha256 = Some(valid_sha('c'));
    assert!(!bad_pub_unsigned.matches(&bad));
    bad_pub_unsigned.sha256 = None;
    bad_pub_unsigned.product = Some("Other Product".to_owned());
    assert!(!bad_pub_unsigned.matches(&bad));
    bad_pub_unsigned.product = None;
    bad_pub_unsigned.path_pattern = Some(r"D:\Other\*".to_owned());
    assert!(!bad_pub_unsigned.matches(&bad));

    // Display name mismatch, missing binary, wrong action, wrong user.
    req.display_name = "Other".to_owned();
    assert_eq!(
        evaluate_service_control(&policy, &req, &[]).reason,
        ServiceDecisionReason::NoRuleMatched
    );
    req.display_name = "AppSvc Display".to_owned();
    req.binary = None;
    assert_eq!(
        evaluate_service_control(&policy, &req, &[]).reason,
        ServiceDecisionReason::NoRuleMatched
    );
    req.binary = Some(ServiceBinaryInfo::default());
    assert_eq!(
        evaluate_service_control(&policy, &req, &[]).reason,
        ServiceDecisionReason::NoRuleMatched
    );

    // Tie-break: equal specificity -> Block beats Prompt beats AllowBrokered beats Passive.
    let tie_policy = ServiceControlPolicy {
        rules: vec![
            sample_service_rule("r-passive", "SvcX", ServiceRuleAction::Passive),
            sample_service_rule("r-allow", "SvcX", ServiceRuleAction::AllowBrokered),
            sample_service_rule("r-prompt", "SvcX", ServiceRuleAction::Prompt),
            sample_service_rule("r-block", "SvcX", ServiceRuleAction::Block),
        ],
        protected_services: Vec::new(),
    };
    let tie_dec = evaluate_service_control(
        &tie_policy,
        &sample_service_req("SvcX", ServiceControlAction::Start),
        &[],
    );
    assert_eq!(tie_dec.verdict, ServiceControlVerdict::Block);
    assert_eq!(tie_dec.matched_rule_id.as_deref(), Some("r-block"));
}

// ---------------------------------------------------------------------------
// Content rules (file_access & registry_access) tests
// ---------------------------------------------------------------------------

#[test]
fn content_enum_and_executable_extension_helpers() {
    let ops = [
        (ContentOperation::Read, "read", false, false),
        (ContentOperation::Write, "write", true, true),
        (ContentOperation::Create, "create", true, true),
        (ContentOperation::Delete, "delete", false, true),
        (ContentOperation::RenameMove, "rename_move", true, true),
        (
            ContentOperation::SetAttributes,
            "set_attributes",
            false,
            true,
        ),
    ];
    for (op, name, is_wc, is_mut) in ops {
        assert_eq!(op.as_str(), name);
        assert_eq!(op.is_write_or_create(), is_wc);
        assert_eq!(op.is_mutating(), is_mut);
    }

    assert_eq!(ContentRuleAction::ElevateAccess.as_str(), "elevate_access");
    assert_eq!(ContentRuleAction::Block.as_str(), "block");
    assert_eq!(ContentRuleAction::Passive.as_str(), "passive");

    assert_eq!(RegistryContentOperation::Read.as_str(), "read");
    assert_eq!(RegistryContentOperation::Write.as_str(), "write");
    assert_eq!(RegistryContentOperation::CreateKey.as_str(), "create_key");
    assert_eq!(RegistryContentOperation::DeleteKey.as_str(), "delete_key");
    assert_eq!(
        RegistryContentOperation::DeleteValue.as_str(),
        "delete_value"
    );

    // Every excluded extension is caught, including uppercase, ADS, and trailing dots/spaces.
    for ext in EXECUTABLE_EXTENSIONS {
        assert!(is_executable_extension(ext));
        assert!(is_executable_extension(&format!(".{}", ext.to_uppercase())));
        let p = format!(r"C:\Windows\System32\evil.{ext}");
        assert!(is_blocked_executable_for_write(&p, false, false));
        let ads = format!(r"C:\Windows\System32\evil.{ext}:stream");
        assert!(is_blocked_executable_for_write(&ads, false, false));
        let trailing = format!(r"C:\Windows\System32\evil.{ext}. ");
        assert!(is_blocked_executable_for_write(&trailing, false, false));
    }

    // Non-executable and extensionless files are not blocked.
    assert_eq!(
        extract_extension(r"C:\Windows\System32\drivers\etc\hosts"),
        None
    );
    assert!(!is_blocked_executable_for_write(
        r"C:\Windows\System32\drivers\etc\hosts",
        false,
        false
    ));
    assert!(!is_blocked_executable_for_write(
        r"C:\data\notes.txt",
        false,
        false
    ));

    // .dll requires BOTH allow_library_content AND justification.
    assert!(is_blocked_executable_for_write(
        r"C:\app\plug.dll",
        true,
        false
    ));
    assert!(is_blocked_executable_for_write(
        r"C:\app\plug.dll",
        false,
        true
    ));
    assert!(!is_blocked_executable_for_write(
        r"C:\app\plug.dll",
        true,
        true
    ));
    // .exe is NEVER allowed even with allow_library_content + justification.
    assert!(is_blocked_executable_for_write(
        r"C:\app\evil.exe",
        true,
        true
    ));
}

#[test]
fn content_hosts_edit_allowed_for_editor_and_refused_for_other_or_exe() {
    let env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    let hosts_rule = FileAccessRule {
        id: "edit-hosts".to_owned(),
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
        controlling_process: editor_matcher(),
        action: ContentRuleAction::ElevateAccess,
        allow_library_content: false,
        library_content_justification: None,
        strict_expiry: true,
        grant_ttl_seconds: Some(120),
        prompt: Some(PromptConfig {
            message: "Reason for editing hosts?".to_owned(),
            require_reason: true,
            allow_run_as_authoriser: false,
        }),
        max_hash_bytes: None,
    };

    let policy = ContentPolicy {
        file_rules: vec![hosts_rule],
        ..Default::default()
    };

    // Approved editor writing hosts -> PromptAndElevate.
    let req = FileAccessRequest {
        path: r"C:\Windows\System32\drivers\etc\hosts".to_owned(),
        destination_path: None,
        operation: ContentOperation::Write,
        process: editor_process(),
        ancestors: Vec::new(),
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
    };
    let dec = evaluate_file_access(&policy, &req, &env, &NoResolve);
    assert_eq!(dec.verdict, ContentVerdict::PromptAndElevate);
    assert_eq!(dec.matched_rule_id.as_deref(), Some("edit-hosts"));
    assert_eq!(dec.event_kind, Some(events::CONTENT_ELEVATED));
    assert!(dec.strict_expiry);
    assert_eq!(dec.grant_ttl_seconds, Some(120));
    assert_eq!(dec.max_hash_bytes, DEFAULT_MAX_HASH_BYTES);

    // Another editor -> NoMatch.
    let mut other_req = req.clone();
    other_req.process.image_path = r"C:\Tools\other_editor.exe".to_owned();
    other_req.process.product = Some("Other".to_owned());
    let dec_other = evaluate_file_access(&policy, &other_req, &env, &NoResolve);
    assert_eq!(dec_other.verdict, ContentVerdict::NoMatch);
    assert_eq!(dec_other.reason, ContentDecisionReason::NoRuleMatched);

    // Same editor writing evil.exe into System32 -> hard-coded runtime refusal!
    let mut exe_req = req.clone();
    exe_req.path = r"C:\Windows\System32\evil.exe".to_owned();
    exe_req.operation = ContentOperation::Create;
    let dec_exe = evaluate_file_access(&policy, &exe_req, &env, &NoResolve);
    assert_eq!(dec_exe.verdict, ContentVerdict::Block);
    assert_eq!(
        dec_exe.reason,
        ContentDecisionReason::ExecutableContentRefused
    );
    assert_eq!(dec_exe.event_kind, Some(events::CONTENT_BLOCKED));

    // Reading an .exe under the same rule is allowed (only write/create/move excluded).
    exe_req.operation = ContentOperation::Read;
    let dec_read = evaluate_file_access(&policy, &exe_req, &env, &NoResolve);
    assert_eq!(dec_read.verdict, ContentVerdict::PromptAndElevate);
}

#[test]
fn content_unc_preference_drive_types_ancestors_and_process_matcher() {
    let mut env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    env.map_drive('Z', r"\\fileserver\configs");

    let mut parent_matcher = ProcessMatcher {
        sha256: Some(valid_sha('a')),
        match_any_parent_in_tree: true,
        ..Default::default()
    };
    let rule = FileAccessRule {
        id: "share-cfg".to_owned(),
        paths: vec![ContentPathEntry::recursive_folder(r"\\fileserver\configs")],
        drive_types: vec![DeviceType::Network],
        operations: vec![ContentOperation::Write],
        controlling_process: parent_matcher.clone(),
        action: ContentRuleAction::ElevateAccess,
        allow_library_content: false,
        library_content_justification: None,
        strict_expiry: false,
        grant_ttl_seconds: None,
        prompt: None,
        max_hash_bytes: Some(2048),
    };
    let policy = ContentPolicy {
        file_rules: vec![rule],
        ..Default::default()
    };

    // Child process does not match, but its parent matches via match_any_parent_in_tree.
    let child = ControllingProcess {
        pid: 9000,
        create_time: 133_000_000_500,
        image_path: r"C:\Tools\helper.exe".to_owned(),
        publisher: None,
        product: None,
        sha256: Some(valid_sha('f')),
        signed: false,
    };
    let req = FileAccessRequest {
        path: r"Z:\prod\settings.ini".to_owned(),
        destination_path: None,
        operation: ContentOperation::Write,
        process: child.clone(),
        ancestors: vec![editor_process()],
        user_sid: None,
    };
    let resolver = TableResolver(vec![(r"Z:\short".to_owned(), r"Z:\prod".to_owned())]);
    let mut short_req = req.clone();
    short_req.path = r"Z:\short\settings.ini".to_owned();
    let dec = evaluate_file_access(&policy, &short_req, &env, &resolver);
    assert_eq!(dec.verdict, ContentVerdict::ElevateAccess);
    assert_eq!(
        dec.canonical_path,
        r"\\fileserver\configs\prod\settings.ini"
    );
    assert_eq!(dec.max_hash_bytes, 2048);

    // Wrong drive type does not match.
    let mut local_req = req;
    local_req.path = r"C:\prod\settings.ini".to_owned();
    assert_eq!(
        evaluate_file_access(&policy, &local_req, &env, &NoResolve).verdict,
        ContentVerdict::NoMatch
    );

    // Exercise ProcessMatcher edge cases directly.
    assert!(!ProcessMatcher::default().matches_process(&child, &env));
    parent_matcher.require_signed = true;
    assert!(!parent_matcher.matches_process(&child, &env));
    let mut pub_m = ProcessMatcher {
        publisher: Some("OS Vendor".to_owned()),
        ..Default::default()
    };
    assert!(!pub_m.matches_process(&child, &env));
    let mut wrong_pub = editor_process();
    wrong_pub.publisher = Some("Other".to_owned());
    assert!(!pub_m.matches_process(&wrong_pub, &env));
    pub_m.publisher = None;
    pub_m.product = Some("Other".to_owned());
    assert!(!pub_m.matches_process(&wrong_pub, &env));
    pub_m.product = None;
    pub_m.path_pattern = Some(r"%UNKNOWN_VAR%\notepad.exe".to_owned());
    assert!(!pub_m.matches_process(&wrong_pub, &env));
}

#[test]
fn content_rename_move_requires_both_source_and_destination() {
    let env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    let make_rule = |id: &str, folder: &str, action: ContentRuleAction| FileAccessRule {
        id: id.to_owned(),
        paths: vec![ContentPathEntry::recursive_folder(folder)],
        drive_types: Vec::new(),
        operations: vec![ContentOperation::RenameMove],
        controlling_process: editor_matcher(),
        action,
        allow_library_content: false,
        library_content_justification: None,
        strict_expiry: false,
        grant_ttl_seconds: Some(180),
        prompt: None,
        max_hash_bytes: None,
    };

    let policy = ContentPolicy {
        file_rules: vec![
            make_rule("src-ok", r"\\srv\staging", ContentRuleAction::ElevateAccess),
            make_rule(
                "dst-ok",
                r"\\srv\published",
                ContentRuleAction::ElevateAccess,
            ),
            make_rule("dst-block", r"\\srv\locked", ContentRuleAction::Block),
            make_rule("src-block", r"\\srv\sealed", ContentRuleAction::Block),
            make_rule("dst-passive", r"\\srv\audit", ContentRuleAction::Passive),
        ],
        ..Default::default()
    };

    let base_req = |src: &str, dst: Option<&str>| FileAccessRequest {
        path: src.to_owned(),
        destination_path: dst.map(str::to_owned),
        operation: ContentOperation::RenameMove,
        process: editor_process(),
        ancestors: Vec::new(),
        user_sid: None,
    };

    // Missing destination -> Block.
    let missing = evaluate_file_access(
        &policy,
        &base_req(r"\\srv\staging\a.cfg", None),
        &env,
        &NoResolve,
    );
    assert_eq!(missing.verdict, ContentVerdict::Block);
    assert_eq!(
        missing.reason,
        ContentDecisionReason::MoveMissingDestination
    );

    // Matched source AND matched destination -> ElevateAccess.
    let ok = evaluate_file_access(
        &policy,
        &base_req(r"\\srv\staging\a.cfg", Some(r"\\srv\published\a.cfg")),
        &env,
        &NoResolve,
    );
    assert_eq!(ok.verdict, ContentVerdict::ElevateAccess);
    assert_eq!(ok.matched_rule_id.as_deref(), Some("src-ok"));
    assert_eq!(ok.destination_rule_id.as_deref(), Some("dst-ok"));

    // Matched source + UNMATCHED destination -> Block!
    let unm = evaluate_file_access(
        &policy,
        &base_req(r"\\srv\staging\a.cfg", Some(r"\\srv\untrusted\a.cfg")),
        &env,
        &NoResolve,
    );
    assert_eq!(unm.verdict, ContentVerdict::Block);
    assert_eq!(unm.reason, ContentDecisionReason::MoveDestinationUnmatched);

    // Matched source + BLOCKED destination -> Block!
    let dst_blk = evaluate_file_access(
        &policy,
        &base_req(r"\\srv\staging\a.cfg", Some(r"\\srv\locked\a.cfg")),
        &env,
        &NoResolve,
    );
    assert_eq!(dst_blk.verdict, ContentVerdict::Block);
    assert_eq!(
        dst_blk.reason,
        ContentDecisionReason::MoveDestinationBlocked
    );

    // BLOCKED source -> Block!
    let src_blk = evaluate_file_access(
        &policy,
        &base_req(r"\\srv\sealed\a.cfg", Some(r"\\srv\published\a.cfg")),
        &env,
        &NoResolve,
    );
    assert_eq!(src_blk.verdict, ContentVerdict::Block);
    assert_eq!(src_blk.matched_rule_id.as_deref(), Some("src-block"));

    // Unmatched source + non-block destination -> NoMatch.
    let src_none = evaluate_file_access(
        &policy,
        &base_req(r"\\srv\other\a.cfg", Some(r"\\srv\published\a.cfg")),
        &env,
        &NoResolve,
    );
    assert_eq!(src_none.verdict, ContentVerdict::NoMatch);

    // Moving an .exe between two allowed folders -> ExecutableContentRefused!
    let exe_move = evaluate_file_access(
        &policy,
        &base_req(
            r"\\srv\staging\notes.txt",
            Some(r"\\srv\published\evil.exe"),
        ),
        &env,
        &NoResolve,
    );
    assert_eq!(exe_move.verdict, ContentVerdict::Block);
    assert_eq!(
        exe_move.reason,
        ContentDecisionReason::ExecutableContentRefused
    );

    // Elevate + Passive combination yields Passive.
    let pass_move = evaluate_file_access(
        &policy,
        &base_req(r"\\srv\staging\a.cfg", Some(r"\\srv\audit\a.cfg")),
        &env,
        &NoResolve,
    );
    assert_eq!(pass_move.verdict, ContentVerdict::Passive);

    // Prompt on move yields PromptAndElevate.
    let mut prompted_policy = policy.clone();
    prompted_policy.file_rules[0].prompt = Some(PromptConfig {
        message: "Move?".to_owned(),
        require_reason: false,
        allow_run_as_authoriser: false,
    });
    let prompt_move = evaluate_file_access(
        &prompted_policy,
        &base_req(r"\\srv\staging\a.cfg", Some(r"\\srv\published\a.cfg")),
        &env,
        &NoResolve,
    );
    assert_eq!(prompt_move.verdict, ContentVerdict::PromptAndElevate);
}

#[test]
fn content_block_passive_and_registry_access() {
    let env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    let block_file = FileAccessRule {
        id: "block-secret".to_owned(),
        paths: vec![ContentPathEntry::file(r"\\srv\cfg\secret.ini")],
        drive_types: Vec::new(),
        operations: vec![ContentOperation::Read],
        controlling_process: editor_matcher(),
        action: ContentRuleAction::Block,
        allow_library_content: false,
        library_content_justification: None,
        strict_expiry: false,
        grant_ttl_seconds: None,
        prompt: None,
        max_hash_bytes: None,
    };
    let passive_file = FileAccessRule {
        id: "passive-cfg".to_owned(),
        paths: vec![ContentPathEntry::folder(r"\\srv\cfg")],
        drive_types: Vec::new(),
        operations: vec![ContentOperation::Read],
        controlling_process: editor_matcher(),
        action: ContentRuleAction::Passive,
        allow_library_content: false,
        library_content_justification: None,
        strict_expiry: false,
        grant_ttl_seconds: None,
        prompt: None,
        max_hash_bytes: None,
    };

    let reg_elevate = RegistryAccessRule {
        id: "reg-elev".to_owned(),
        keys: vec![r"HKLM\SOFTWARE\ExampleApp\*".to_owned()],
        values: vec!["ServerUrl".to_owned()],
        operations: vec![RegistryContentOperation::Write],
        controlling_process: editor_matcher(),
        action: ContentRuleAction::ElevateAccess,
        prompt: Some(PromptConfig {
            message: "Reason?".to_owned(),
            require_reason: true,
            allow_run_as_authoriser: false,
        }),
    };
    let reg_block = RegistryAccessRule {
        id: "reg-block".to_owned(),
        keys: vec![r"HKLM\SOFTWARE\ExampleApp\Locked".to_owned()],
        values: Vec::new(),
        operations: vec![RegistryContentOperation::Write],
        controlling_process: editor_matcher(),
        action: ContentRuleAction::Block,
        prompt: None,
    };
    let reg_passive = RegistryAccessRule {
        id: "reg-passive".to_owned(),
        keys: vec![r"HKLM\SOFTWARE\ExampleApp\Audit".to_owned()],
        values: Vec::new(),
        operations: vec![RegistryContentOperation::Read],
        controlling_process: editor_matcher(),
        action: ContentRuleAction::Passive,
        prompt: None,
    };

    let policy = ContentPolicy {
        file_rules: vec![block_file, passive_file],
        registry_rules: vec![reg_elevate, reg_block, reg_passive],
        ..Default::default()
    };

    let f_block = evaluate_file_access(
        &policy,
        &FileAccessRequest {
            path: r"\\srv\cfg\secret.ini".to_owned(),
            destination_path: None,
            operation: ContentOperation::Read,
            process: editor_process(),
            ancestors: Vec::new(),
            user_sid: None,
        },
        &env,
        &NoResolve,
    );
    assert_eq!(f_block.verdict, ContentVerdict::Block);

    let f_pass = evaluate_file_access(
        &policy,
        &FileAccessRequest {
            path: r"\\srv\cfg\public.ini".to_owned(),
            destination_path: None,
            operation: ContentOperation::Read,
            process: editor_process(),
            ancestors: Vec::new(),
            user_sid: None,
        },
        &env,
        &NoResolve,
    );
    assert_eq!(f_pass.verdict, ContentVerdict::Passive);

    // Registry elevate (with prompt), block, passive, value mismatch, and no match.
    let r_elev = evaluate_registry_access(
        &policy,
        &RegistryAccessRequest {
            key: r"HKLM\SOFTWARE\ExampleApp\Config".to_owned(),
            value_name: Some("ServerUrl".to_owned()),
            operation: RegistryContentOperation::Write,
            process: editor_process(),
            ancestors: Vec::new(),
        },
        &env,
    );
    assert_eq!(r_elev.verdict, ContentVerdict::PromptAndElevate);
    assert_eq!(r_elev.matched_rule_id.as_deref(), Some("reg-elev"));

    let mut no_prompt_pol = policy.clone();
    no_prompt_pol.registry_rules[0].prompt = None;
    let r_elev2 = evaluate_registry_access(
        &no_prompt_pol,
        &RegistryAccessRequest {
            key: r"HKLM\SOFTWARE\ExampleApp\Config".to_owned(),
            value_name: Some("ServerUrl".to_owned()),
            operation: RegistryContentOperation::Write,
            process: editor_process(),
            ancestors: Vec::new(),
        },
        &env,
    );
    assert_eq!(r_elev2.verdict, ContentVerdict::ElevateAccess);

    let r_val_miss = evaluate_registry_access(
        &policy,
        &RegistryAccessRequest {
            key: r"HKLM\SOFTWARE\ExampleApp\Config".to_owned(),
            value_name: Some("OtherValue".to_owned()),
            operation: RegistryContentOperation::Write,
            process: editor_process(),
            ancestors: Vec::new(),
        },
        &env,
    );
    assert_eq!(r_val_miss.verdict, ContentVerdict::NoMatch);

    let r_blk = evaluate_registry_access(
        &policy,
        &RegistryAccessRequest {
            key: r"HKLM\SOFTWARE\ExampleApp\Locked".to_owned(),
            value_name: Some("Any".to_owned()),
            operation: RegistryContentOperation::Write,
            process: editor_process(),
            ancestors: Vec::new(),
        },
        &env,
    );
    assert_eq!(r_blk.verdict, ContentVerdict::Block);

    let r_pass = evaluate_registry_access(
        &policy,
        &RegistryAccessRequest {
            key: r"HKLM\SOFTWARE\ExampleApp\Audit".to_owned(),
            value_name: None,
            operation: RegistryContentOperation::Read,
            process: editor_process(),
            ancestors: Vec::new(),
        },
        &env,
    );
    assert_eq!(r_pass.verdict, ContentVerdict::Passive);
}

// ---------------------------------------------------------------------------
// Linter & serialization tests
// ---------------------------------------------------------------------------

#[test]
fn lint_catches_all_service_and_content_errors_and_warnings() {
    let mut bad_svc1 = sample_service_rule("", "PalisadeAgent", ServiceRuleAction::AllowBrokered);
    bad_svc1.service_name = None;
    bad_svc1.actions.clear();
    bad_svc1.allowed_config_fields = vec![ServiceConfigField::BinPath];
    bad_svc1.dacl_ttl_seconds = Some(0);
    bad_svc1.binary = Some(ServiceBinaryMatcher {
        sha256: Some("not-hex".to_owned()),
        ..Default::default()
    });

    let bad_svc2 = sample_service_rule("dup", "PalisadeAgent", ServiceRuleAction::AllowBrokered);
    let mut bad_svc3 = sample_service_rule("dup", "EventLog", ServiceRuleAction::Block);
    bad_svc3.scope = ServiceRuleScope::StandardUsers;

    let bad_file1 = FileAccessRule {
        id: String::new(),
        paths: Vec::new(),
        drive_types: Vec::new(),
        operations: Vec::new(),
        controlling_process: ProcessMatcher {
            sha256: Some("short".to_owned()),
            ..Default::default()
        },
        action: ContentRuleAction::ElevateAccess,
        allow_library_content: true,
        library_content_justification: Some("   ".to_owned()),
        strict_expiry: false,
        grant_ttl_seconds: Some(MAX_GRANT_TTL_SECONDS + 1),
        prompt: None,
        max_hash_bytes: None,
    };
    let bad_file2 = FileAccessRule {
        id: "f-dup".to_owned(),
        paths: vec![
            ContentPathEntry::file(""),
            ContentPathEntry::file(r"%UNTERM\foo.txt"),
            ContentPathEntry::file(r"relative\hosts"),
            ContentPathEntry::file(r"C:\Windows\System32\evil.exe"),
            ContentPathEntry::file(r"\\srv\bin\plugin.dll"),
        ],
        drive_types: Vec::new(),
        operations: vec![ContentOperation::Write],
        controlling_process: ProcessMatcher::default(),
        action: ContentRuleAction::ElevateAccess,
        allow_library_content: false,
        library_content_justification: None,
        strict_expiry: false,
        grant_ttl_seconds: Some(60),
        prompt: None,
        max_hash_bytes: None,
    };
    let mut bad_file3 = bad_file2.clone();
    bad_file3.paths = vec![ContentPathEntry::file(r"\\srv\bin\plugin.dll")];
    bad_file3.allow_library_content = true;
    bad_file3.library_content_justification = Some("Approved vendor plugin update".to_owned());
    bad_file3.controlling_process = editor_matcher();

    let bad_reg1 = RegistryAccessRule {
        id: String::new(),
        keys: Vec::new(),
        values: Vec::new(),
        operations: Vec::new(),
        controlling_process: ProcessMatcher::default(),
        action: ContentRuleAction::ElevateAccess,
        prompt: None,
    };
    let bad_reg2 = RegistryAccessRule {
        id: "r-dup".to_owned(),
        keys: vec!["BADROOT\\Foo".to_owned()],
        values: Vec::new(),
        operations: vec![RegistryContentOperation::Write],
        controlling_process: editor_matcher(),
        action: ContentRuleAction::ElevateAccess,
        prompt: None,
    };
    let bad_reg3 = bad_reg2.clone();

    let policy = BrokeredAccessPolicy {
        service: ServiceControlPolicy {
            rules: vec![bad_svc1, bad_svc2, bad_svc3],
            protected_services: vec!["CustomGuard".to_owned()],
        },
        content: ContentPolicy {
            file_rules: vec![bad_file1, bad_file2, bad_file3],
            registry_rules: vec![bad_reg1, bad_reg2, bad_reg3],
            default_max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        },
    };

    let findings = policy.lint();
    assert!(has_errors(&findings));
    // Display formatting works on every finding.
    for f in &findings {
        assert!(f.to_string().contains(f.code.as_str()));
    }

    let codes: Vec<LintCode> = findings.iter().map(|f| f.code).collect();
    for expected in [
        LintCode::EmptyRuleId,
        LintCode::DuplicateRuleId,
        LintCode::EmptyOperations,
        LintCode::BinPathConfigForbidden,
        LintCode::InvalidDaclTtl,
        LintCode::InvalidSha256,
        LintCode::ProtectedServiceTargeted,
        LintCode::ProtectedBlockNarrowScope,
        LintCode::EmptyControllingProcess,
        LintCode::EmptyPaths,
        LintCode::InvalidPathPattern,
        LintCode::ExecutableWriteExcluded,
        LintCode::LibraryContentMissingJustification,
        LintCode::DriveLetterOverUnc,
        LintCode::InvalidGrantTtl,
        LintCode::InvalidRegistryKey,
    ] {
        assert!(codes.contains(&expected), "missing lint code {expected:?}");
    }

    // EmptyServiceMatcher check separately (when binary is None).
    let mut empty_svc = sample_service_rule("s-empty", "x", ServiceRuleAction::Block);
    empty_svc.service_name = None;
    let empty_findings = BrokeredAccessPolicy {
        service: ServiceControlPolicy {
            rules: vec![empty_svc],
            protected_services: Vec::new(),
        },
        content: ContentPolicy::default(),
    }
    .lint();
    assert!(
        empty_findings
            .iter()
            .any(|f| f.code == LintCode::EmptyServiceMatcher)
    );

    // Clean policy has zero errors.
    let clean = BrokeredAccessPolicy {
        service: ServiceControlPolicy {
            rules: vec![sample_service_rule(
                "spool",
                "Spooler",
                ServiceRuleAction::AllowBrokered,
            )],
            protected_services: Vec::new(),
        },
        content: ContentPolicy {
            file_rules: vec![FileAccessRule {
                id: "hosts".to_owned(),
                paths: vec![ContentPathEntry::file(
                    r"%SYSTEMROOT%\System32\drivers\etc\hosts",
                )],
                drive_types: vec![DeviceType::Fixed],
                operations: vec![ContentOperation::Write],
                controlling_process: editor_matcher(),
                action: ContentRuleAction::ElevateAccess,
                allow_library_content: false,
                library_content_justification: None,
                strict_expiry: false,
                grant_ttl_seconds: Some(300),
                prompt: None,
                max_hash_bytes: None,
            }],
            registry_rules: vec![RegistryAccessRule {
                id: "reg-ok".to_owned(),
                keys: vec![r"HKLM\SOFTWARE\ExampleApp\Settings".to_owned()],
                values: Vec::new(),
                operations: vec![RegistryContentOperation::Write],
                controlling_process: editor_matcher(),
                action: ContentRuleAction::ElevateAccess,
                prompt: None,
            }],
            default_max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        },
    };
    let clean_findings = clean.lint();
    assert!(!has_errors(&clean_findings));
    assert_eq!(LintCode::DriveLetterOverUnc.severity(), Severity::Warning);
    assert_eq!(
        LintCode::ExecutableWriteExcluded.severity(),
        Severity::Error
    );

    // JSON round-trip & deny_unknown_fields check.
    let json = serde_json::to_string(&clean).unwrap();
    let parsed: BrokeredAccessPolicy = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, clean);
    assert!(serde_json::from_str::<BrokeredAccessPolicy>(r#"{"unknown": 1}"#).is_err());

    // Exercise Default impls, serde default field helpers, and valid lint branches.
    assert_eq!(PromptConfig::default().message, "");
    assert!(BrokeredAccessPolicy::default().lint().is_empty());

    let minimal_svc_json =
        r#"{"id":"min","service_name":"Spooler","actions":["start"],"outcome":"allow_brokered"}"#;
    let parsed_svc: ServiceControlRule = serde_json::from_str(minimal_svc_json).unwrap();
    assert_eq!(
        parsed_svc.allowed_config_fields,
        vec![ServiceConfigField::StartType]
    );
    let parsed_content: ContentPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(
        parsed_content.default_max_hash_bytes,
        DEFAULT_MAX_HASH_BYTES
    );

    let mut valid_svc = sample_service_rule(
        "valid-protected-blk",
        "CustomGuard",
        ServiceRuleAction::Block,
    );
    valid_svc.scope = ServiceRuleScope::AllUsers;
    valid_svc.dacl_ttl_seconds = Some(300);
    valid_svc.binary = Some(ServiceBinaryMatcher {
        sha256: Some(valid_sha('a')),
        ..Default::default()
    });
    let mut valid_file = clean.content.file_rules[0].clone();
    valid_file.controlling_process.sha256 = Some(valid_sha('a'));
    let valid_pol = BrokeredAccessPolicy {
        service: ServiceControlPolicy {
            rules: vec![valid_svc],
            protected_services: vec!["CustomGuard".to_owned()],
        },
        content: ContentPolicy {
            file_rules: vec![valid_file],
            registry_rules: Vec::new(),
            default_max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        },
    };
    assert!(!has_errors(&valid_pol.lint()));
}

#[test]
fn edge_cases_for_specificity_dll_move_and_registry_tiebreak() {
    // 1. Service rules with display_name-only, binary-only partial matchers, and binary mismatch.
    let mut disp_rule =
        sample_service_rule("disp-only", "ignored", ServiceRuleAction::AllowBrokered);
    disp_rule.service_name = None;
    disp_rule.display_name = Some("Print Spooler".to_owned());

    let mut bin_only = sample_service_rule("bin-only", "ignored", ServiceRuleAction::AllowBrokered);
    bin_only.service_name = None;
    bin_only.binary = Some(ServiceBinaryMatcher {
        path_pattern: Some(r"C:\Windows\System32\spoolsv.exe".to_owned()),
        ..Default::default()
    });

    let svc_pol = ServiceControlPolicy {
        rules: vec![disp_rule, bin_only],
        protected_services: Vec::new(),
    };
    let mut req = sample_service_req("Spooler", ServiceControlAction::Start);
    req.display_name = "Print Spooler".to_owned();
    req.binary.as_mut().unwrap().image_path = r"C:\Windows\System32\spoolsv.exe".to_owned();
    assert_eq!(
        evaluate_service_control(&svc_pol, &req, &[]).verdict,
        ServiceControlVerdict::AllowBrokered
    );
    // Mismatched display name and mismatched binary path inside evaluate_service_control.
    req.display_name = "Other".to_owned();
    req.binary.as_mut().unwrap().image_path = r"C:\Temp\other.exe".to_owned();
    assert_eq!(
        evaluate_service_control(&svc_pol, &req, &[]).reason,
        ServiceDecisionReason::NoRuleMatched
    );

    // 2. Content: mismatched operation, mismatched path_pattern, and justified .dll rename_move.
    let env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
    let make_dll_rule = |id: &str, dir: &str| FileAccessRule {
        id: id.to_owned(),
        paths: vec![ContentPathEntry::recursive_folder(dir)],
        drive_types: Vec::new(),
        operations: vec![ContentOperation::RenameMove],
        controlling_process: editor_matcher(),
        action: ContentRuleAction::ElevateAccess,
        allow_library_content: true,
        library_content_justification: Some("Signed plugin deployment".to_owned()),
        strict_expiry: false,
        grant_ttl_seconds: Some(60),
        prompt: None,
        max_hash_bytes: None,
    };
    let dll_pol = ContentPolicy {
        file_rules: vec![
            make_dll_rule("dll-src", r"\\srv\in"),
            make_dll_rule("dll-dst", r"\\srv\out"),
        ],
        registry_rules: vec![
            RegistryAccessRule {
                id: "r1".to_owned(),
                keys: vec![r"HKLM\SOFTWARE\App\*".to_owned()],
                values: Vec::new(),
                operations: vec![RegistryContentOperation::Write],
                controlling_process: editor_matcher(),
                action: ContentRuleAction::ElevateAccess,
                prompt: None,
            },
            RegistryAccessRule {
                id: "r2".to_owned(),
                keys: vec![r"HKLM\SOFTWARE\App\Exact".to_owned()],
                values: Vec::new(),
                operations: vec![RegistryContentOperation::Write],
                controlling_process: editor_matcher(),
                action: ContentRuleAction::Block,
                prompt: None,
            },
        ],
        ..Default::default()
    };

    // Justified .dll move succeeds when BOTH rules opt in with justification.
    let dll_move = evaluate_file_access(
        &dll_pol,
        &FileAccessRequest {
            path: r"\\srv\in\plug.dll".to_owned(),
            destination_path: Some(r"\\srv\out\plug.dll".to_owned()),
            operation: ContentOperation::RenameMove,
            process: editor_process(),
            ancestors: Vec::new(),
            user_sid: None,
        },
        &env,
        &NoResolve,
    );
    assert_eq!(dll_move.verdict, ContentVerdict::ElevateAccess);

    // Wrong operation returns NoMatch.
    let wrong_op = evaluate_file_access(
        &dll_pol,
        &FileAccessRequest {
            path: r"\\srv\in\plug.dll".to_owned(),
            destination_path: None,
            operation: ContentOperation::Delete,
            process: editor_process(),
            ancestors: Vec::new(),
            user_sid: None,
        },
        &env,
        &NoResolve,
    );
    assert_eq!(wrong_op.verdict, ContentVerdict::NoMatch);

    // ProcessMatcher path_pattern mismatch.
    let mut wrong_path_proc = editor_process();
    wrong_path_proc.image_path = r"C:\Temp\other.exe".to_owned();
    assert!(!editor_matcher().matches_process(&wrong_path_proc, &env));

    // Registry tie-break (two matching rules) & non-matching process.
    let reg_tie = evaluate_registry_access(
        &dll_pol,
        &RegistryAccessRequest {
            key: r"HKLM\SOFTWARE\App\Exact".to_owned(),
            value_name: None,
            operation: RegistryContentOperation::Write,
            process: editor_process(),
            ancestors: Vec::new(),
        },
        &env,
    );
    assert_eq!(reg_tie.verdict, ContentVerdict::Block);
    assert_eq!(reg_tie.matched_rule_id.as_deref(), Some("r2"));

    let reg_wrong_proc = evaluate_registry_access(
        &dll_pol,
        &RegistryAccessRequest {
            key: r"HKLM\SOFTWARE\App\Exact".to_owned(),
            value_name: None,
            operation: RegistryContentOperation::Write,
            process: wrong_path_proc,
            ancestors: Vec::new(),
        },
        &env,
    );
    assert_eq!(reg_wrong_proc.verdict, ContentVerdict::NoMatch);
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_bin_path_always_blocked_for_configure(
        svc in "[A-Za-z][A-Za-z0-9_]{0,20}",
        admin in any::<bool>(),
        configure_all in any::<bool>(),
    ) {
        let action = if configure_all {
            ServiceControlAction::ConfigureAll
        } else {
            ServiceControlAction::ConfigureStartup
        };
        let mut rule = sample_service_rule("allow-any", "*", ServiceRuleAction::AllowBrokered);
        rule.scope = ServiceRuleScope::AllUsers;
        rule.actions = vec![action];
        rule.allowed_config_fields = vec![ServiceConfigField::BinPath, ServiceConfigField::StartType];
        let policy = ServiceControlPolicy {
            rules: vec![rule],
            protected_services: Vec::new(),
        };
        let mut req = sample_service_req(&svc, action);
        req.caller_is_admin = admin;
        req.requested_config_fields = vec![ServiceConfigField::BinPath];
        let tok = SupportToken {
            token_id: "t".to_owned(),
            service_pattern: "*".to_owned(),
            expires_at: req.now + 1000,
            verified: true,
        };
        let dec = evaluate_service_control(&policy, &req, &[tok]);
        prop_assert_eq!(dec.verdict, ServiceControlVerdict::Block);
        prop_assert_eq!(dec.reason, ServiceDecisionReason::BinPathForbidden);
    }

    #[test]
    fn prop_non_dll_executables_never_allowed_for_write(
        stem in "[A-Za-z0-9_-]{1,16}",
        ext_idx in 0usize..6usize,
        allow_lib in any::<bool>(),
    ) {
        let non_dll = ["exe", "sys", "scr", "com", "cpl", "ocx"];
        let ext = non_dll[ext_idx];
        let path = format!(r"C:\Temp\{stem}.{ext}");
        prop_assert!(is_blocked_executable_for_write(&path, allow_lib, true));
    }
}
