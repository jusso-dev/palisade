//! Unit tests for the agent-side elevation risk coordinator, device-risk TTL
//! cache, active JIT grant revocation, sandboxed decision hook runner, host
//! capability bridge, and offline hook test harness (#157).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::elevation_risk::{
    DEFAULT_HOOK_TIMEOUT_MS, DEFAULT_HTTP_MAX_RESPONSE_BYTES, DecisionHookConfig,
    DenyOsShellsCheck, DeviceRiskLevel, DeviceRiskLevelCheck, ElevationAction, ElevationContext,
    ElevationRiskRule, ElevationSource, HookDeviceInfo, HookExecutionStatus, HookHostCapabilities,
    HookInput, HookOutcome, HookOutput, HookRuleInfo, HookRuntimeDescriptor, HookRuntimeKind,
    HookTargetFile, HookUserInfo, HttpGetPolicy, PowerShellHookPolicy, PowerShellRunAs,
    RiskCheckConfig, SignatureInfo, SignatureStatus, UserRiskLevel, WasmHookPolicy,
};

use super::*;

#[derive(Debug)]
struct AtomicClock {
    utc_micros: AtomicI64,
    mono_micros: AtomicU64,
}

impl AtomicClock {
    fn new(unix_secs: i64) -> Arc<Self> {
        Arc::new(Self {
            utc_micros: AtomicI64::new(unix_secs * 1_000_000),
            mono_micros: AtomicU64::new(1_000_000),
        })
    }

    fn advance_secs(&self, secs: u64) {
        let micros = secs * 1_000_000;
        self.mono_micros.fetch_add(micros, Ordering::SeqCst);
        let signed = i64::try_from(micros).unwrap_or(i64::MAX);
        self.utc_micros.fetch_add(signed, Ordering::SeqCst);
    }
}

impl Clock for AtomicClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.utc_micros.load(Ordering::SeqCst))
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.mono_micros.load(Ordering::SeqCst))
    }
}

struct StubRuntime {
    kind: HookRuntimeKind,
    sleep: Option<Duration>,
    response: Result<String, HookRuntimeError>,
    invoke_host_probe: bool,
}

impl StubRuntime {
    fn wasm_returning(output: &HookOutput) -> Self {
        Self {
            kind: HookRuntimeKind::Wasm,
            sleep: None,
            response: Ok(serde_json::to_string(output).unwrap()),
            invoke_host_probe: false,
        }
    }

    fn wasm_sleeping(sleep: Duration, output: &HookOutput) -> Self {
        Self {
            kind: HookRuntimeKind::Wasm,
            sleep: Some(sleep),
            response: Ok(serde_json::to_string(output).unwrap()),
            invoke_host_probe: false,
        }
    }
}

impl HookRuntime for StubRuntime {
    fn kind(&self) -> HookRuntimeKind {
        self.kind
    }

    fn invoke<'a>(
        &'a self,
        _policy: &'a HookRuntimeDescriptor,
        _input_json: &'a str,
        host: &'a HookHostBridge<'_>,
    ) -> HookFuture<'a> {
        let sleep = self.sleep;
        let response = self.response.clone();
        let probe = self.invoke_host_probe;
        Box::pin(async move {
            if probe {
                let _ = host.log(HookLogLevel::Info, "hook starting evaluation");
                let _ = host.get_setting("api_key");
                let _ = host.hash_file("/app/bin");
                let _ = host.http_get("https://api.corp.example/v1/score");
                let _ = host.show_dialog(HookDialogKind::Confirm, "Proceed?");
            }
            if let Some(delay) = sleep {
                tokio::time::sleep(delay).await;
            }
            response
        })
    }
}

fn valid_wasm_config(timeout_ms: u64, max_outcome: Option<HookOutcome>) -> DecisionHookConfig {
    DecisionHookConfig {
        id: "hook-1".to_owned(),
        runtime: HookRuntimeDescriptor::Wasm(WasmHookPolicy {
            module_path: "rules/decision.wasm".to_owned(),
            sha256: "b".repeat(64),
            capabilities: HookHostCapabilities {
                allow_log: true,
                allow_get_setting: true,
                allow_hash_file: true,
                allow_show_dialog: true,
                http_get: HttpGetPolicy {
                    enabled: true,
                    allowed_hosts: vec!["api.corp.example".to_owned()],
                    require_https: true,
                    max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
                },
            },
        }),
        sealed_settings: None,
        timeout_ms,
        fallback_outcome: HookOutcome::Block,
        max_outcome,
    }
}

fn sample_hook_input() -> HookInput {
    HookInput {
        target: HookTargetFile {
            path: r"C:\Program Files\Acme\setup.exe".to_owned(),
            file_name: "setup.exe".to_owned(),
            sha256: Some("c".repeat(64)),
            publisher: Some("Acme Corp".to_owned()),
            product: Some("Acme Setup".to_owned()),
            file_version: Some("1.0.0".to_owned()),
        },
        command_line: Some("setup.exe /quiet".to_owned()),
        parent_chain: Vec::new(),
        user: HookUserInfo {
            sid: "S-1-5-21-1001".to_owned(),
            name: "alice".to_owned(),
            groups: vec!["Developers".to_owned()],
            risk_level: UserRiskLevel::Low,
        },
        device: HookDeviceInfo {
            device_id: "dev-1".to_owned(),
            hostname: "WS-01".to_owned(),
            risk_level: DeviceRiskLevel::Low,
            is_corporate_network: true,
            network_zone: Some("corp-lan".to_owned()),
        },
        risk_results: Vec::new(),
        rule: HookRuleInfo {
            rule_id: "rule-1".to_owned(),
            rule_name: "Acme setup".to_owned(),
            base_action: ElevationAction::Elevate,
            max_outcome: HookOutcome::Elevate,
        },
    }
}

// ---------------------------------------------------------------------------
// Acceptance criteria: 10 s hook with 5 s timeout falls back to Block
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn hook_sleeping_10s_with_5s_timeout_falls_back_to_block() {
    let clock = AtomicClock::new(1_700_000_000);
    let runner = HookRunner::new(clock);
    let cfg = valid_wasm_config(DEFAULT_HOOK_TIMEOUT_MS, None);
    let runtime = StubRuntime::wasm_sleeping(
        Duration::from_secs(10),
        &HookOutput {
            outcome: HookOutcome::Elevate,
            message: None,
            run_as: None,
            annotations: BTreeMap::new(),
        },
    );
    let host = OfflineHookHost::default();

    let result = runner
        .execute(
            &runtime,
            &cfg,
            &ElevationAction::Elevate,
            &sample_hook_input(),
            &host,
        )
        .await;

    assert_eq!(result.status, HookExecutionStatus::TimedOut);
    assert_eq!(result.output.outcome, HookOutcome::Block);
    assert_eq!(result.event.status, HookExecutionStatus::TimedOut);
    assert_eq!(result.event.effective_outcome, HookOutcome::Block);
    assert!(result.event.detail.contains("5000 ms"));
}

// ---------------------------------------------------------------------------
// Acceptance criteria: hook returning Elevate on Passive rule yields Passive
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hook_returning_elevate_on_passive_rule_is_clamped_to_passive() {
    let clock = AtomicClock::new(1_700_000_000);
    let runner = HookRunner::new(clock);
    let cfg = valid_wasm_config(DEFAULT_HOOK_TIMEOUT_MS, Some(HookOutcome::Passive));
    let runtime = StubRuntime::wasm_returning(&HookOutput {
        outcome: HookOutcome::Elevate,
        message: Some("trying to elevate".to_owned()),
        run_as: None,
        annotations: BTreeMap::new(),
    });
    let host = OfflineHookHost::default();

    let result = runner
        .execute(
            &runtime,
            &cfg,
            &ElevationAction::Elevate,
            &sample_hook_input(),
            &host,
        )
        .await;

    assert_eq!(result.status, HookExecutionStatus::Clamped);
    assert!(result.was_clamped);
    assert_eq!(result.original_outcome, Some(HookOutcome::Elevate));
    assert_eq!(result.output.outcome, HookOutcome::Passive);
    assert_eq!(result.event.effective_outcome, HookOutcome::Passive);
}

#[tokio::test]
async fn hook_runner_handles_runtime_error_invalid_json_and_policy_denial() {
    let clock = AtomicClock::new(1_700_000_000);
    let runner = HookRunner::new(clock);
    let cfg = valid_wasm_config(DEFAULT_HOOK_TIMEOUT_MS, None);
    let host = OfflineHookHost::default();

    // Runtime error -> Block fallback.
    let err_rt = StubRuntime {
        kind: HookRuntimeKind::Wasm,
        sleep: None,
        response: Err(HookRuntimeError::ExecutionFailed("wasm trap".to_owned())),
        invoke_host_probe: false,
    };
    let err_res = runner
        .execute(
            &err_rt,
            &cfg,
            &ElevationAction::Elevate,
            &sample_hook_input(),
            &host,
        )
        .await;
    assert_eq!(err_res.status, HookExecutionStatus::RuntimeError);
    assert_eq!(err_res.output.outcome, HookOutcome::Block);

    // Invalid JSON -> Block fallback.
    let bad_json_rt = StubRuntime {
        kind: HookRuntimeKind::Wasm,
        sleep: None,
        response: Ok("{not valid json".to_owned()),
        invoke_host_probe: false,
    };
    let bad_res = runner
        .execute(
            &bad_json_rt,
            &cfg,
            &ElevationAction::Elevate,
            &sample_hook_input(),
            &host,
        )
        .await;
    assert_eq!(bad_res.status, HookExecutionStatus::InvalidOutput);
    assert_eq!(bad_res.output.outcome, HookOutcome::Block);

    // Runtime kind mismatch -> PolicyDenied -> Block fallback.
    let ps_rt = StubRuntime {
        kind: HookRuntimeKind::PowerShell,
        sleep: None,
        response: Ok(String::new()),
        invoke_host_probe: false,
    };
    let denied_res = runner
        .execute(
            &ps_rt,
            &cfg,
            &ElevationAction::Elevate,
            &sample_hook_input(),
            &host,
        )
        .await;
    assert_eq!(denied_res.status, HookExecutionStatus::PolicyDenied);
    assert_eq!(denied_res.output.outcome, HookOutcome::Block);
}

// ---------------------------------------------------------------------------
// Host capability bridge & PowerShell signer verification
// ---------------------------------------------------------------------------

#[test]
fn host_bridge_enforces_capabilities_allowlist_and_response_size() {
    let host = OfflineHookHost::default()
        .with_setting("hook-1", "token", "sealed-val")
        .with_file_hash("/app/bin", "deadbeef")
        .with_http_stub(
            "https://api.corp.example/v1/score",
            HttpGetResponse {
                status: 200,
                body: r#"{"score":90}"#.to_owned(),
            },
        )
        .with_http_stub(
            "https://api.corp.example/v1/huge",
            HttpGetResponse {
                status: 200,
                body: "x".repeat(128),
            },
        )
        .with_dialog(HookDialogResponse {
            accepted: true,
            input: Some("patching".to_owned()),
        });

    let caps = HookHostCapabilities {
        allow_log: true,
        allow_get_setting: true,
        allow_hash_file: true,
        allow_show_dialog: true,
        http_get: HttpGetPolicy {
            enabled: true,
            allowed_hosts: vec!["api.corp.example".to_owned()],
            require_https: true,
            max_response_bytes: 32,
        },
    };
    let bridge = HookHostBridge::new("hook-1", caps, &host);

    bridge.log(HookLogLevel::Info, "hello").unwrap();
    assert_eq!(bridge.captured_logs().len(), 1);
    assert_eq!(
        bridge.get_setting("token").unwrap(),
        Some("sealed-val".to_owned())
    );
    assert_eq!(bridge.hash_file("/app/bin").unwrap(), "deadbeef");
    assert_eq!(
        bridge
            .http_get("https://api.corp.example/v1/score")
            .unwrap()
            .status,
        200
    );
    assert!(matches!(
        bridge.http_get("https://evil.example/steal"),
        Err(HookHostError::HostCheck(_))
    ));
    assert!(matches!(
        bridge.http_get("https://api.corp.example/v1/huge"),
        Err(HookHostError::ResponseTooLarge {
            limit: 32,
            actual: 128
        })
    ));
    assert!(
        bridge
            .show_dialog(HookDialogKind::Justification, "Why?")
            .unwrap()
            .accepted
    );

    // Denied capabilities when disabled.
    let locked = HookHostBridge::new(
        "hook-1",
        HookHostCapabilities {
            allow_log: false,
            allow_get_setting: false,
            allow_hash_file: false,
            allow_show_dialog: false,
            http_get: HttpGetPolicy::default(),
        },
        &host,
    );
    assert!(matches!(
        locked.log(HookLogLevel::Warn, "no"),
        Err(HookHostError::CapabilityDenied("log"))
    ));
    assert!(matches!(
        locked.get_setting("token"),
        Err(HookHostError::CapabilityDenied("get_setting"))
    ));
    assert!(matches!(
        locked.hash_file("/app/bin"),
        Err(HookHostError::CapabilityDenied("hash_file"))
    ));
    assert!(matches!(
        locked.show_dialog(HookDialogKind::Info, "no"),
        Err(HookHostError::CapabilityDenied("show_dialog"))
    ));
}

#[test]
fn powershell_signer_verification_enforces_trusted_publisher_and_constrained_mode() {
    let ps_policy = PowerShellHookPolicy {
        script_path: "hook.ps1".to_owned(),
        sha256: "d".repeat(64),
        trusted_publishers: vec!["CN=Corp IT Signing".to_owned()],
        run_as: PowerShellRunAs::User,
        constrained_language: true,
    };

    assert!(verify_powershell_signer(&ps_policy, Some("cn=corp it signing")).is_ok());
    assert!(matches!(
        verify_powershell_signer(&ps_policy, None),
        Err(HookRuntimeError::UntrustedPublisher(_))
    ));
    assert!(matches!(
        verify_powershell_signer(&ps_policy, Some("CN=Unknown")),
        Err(HookRuntimeError::UntrustedPublisher(_))
    ));

    let unconstrained = PowerShellHookPolicy {
        constrained_language: false,
        ..ps_policy
    };
    assert_eq!(
        verify_powershell_signer(&unconstrained, Some("CN=Corp IT Signing")),
        Err(HookRuntimeError::UnconstrainedPowerShell)
    );
}

// ---------------------------------------------------------------------------
// Offline test harness (`pal hook test --context ctx.json --hook ...`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn offline_hook_test_harness_returns_outcome_and_captured_logs() {
    let clock = AtomicClock::new(1_700_000_000);
    let cfg = valid_wasm_config(DEFAULT_HOOK_TIMEOUT_MS, None);
    let mut rt = StubRuntime::wasm_returning(&HookOutput {
        outcome: HookOutcome::CustomToken("dev_debugger".to_owned()),
        message: Some("downgraded to dev token".to_owned()),
        run_as: None,
        annotations: BTreeMap::new(),
    });
    rt.invoke_host_probe = true;

    let host = OfflineHookHost::default()
        .with_setting("hook-1", "api_key", "secret")
        .with_file_hash("/app/bin", "1234")
        .with_http_stub(
            "https://api.corp.example/v1/score",
            HttpGetResponse {
                status: 200,
                body: "ok".to_owned(),
            },
        )
        .with_dialog(HookDialogResponse {
            accepted: true,
            input: None,
        });

    let ctx_json = serde_json::to_string(&sample_hook_input()).unwrap();
    let res = run_offline_hook_test(
        clock,
        &rt,
        &cfg,
        &ElevationAction::Elevate,
        &ctx_json,
        &host,
    )
    .await
    .unwrap();

    assert_eq!(res.status, HookExecutionStatus::Completed);
    assert!(!res.was_clamped);
    assert_eq!(
        res.outcome,
        HookOutcome::CustomToken("dev_debugger".to_owned())
    );
    assert_eq!(res.logs.len(), 1);
    assert_eq!(res.logs[0].message, "hook starting evaluation");
}

// ---------------------------------------------------------------------------
// Coordinator: Device risk TTL cache & active JIT revocation on High risk
// ---------------------------------------------------------------------------

#[tokio::test]
async fn high_device_risk_denies_all_elevation_and_revokes_active_jit_grants() {
    let clock = AtomicClock::new(1_700_000_000);
    let coordinator = ElevationRiskCoordinator::new(Arc::clone(&clock) as Arc<dyn Clock>, 60);
    let terminator = RecordingTerminator::new();
    let sink = MemoryRiskEventSink::default();
    let host = OfflineHookHost::default();

    // Register two active JIT grants: one with kill_on_expiry=true, one false.
    coordinator.register_jit_grant(ActiveJitGrant {
        grant_id: "jit-1".to_owned(),
        user_sid: "S-1-5-21-1001".to_owned(),
        target_pids: vec![4201, 4202],
        kill_on_expiry: true,
    });
    coordinator.register_jit_grant(ActiveJitGrant {
        grant_id: "jit-2".to_owned(),
        user_sid: "S-1-5-21-1001".to_owned(),
        target_pids: vec![5100],
        kill_on_expiry: false,
    });
    assert_eq!(coordinator.active_jit_grants(), 2);

    // Medium update does NOT revoke active grants.
    let med =
        coordinator.apply_device_risk_update(DeviceRiskLevel::Medium, "check-in", &terminator);
    assert!(med.is_none());
    assert_eq!(coordinator.active_jit_grants(), 2);
    assert!(!coordinator.device_risk_snapshot().is_stale);

    // Advance past TTL -> snapshot reports stale.
    clock.advance_secs(61);
    assert!(coordinator.device_risk_snapshot().is_stale);

    // High risk update immediately revokes ALL active JIT grants and kills kill_on_expiry trees.
    let rev = coordinator
        .apply_device_risk_update(DeviceRiskLevel::High, "xdr-api", &terminator)
        .expect("high risk must revoke JIT grants");
    assert_eq!(rev.revoked_grant_ids, vec!["jit-1", "jit-2"]);
    assert_eq!(rev.terminated_pids, vec![4201, 4202]);
    assert_eq!(terminator.terminated_pids(), vec![4201, 4202]);
    assert_eq!(coordinator.active_jit_grants(), 0);

    // Subsequent elevation attempt is denied even if request context claims Low risk,
    // and decision hook is NOT executed on a denied chain.
    let rule = ElevationRiskRule {
        rule_id: "r-elev".to_owned(),
        rule_name: "Auto elevate".to_owned(),
        source: ElevationSource::OnDemand,
        base_action: ElevationAction::Elevate,
        risk_checks: vec![
            RiskCheckConfig::DenyOsShells(DenyOsShellsCheck::default()),
            RiskCheckConfig::DeviceRiskLevel(DeviceRiskLevelCheck::default()),
        ],
        decision_hook: Some(valid_wasm_config(DEFAULT_HOOK_TIMEOUT_MS, None)),
    };
    let mut ctx = ElevationContext {
        source: ElevationSource::OnDemand,
        target_file_name: "installer.exe".to_owned(),
        signature: SignatureInfo {
            status: SignatureStatus::ValidEmbedded,
            chain_valid: true,
            ..SignatureInfo::default()
        },
        device_risk: DeviceRiskLevel::Low,
        ..ElevationContext::default()
    };
    let rt = StubRuntime::wasm_returning(&HookOutput {
        outcome: HookOutcome::Elevate,
        message: None,
        run_as: None,
        annotations: BTreeMap::new(),
    });

    let eval = coordinator
        .evaluate(
            &rule,
            &mut ctx,
            Some(sample_hook_input()),
            Some(&rt),
            &host,
            &terminator,
            &sink,
        )
        .await;

    assert_eq!(eval.chain.effective_action, ElevationAction::Deny);
    assert_eq!(eval.final_outcome, HookOutcome::Block);
    assert!(eval.hook_result.is_none());
    assert_eq!(sink.events().len(), 1);
    assert_eq!(sink.events()[0].risk_results.len(), 2);

    // Lower risk back to Low -> hook runs and completes.
    let _ = coordinator.apply_device_risk_update(DeviceRiskLevel::Low, "manual", &terminator);
    ctx.device_risk = DeviceRiskLevel::Low;
    let allowed = coordinator
        .evaluate(
            &rule,
            &mut ctx,
            Some(sample_hook_input()),
            Some(&rt),
            &host,
            &terminator,
            &sink,
        )
        .await;
    assert_eq!(allowed.chain.effective_action, ElevationAction::Elevate);
    assert_eq!(allowed.final_outcome, HookOutcome::Elevate);
    assert!(allowed.hook_result.is_some());
    assert_eq!(sink.events().len(), 2);

    // Terminator error path is captured in JitRevocationReport without panicking.
    let failing_term = RecordingTerminator::failing_on(9999);
    coordinator.register_jit_grant(ActiveJitGrant {
        grant_id: "jit-3".to_owned(),
        user_sid: "S-1-5-21-1001".to_owned(),
        target_pids: vec![9999],
        kill_on_expiry: true,
    });
    let err_rev = coordinator
        .apply_device_risk_update(DeviceRiskLevel::High, "xdr-api", &failing_term)
        .unwrap();
    assert_eq!(err_rev.termination_errors.len(), 1);
}
