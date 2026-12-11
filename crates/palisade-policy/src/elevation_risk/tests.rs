//! Unit tests for pre-elevation risk checks, local reputation, decision hook
//! policy contracts, and the strict restrictiveness linter (#157).

use std::collections::BTreeMap;

use super::*;

fn valid_sha256() -> String {
    "a".repeat(64)
}

fn clean_signed_ctx() -> ElevationContext {
    ElevationContext {
        source: ElevationSource::OnDemand,
        target_path: r"C:\Program Files\Acme\installer.exe".to_owned(),
        target_file_name: "installer.exe".to_owned(),
        signature: SignatureInfo {
            status: SignatureStatus::ValidEmbedded,
            chain_valid: true,
            revocation: RevocationCheckState::Good,
            publisher: Some("Acme Corp".to_owned()),
        },
        motw_zone: Some(MotwZone::LocalMachine),
        origin_tag: Some(OriginTag::Local),
        target_user_writable: false,
        writable_side_by_side_files: Vec::new(),
        device_risk: DeviceRiskLevel::Low,
        recent_detections: Vec::new(),
        antimalware_unhealthy: false,
        vulnerability: None,
        reputation_score: Some(85),
        local_reputation: LocalReputationSignals {
            signature: LocalSignatureSignal::KnownPublisher,
            source: LocalSourceKind::TrustedUpdater,
            installer: InstallerTrust::TrustedAdmin,
            os_reputation: None,
        },
        idp_user_risk: UserRiskLevel::Low,
        server_user_risk: UserRiskLevel::Low,
        user_elevations_last_hour: 1,
        time: Some(EvaluationTimeUtc {
            weekday: Weekday::Wed,
            minute_of_day_utc: 10 * 60,
        }),
        network: NetworkStatus {
            is_corporate: true,
            zone: Some("corp-lan".to_owned()),
        },
    }
}

fn valid_wasm_hook() -> DecisionHookConfig {
    DecisionHookConfig {
        id: "corp-hook".to_owned(),
        runtime: HookRuntimeDescriptor::Wasm(WasmHookPolicy {
            module_path: "hooks/decision.wasm".to_owned(),
            sha256: valid_sha256(),
            capabilities: HookHostCapabilities {
                allow_log: true,
                allow_get_setting: true,
                allow_hash_file: true,
                allow_show_dialog: true,
                http_get: HttpGetPolicy {
                    enabled: true,
                    allowed_hosts: vec![
                        "api.corp.example".to_owned(),
                        "*.reputation.example".to_owned(),
                    ],
                    require_https: true,
                    max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
                },
            },
        }),
        sealed_settings: Some(SealedHookSettings {
            scheme: SettingsSealScheme::AgentDeviceKey,
            key_id: "device-key-v1".to_owned(),
            ciphertext_b64: "ZW5jcnlwdGVk".to_owned(),
        }),
        timeout_ms: DEFAULT_HOOK_TIMEOUT_MS,
        fallback_outcome: HookOutcome::Block,
        max_outcome: None,
    }
}

// ---------------------------------------------------------------------------
// 1. deny_os_shells
// ---------------------------------------------------------------------------

#[test]
fn deny_os_shells_blocks_powershell_on_demand_by_default() {
    let check = DenyOsShellsCheck::default();
    let mut ctx = clean_signed_ctx();
    ctx.source = ElevationSource::OnDemand;
    ctx.target_path = r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE".to_owned();
    ctx.target_file_name = String::new();

    let result = check.evaluate_detailed(&ctx);
    assert_eq!(result.check_id, "deny_os_shells");
    assert_eq!(result.verdict, RiskVerdict::Deny);
    assert!(result.evidence.contains("deny_os_shells"));
    assert!(result.evidence.contains("powershell.exe"));
    assert_eq!(
        result.annotations.get("matched_binary").map(String::as_str),
        Some("powershell.exe")
    );
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);
}

#[test]
fn deny_os_shells_sources_extra_targets_and_benign_app() {
    let check = DenyOsShellsCheck {
        extra_targets: vec!["CustomAdminTool.exe".to_owned()],
        outcome: RiskVerdict::Escalate(EscalateTarget::Request),
        ..DenyOsShellsCheck::default()
    };

    // Automatic source is skipped by default.
    let mut auto_ctx = clean_signed_ctx();
    auto_ctx.source = ElevationSource::Automatic;
    auto_ctx.target_file_name = "cmd.exe".to_owned();
    assert_eq!(check.evaluate(&auto_ctx), RiskVerdict::Pass);

    // Extra target matched for self-service.
    let mut extra_ctx = clean_signed_ctx();
    extra_ctx.source = ElevationSource::SelfService;
    extra_ctx.target_file_name = "customadmintool.exe".to_owned();
    assert_eq!(
        check.evaluate(&extra_ctx),
        RiskVerdict::Escalate(EscalateTarget::Request)
    );

    // Benign app passes for request source.
    let mut benign_ctx = clean_signed_ctx();
    benign_ctx.source = ElevationSource::Request;
    assert_eq!(check.evaluate(&benign_ctx), RiskVerdict::Pass);
    assert_eq!(normalized_basename("/usr/bin/BASH "), "bash");
}

// ---------------------------------------------------------------------------
// 2. signature_required
// ---------------------------------------------------------------------------

#[test]
fn signature_required_valid_invalid_catalog_chain_and_revocation() {
    let check = SignatureRequiredCheck::default();
    let mut ctx = clean_signed_ctx();

    // Valid embedded + chain + good revocation -> Pass.
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    // Unsigned -> Deny.
    ctx.signature.status = SignatureStatus::Unsigned;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // Invalid -> Deny.
    ctx.signature.status = SignatureStatus::Invalid;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // Revoked status -> Deny.
    ctx.signature.status = SignatureStatus::Revoked;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // Catalog-signed allowed by default, denied when disabled.
    ctx.signature.status = SignatureStatus::ValidCatalog;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);
    let no_cat = SignatureRequiredCheck {
        allow_catalog_signed: false,
        ..SignatureRequiredCheck::default()
    };
    assert_eq!(no_cat.evaluate(&ctx), RiskVerdict::Deny);

    // Broken chain denied when require_valid_chain=true.
    ctx.signature.status = SignatureStatus::ValidEmbedded;
    ctx.signature.chain_valid = false;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // Revocation checked: Revoked, NetworkFailure, CacheMiss, NotChecked.
    ctx.signature.chain_valid = true;
    ctx.signature.revocation = RevocationCheckState::Revoked;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // Network failure defaults to fail_closed -> Deny.
    ctx.signature.revocation = RevocationCheckState::NetworkFailure;
    let res = check.evaluate_detailed(&ctx);
    assert_eq!(res.verdict, RiskVerdict::Deny);
    assert!(res.evidence.contains("fail_closed"));

    // CacheMiss and NotChecked also fail closed.
    ctx.signature.revocation = RevocationCheckState::CacheMiss;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);
    ctx.signature.revocation = RevocationCheckState::NotChecked;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // FailOpen passes with warning annotation on network failure.
    let fail_open = SignatureRequiredCheck {
        check_revocation: RevocationMode::Online,
        revocation_network_failure: RevocationNetworkFailure::FailOpen,
        ..SignatureRequiredCheck::default()
    };
    ctx.signature.revocation = RevocationCheckState::NetworkFailure;
    let open_res = fail_open.evaluate_detailed(&ctx);
    assert_eq!(open_res.verdict, RiskVerdict::Pass);
    assert!(open_res.annotations.contains_key("revocation_warning"));

    // Revocation Off ignores network failure.
    let rev_off = SignatureRequiredCheck {
        check_revocation: RevocationMode::Off,
        ..SignatureRequiredCheck::default()
    };
    assert_eq!(rev_off.evaluate(&ctx), RiskVerdict::Pass);
}

// ---------------------------------------------------------------------------
// 3. provenance
// ---------------------------------------------------------------------------

#[test]
fn provenance_motw_internet_removable_and_network_share() {
    let check = ProvenanceCheck {
        network_share_outcome: RiskVerdict::Deny,
        ..ProvenanceCheck::default()
    };

    // Local passes.
    let mut ctx = clean_signed_ctx();
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    // Internet MOTW triggers JustificationAndMfa by default.
    ctx.motw_zone = Some(MotwZone::Internet);
    assert_eq!(
        check.evaluate(&ctx),
        RiskVerdict::Escalate(EscalateTarget::JustificationAndMfa)
    );

    // Restricted MOTW also triggers internet_outcome.
    ctx.motw_zone = Some(MotwZone::Restricted);
    assert_eq!(
        check.evaluate(&ctx),
        RiskVerdict::Escalate(EscalateTarget::JustificationAndMfa)
    );

    // Origin tag Internet + Removable + NetworkShare (picks most restrictive when combined).
    ctx.motw_zone = Some(MotwZone::LocalMachine);
    ctx.origin_tag = Some(OriginTag::Internet);
    assert_eq!(
        check.evaluate(&ctx),
        RiskVerdict::Escalate(EscalateTarget::JustificationAndMfa)
    );

    ctx.origin_tag = Some(OriginTag::Removable);
    assert_eq!(
        check.evaluate(&ctx),
        RiskVerdict::Escalate(EscalateTarget::JustificationAndMfa)
    );

    // Share-hosted triggers configured outcome (Deny), winning over MOTW escalate.
    ctx.motw_zone = Some(MotwZone::Internet);
    ctx.origin_tag = Some(OriginTag::NetworkShare);
    let combined = check.evaluate_detailed(&ctx);
    assert_eq!(combined.verdict, RiskVerdict::Deny);
    assert!(combined.evidence.contains("origin_network_share"));
}

// ---------------------------------------------------------------------------
// 4. user_writable_location
// ---------------------------------------------------------------------------

#[test]
fn user_writable_location_target_and_side_by_side() {
    let check = UserWritableLocationCheck::default();
    let mut ctx = clean_signed_ctx();
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    ctx.target_user_writable = true;
    let res = check.evaluate_detailed(&ctx);
    assert_eq!(
        res.verdict,
        RiskVerdict::Downgrade(DowngradeTarget::LaunchFromProtectedCopy)
    );
    assert!(res.evidence.contains("target binary"));

    ctx.writable_side_by_side_files = vec!["plugin.dll".to_owned()];
    let both = check.evaluate_detailed(&ctx);
    assert!(both.evidence.contains("target and 1 side-by-side"));

    ctx.target_user_writable = false;
    let sxs_only = check.evaluate_detailed(&ctx);
    assert!(sxs_only.evidence.contains("plugin.dll"));
}

// ---------------------------------------------------------------------------
// 5. device_risk_level
// ---------------------------------------------------------------------------

#[test]
fn device_risk_level_low_medium_and_high_revokes_jit() {
    let check = DeviceRiskLevelCheck::default();
    let mut ctx = clean_signed_ctx();

    ctx.device_risk = DeviceRiskLevel::Low;
    let low = check.evaluate_detailed(&ctx);
    assert_eq!(low.verdict, RiskVerdict::Pass);
    assert!(!low.revoke_active_jit);

    ctx.device_risk = DeviceRiskLevel::Medium;
    let med = check.evaluate_detailed(&ctx);
    assert_eq!(med.verdict, RiskVerdict::Escalate(EscalateTarget::Mfa));
    assert!(!med.revoke_active_jit);

    ctx.device_risk = DeviceRiskLevel::High;
    let high = check.evaluate_detailed(&ctx);
    assert_eq!(high.verdict, RiskVerdict::Deny);
    assert!(high.revoke_active_jit);
    assert_eq!(
        high.annotations.get("device_risk").map(String::as_str),
        Some("high")
    );
}

// ---------------------------------------------------------------------------
// 6. recent_detections
// ---------------------------------------------------------------------------

#[test]
fn recent_detections_window_and_unhealthy_antimalware() {
    let check = RecentDetectionsCheck::default();
    let mut ctx = clean_signed_ctx();

    // Detection older than 7 days passes.
    ctx.recent_detections.push(DetectionRecord {
        source: DetectionSource::ServerDetectionFeed,
        age_days: 10,
        summary: "old alert".to_owned(),
    });
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    // Detection within 7 days triggers outcome.
    ctx.recent_detections.push(DetectionRecord {
        source: DetectionSource::LocalAntimalware,
        age_days: 7,
        summary: "recent malware".to_owned(),
    });
    let res = check.evaluate_detailed(&ctx);
    assert_eq!(res.verdict, RiskVerdict::Deny);
    assert_eq!(
        res.annotations
            .get("recent_detection_count")
            .map(String::as_str),
        Some("1")
    );

    // No recent detections, but unhealthy antimalware triggers drop_admin when configured.
    ctx.recent_detections.clear();
    ctx.antimalware_unhealthy = true;
    let drop_check = RecentDetectionsCheck {
        outcome: RiskVerdict::Downgrade(DowngradeTarget::DropAdmin),
        ..RecentDetectionsCheck::default()
    };
    assert_eq!(
        drop_check.evaluate(&ctx),
        RiskVerdict::Downgrade(DowngradeTarget::DropAdmin)
    );
}

// ---------------------------------------------------------------------------
// 7. vulnerability_context
// ---------------------------------------------------------------------------

#[test]
fn vulnerability_context_cvss_threshold_and_serde() {
    let check = VulnerabilityContextCheck::default();
    let mut ctx = clean_signed_ctx();

    // Absent vulnerability data passes without auto-granting.
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    // Below threshold passes with annotation.
    ctx.vulnerability = Some(VulnerabilityInfo {
        max_cvss: CvssScore::from_f64(6.9).unwrap(),
        cve_ids: vec![],
    });
    let below = check.evaluate_detailed(&ctx);
    assert_eq!(below.verdict, RiskVerdict::Pass);
    assert!(!below.disable_auto_approval);
    assert!(!below.approver_warning);
    assert_eq!(
        below.annotations.get("max_cvss").map(String::as_str),
        Some("6.9")
    );

    // At or above 7.0 disables auto-approval and warns approver.
    ctx.vulnerability = Some(VulnerabilityInfo {
        max_cvss: CvssScore::from_f64(7.0).unwrap(),
        cve_ids: vec!["CVE-2026-0001".to_owned()],
    });
    let high = check.evaluate_detailed(&ctx);
    assert_eq!(high.verdict, RiskVerdict::Escalate(EscalateTarget::Request));
    assert!(high.disable_auto_approval);
    assert!(high.approver_warning);
    assert_eq!(
        high.annotations
            .get("approval_queue_status")
            .map(String::as_str),
        Some("red")
    );
    assert_eq!(
        high.annotations.get("cve_ids").map(String::as_str),
        Some("CVE-2026-0001")
    );

    // CvssScore bounds & JSON round-trip.
    assert!(CvssScore::from_tenths(101).is_none());
    assert!(CvssScore::from_f64(-0.1).is_none());
    assert!(CvssScore::from_f64(10.1).is_none());
    assert!(CvssScore::from_f64(f64::NAN).is_none());
    let score = CvssScore::from_f64(9.8).unwrap();
    assert_eq!(score.as_tenths(), 98);
    let json = serde_json::to_string(&score).unwrap();
    let back: CvssScore = serde_json::from_str(&json).unwrap();
    assert_eq!(back, score);
    assert!(serde_json::from_str::<CvssScore>("11.5").is_err());
}

// ---------------------------------------------------------------------------
// 8. reputation
// ---------------------------------------------------------------------------

#[test]
fn reputation_unknown_low_and_high_never_grants() {
    let check = ReputationCheck::default();
    let mut ctx = clean_signed_ctx();

    // Unknown defaults to pass + informational annotation.
    ctx.reputation_score = None;
    let unknown = check.evaluate_detailed(&ctx);
    assert_eq!(unknown.verdict, RiskVerdict::Pass);
    assert_eq!(
        unknown.annotations.get("reputation").map(String::as_str),
        Some("unknown")
    );

    // Below threshold escalates.
    ctx.reputation_score = Some(25);
    let low = check.evaluate_detailed(&ctx);
    assert_eq!(low.verdict, RiskVerdict::Escalate(EscalateTarget::Request));
    assert_eq!(
        low.annotations.get("reputation_score").map(String::as_str),
        Some("25")
    );

    // Above threshold passes (never grants on its own).
    ctx.reputation_score = Some(95);
    let high = check.evaluate_detailed(&ctx);
    assert_eq!(high.verdict, RiskVerdict::Pass);
    assert_eq!(
        high.annotations.get("reputation_score").map(String::as_str),
        Some("95")
    );
}

// ---------------------------------------------------------------------------
// 9. local_reputation_score
// ---------------------------------------------------------------------------

#[test]
fn local_reputation_scoring_bands_and_signals() {
    // High band (7–10): KnownPublisher(4) + OsImage(4) + TrustedAdmin(2) + Trusted(1) -> clamped 10.
    let high = LocalReputationScore::compute(LocalReputationSignals {
        signature: LocalSignatureSignal::KnownPublisher,
        source: LocalSourceKind::OsImage,
        installer: InstallerTrust::TrustedAdmin,
        os_reputation: Some(OsReputationVerdict::Trusted),
    });
    assert_eq!(high.score, 10);
    assert_eq!(high.band, LocalReputationBand::High);
    assert!(high.summary().contains("score=10/10 band=high"));

    // Medium band (5–6): UnknownValidPublisher(2) + Distributor(3) + StandardUser(0) + Unknown(0) = 5.
    let med = LocalReputationScore::compute(LocalReputationSignals {
        signature: LocalSignatureSignal::UnknownValidPublisher,
        source: LocalSourceKind::Distributor,
        installer: InstallerTrust::StandardUser,
        os_reputation: Some(OsReputationVerdict::Unknown),
    });
    assert_eq!(med.score, 5);
    assert_eq!(med.band, LocalReputationBand::Medium);

    // Low band (0–4) with negative clamping: Unsigned(0) + Internet(0) + Unknown(0) + Untrusted(-3) -> 0.
    let low = LocalReputationScore::compute(LocalReputationSignals {
        signature: LocalSignatureSignal::UnsignedOrInvalid,
        source: LocalSourceKind::Internet,
        installer: InstallerTrust::Unknown,
        os_reputation: Some(OsReputationVerdict::Untrusted),
    });
    assert_eq!(low.score, 0);
    assert_eq!(low.band, LocalReputationBand::Low);

    // Cover remaining source kinds.
    assert_eq!(LocalSourceKind::LocalInstall.points(), 2);
    assert_eq!(LocalSourceKind::PreExisting.points(), 2);
    assert_eq!(LocalSourceKind::NetworkShare.points(), 1);
    assert_eq!(LocalSourceKind::Unknown.points(), 1);
    assert_eq!(LocalSourceKind::Removable.points(), 0);
    assert_eq!(LocalSourceKind::TrustedUpdater.points(), 3);

    // Check integration across all three bands.
    let check = LocalReputationScoreCheck::default();
    let mut ctx = clean_signed_ctx();
    let high_res = check.evaluate_detailed(&ctx);
    assert_eq!(high_res.verdict, RiskVerdict::Pass);
    assert_eq!(
        high_res
            .annotations
            .get("local_reputation_band")
            .map(String::as_str),
        Some("high")
    );

    ctx.local_reputation = LocalReputationSignals {
        signature: LocalSignatureSignal::KnownPublisher,
        source: LocalSourceKind::LocalInstall,
        installer: InstallerTrust::StandardUser,
        os_reputation: None,
    };
    let med_res = check.evaluate_detailed(&ctx);
    assert_eq!(
        med_res.verdict,
        RiskVerdict::Escalate(EscalateTarget::Justification)
    );

    ctx.local_reputation = LocalReputationSignals::default();
    let low_res = check.evaluate_detailed(&ctx);
    assert_eq!(
        low_res.verdict,
        RiskVerdict::Escalate(EscalateTarget::Request)
    );
}

// ---------------------------------------------------------------------------
// 10. user_risk
// ---------------------------------------------------------------------------

#[test]
fn user_risk_takes_max_of_idp_and_server() {
    let check = UserRiskCheck::default();
    let mut ctx = clean_signed_ctx();
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    ctx.idp_user_risk = UserRiskLevel::Medium;
    ctx.server_user_risk = UserRiskLevel::Low;
    assert_eq!(
        check.evaluate(&ctx),
        RiskVerdict::Escalate(EscalateTarget::Mfa)
    );

    ctx.server_user_risk = UserRiskLevel::High;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);
}

// ---------------------------------------------------------------------------
// 11. rate_limit
// ---------------------------------------------------------------------------

#[test]
fn rate_limit_defaults_to_30_per_hour_escalate_request() {
    let check = RateLimitCheck::default();
    let mut ctx = clean_signed_ctx();

    ctx.user_elevations_last_hour = 29;
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    ctx.user_elevations_last_hour = 30;
    let res = check.evaluate_detailed(&ctx);
    assert_eq!(res.verdict, RiskVerdict::Escalate(EscalateTarget::Request));
    assert_eq!(
        res.annotations
            .get("user_elevations_last_hour")
            .map(String::as_str),
        Some("30")
    );
}

// ---------------------------------------------------------------------------
// 12. time_and_network
// ---------------------------------------------------------------------------

#[test]
fn time_and_network_schedule_overnight_corporate_and_zones() {
    let check = TimeAndNetworkCheck {
        schedule: Some(TimeWindow {
            allowed_days: vec![Weekday::Mon, Weekday::Wed],
            start_minute_utc: 8 * 60,
            end_minute_utc: 18 * 60,
        }),
        require_corporate_network: true,
        allowed_network_zones: vec!["corp-lan".to_owned()],
        on_violation: RiskVerdict::Deny,
    };

    // Valid Wednesday 10:00 UTC on corp-lan passes.
    let mut ctx = clean_signed_ctx();
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Pass);

    // Wrong weekday fails.
    ctx.time = Some(EvaluationTimeUtc {
        weekday: Weekday::Sun,
        minute_of_day_utc: 10 * 60,
    });
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // Outside time window fails.
    ctx.time = Some(EvaluationTimeUtc {
        weekday: Weekday::Wed,
        minute_of_day_utc: 20 * 60,
    });
    assert_eq!(check.evaluate(&ctx), RiskVerdict::Deny);

    // Missing trusted time fails closed.
    ctx.time = None;
    let missing = check.evaluate_detailed(&ctx);
    assert_eq!(missing.verdict, RiskVerdict::Deny);
    assert!(missing.evidence.contains("trusted time unavailable"));

    // Non-corporate network and wrong zone fail.
    ctx.time = Some(EvaluationTimeUtc {
        weekday: Weekday::Wed,
        minute_of_day_utc: 10 * 60,
    });
    ctx.network = NetworkStatus {
        is_corporate: false,
        zone: Some("coffee-shop".to_owned()),
    };
    let net_fail = check.evaluate_detailed(&ctx);
    assert_eq!(net_fail.verdict, RiskVerdict::Deny);
    assert!(net_fail.evidence.contains("not on corporate network"));
    assert!(net_fail.evidence.contains("network zone not allowlisted"));

    // Overnight wrap window (22:00..06:00).
    let overnight = TimeWindow {
        allowed_days: Vec::new(),
        start_minute_utc: 22 * 60,
        end_minute_utc: 6 * 60,
    };
    assert!(overnight.contains(Weekday::Fri, 23 * 60));
    assert!(overnight.contains(Weekday::Sat, 2 * 60));
    assert!(!overnight.contains(Weekday::Sat, 12 * 60));
}

// ---------------------------------------------------------------------------
// Ordered chain evaluation
// ---------------------------------------------------------------------------

#[test]
fn evaluate_chain_records_every_check_and_tightens_monotonically() {
    let rule = ElevationRiskRule {
        rule_id: "rule-1".to_owned(),
        rule_name: "Developer installer".to_owned(),
        source: ElevationSource::OnDemand,
        base_action: ElevationAction::Elevate,
        risk_checks: vec![
            RiskCheckConfig::DenyOsShells(DenyOsShellsCheck::default()),
            RiskCheckConfig::SignatureRequired(SignatureRequiredCheck::default()),
            RiskCheckConfig::Provenance(ProvenanceCheck::default()),
            RiskCheckConfig::UserWritableLocation(UserWritableLocationCheck::default()),
            RiskCheckConfig::DeviceRiskLevel(DeviceRiskLevelCheck::default()),
            RiskCheckConfig::RecentDetections(RecentDetectionsCheck::default()),
            RiskCheckConfig::VulnerabilityContext(VulnerabilityContextCheck::default()),
            RiskCheckConfig::Reputation(ReputationCheck::default()),
            RiskCheckConfig::LocalReputationScore(LocalReputationScoreCheck::default()),
            RiskCheckConfig::UserRisk(UserRiskCheck::default()),
            RiskCheckConfig::RateLimit(RateLimitCheck::default()),
            RiskCheckConfig::TimeAndNetwork(TimeAndNetworkCheck::default()),
        ],
        decision_hook: None,
    };

    let mut ctx = clean_signed_ctx();
    ctx.target_user_writable = true;
    ctx.motw_zone = Some(MotwZone::Internet);
    ctx.vulnerability = Some(VulnerabilityInfo {
        max_cvss: CvssScore::from_f64(8.1).unwrap(),
        cve_ids: vec!["CVE-2026-9999".to_owned()],
    });

    let outcome = rule.evaluate_risk_checks(&ctx);
    assert_eq!(outcome.risk_results.len(), 12);
    assert!(outcome.protected_copy_required);
    assert!(outcome.disable_auto_approval);
    assert!(outcome.approver_warning);
    assert!(!outcome.revoke_active_jit);
    assert_eq!(outcome.effective_action, ElevationAction::RequestApproval);
    assert!(outcome.denial_message.is_none());

    // Now set device risk high -> Deny + revoke_active_jit + denial_message naming check.
    ctx.device_risk = DeviceRiskLevel::High;
    let denied = rule.evaluate_risk_checks(&ctx);
    assert_eq!(denied.risk_results.len(), 12);
    assert_eq!(denied.effective_action, ElevationAction::Deny);
    assert!(denied.revoke_active_jit);
    let msg = denied.denial_message.expect("denial message");
    assert!(msg.contains("device_risk_level"));

    // Base action Deny with passing checks still reports denial_message.
    let base_denied = evaluate_chain(&ElevationAction::Deny, &[], &clean_signed_ctx());
    assert_eq!(base_denied.effective_action, ElevationAction::Deny);
    assert!(base_denied.denial_message.is_some());
}

// ---------------------------------------------------------------------------
// Decision hook clamping & HTTP allowlist
// ---------------------------------------------------------------------------

#[test]
fn hook_clamping_prevents_widening_elevate_on_passive_rule() {
    let max_out = effective_max_outcome(&ElevationAction::Passive, None);
    assert_eq!(max_out, HookOutcome::Passive);

    // Even if someone misconfigured max_outcome=Elevate on a Passive rule, effective_max stays Passive.
    assert_eq!(
        effective_max_outcome(&ElevationAction::Passive, Some(&HookOutcome::Elevate)),
        HookOutcome::Passive
    );
    // Tightening max_outcome=Passive on an Elevate rule honours Passive.
    assert_eq!(
        effective_max_outcome(&ElevationAction::Elevate, Some(&HookOutcome::Passive)),
        HookOutcome::Passive
    );

    // Hook returning Elevate on Passive rule clamps to Passive.
    let raw = HookOutput {
        outcome: HookOutcome::Elevate,
        message: Some("try elevate".to_owned()),
        run_as: None,
        annotations: BTreeMap::new(),
    };
    let clamped = clamp_hook_output(raw, &HookOutcome::Passive);
    assert!(clamped.was_clamped);
    assert_eq!(clamped.original_outcome, HookOutcome::Elevate);
    assert_eq!(clamped.output.outcome, HookOutcome::Passive);
    assert_eq!(
        clamped
            .output
            .annotations
            .get("hook_clamped_from")
            .map(String::as_str),
        Some("elevate")
    );

    // Hook returning Block on Passive rule is NOT clamped.
    let stricter = HookOutput {
        outcome: HookOutcome::Block,
        message: None,
        run_as: None,
        annotations: BTreeMap::new(),
    };
    let kept = clamp_hook_output(stricter, &HookOutcome::Passive);
    assert!(!kept.was_clamped);
    assert_eq!(kept.output.outcome, HookOutcome::Block);

    // Distinct custom tokens do not satisfy each other.
    let other_tok = HookOutput {
        outcome: HookOutcome::CustomToken("super_admin".to_owned()),
        message: None,
        run_as: None,
        annotations: BTreeMap::new(),
    };
    let tok_clamped =
        clamp_hook_output(other_tok, &HookOutcome::CustomToken("dev_only".to_owned()));
    assert!(tok_clamped.was_clamped);
    assert_eq!(
        tok_clamped.output.outcome,
        HookOutcome::CustomToken("dev_only".to_owned())
    );

    // Matching custom token is preserved.
    let same_tok = HookOutput {
        outcome: HookOutcome::CustomToken("dev_only".to_owned()),
        message: None,
        run_as: None,
        annotations: BTreeMap::new(),
    };
    let tok_kept = clamp_hook_output(same_tok, &HookOutcome::CustomToken("dev_only".to_owned()));
    assert!(!tok_kept.was_clamped);
}

#[test]
fn hook_http_host_allowlist_checks() {
    let disabled = HttpGetPolicy::default();
    assert_eq!(
        check_http_host_allowed(&disabled, "https://api.corp.example/v1"),
        Err(HostCheckError::Disabled)
    );
    assert!(HostCheckError::Disabled.to_string().contains("disabled"));

    let policy = HttpGetPolicy {
        enabled: true,
        allowed_hosts: vec![
            "api.corp.example".to_owned(),
            "*.reputation.example".to_owned(),
            "2001:db8::1".to_owned(),
            "*".to_owned(),
            "*.".to_owned(),
        ],
        require_https: true,
        max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
    };

    assert_eq!(
        check_http_host_allowed(&policy, "https://API.CORP.EXAMPLE:8443/check?x=1"),
        Ok("api.corp.example".to_owned())
    );
    assert_eq!(
        check_http_host_allowed(&policy, "https://v1.reputation.example/hash"),
        Ok("v1.reputation.example".to_owned())
    );
    assert_eq!(
        check_http_host_allowed(&policy, "https://[2001:db8::1]:443/test"),
        Ok("2001:db8::1".to_owned())
    );
    // Subdomain suffix spoofing must NOT match.
    assert!(matches!(
        check_http_host_allowed(&policy, "https://evilreputation.example/hash"),
        Err(HostCheckError::HostNotAllowlisted(_))
    ));
    // Apex does not match `*.reputation.example`.
    assert!(matches!(
        check_http_host_allowed(&policy, "https://reputation.example/hash"),
        Err(HostCheckError::HostNotAllowlisted(_))
    ));
    // Plain HTTP rejected when require_https=true, accepted when false.
    assert!(matches!(
        check_http_host_allowed(&policy, "http://api.corp.example/v1"),
        Err(HostCheckError::DisallowedScheme(_))
    ));
    let allow_http = HttpGetPolicy {
        require_https: false,
        ..policy.clone()
    };
    assert_eq!(
        check_http_host_allowed(&allow_http, "http://api.corp.example/v1"),
        Ok("api.corp.example".to_owned())
    );
    // Missing scheme, embedded credentials, invalid/empty host.
    assert!(matches!(
        check_http_host_allowed(&policy, "api.corp.example"),
        Err(HostCheckError::DisallowedScheme(_))
    ));
    assert_eq!(
        check_http_host_allowed(&policy, "https://user:pass@api.corp.example/v1"),
        Err(HostCheckError::EmbeddedCredentials)
    );
    assert_eq!(
        check_http_host_allowed(&policy, "https:///only-path"),
        Err(HostCheckError::InvalidHost)
    );
    assert_eq!(
        check_http_host_allowed(&policy, "https://[2001:db8::1/bad"),
        Err(HostCheckError::InvalidHost)
    );
    assert_eq!(
        check_http_host_allowed(&policy, "https://bad host.example/"),
        Err(HostCheckError::InvalidHost)
    );

    // Display formatting for all HostCheckError variants.
    assert!(
        HostCheckError::DisallowedScheme("ftp".to_owned())
            .to_string()
            .contains("ftp")
    );
    assert!(
        HostCheckError::EmbeddedCredentials
            .to_string()
            .contains("userinfo")
    );
    assert!(HostCheckError::InvalidHost.to_string().contains("invalid"));
    assert!(
        HostCheckError::HostNotAllowlisted("x.test".to_owned())
            .to_string()
            .contains("x.test")
    );
}

#[test]
fn hook_config_timeouts_and_descriptors_and_display() {
    let mut cfg = valid_wasm_hook();
    assert_eq!(cfg.effective_timeout_ms(), DEFAULT_HOOK_TIMEOUT_MS);
    cfg.timeout_ms = 0;
    assert_eq!(cfg.effective_timeout_ms(), 1);
    cfg.timeout_ms = 99_999;
    assert_eq!(cfg.effective_timeout_ms(), MAX_HOOK_TIMEOUT_MS);
    assert_eq!(cfg.runtime.kind(), HookRuntimeKind::Wasm);
    assert_eq!(cfg.runtime.sha256(), valid_sha256());
    assert!(cfg.runtime.capabilities().http_get.enabled);

    let ps = HookRuntimeDescriptor::PowerShell(PowerShellHookPolicy {
        script_path: "hooks/check.ps1".to_owned(),
        sha256: valid_sha256(),
        trusted_publishers: vec!["CN=Corp IT".to_owned()],
        run_as: PowerShellRunAs::User,
        constrained_language: true,
    });
    assert_eq!(ps.kind(), HookRuntimeKind::PowerShell);
    assert_eq!(ps.sha256(), valid_sha256());
    assert!(!ps.capabilities().http_get.enabled);

    // Display & mapping checks for ElevationAction, HookOutcome, DowngradeTarget, EscalateTarget.
    let actions = [
        ElevationAction::Elevate,
        ElevationAction::CustomToken("dev".to_owned()),
        ElevationAction::LaunchFromProtectedCopy,
        ElevationAction::PromptJustification,
        ElevationAction::PromptMfa,
        ElevationAction::PromptJustificationAndMfa,
        ElevationAction::RequestApproval,
        ElevationAction::DropAdmin,
        ElevationAction::Passive,
        ElevationAction::Deny,
    ];
    for action in &actions {
        assert!(!action.to_string().is_empty());
        let ho = HookOutcome::from_elevation_action(action);
        assert!(!ho.to_string().is_empty());
    }
    assert_eq!(
        DowngradeTarget::CustomToken("limited".to_owned()).to_action(),
        ElevationAction::CustomToken("limited".to_owned())
    );
    assert_eq!(
        DowngradeTarget::Justification.to_action(),
        ElevationAction::PromptJustification
    );
    assert_eq!(
        DowngradeTarget::Passive.to_action(),
        ElevationAction::Passive
    );
}

// ---------------------------------------------------------------------------
// Strict restrictiveness linter
// ---------------------------------------------------------------------------

#[test]
fn linter_accepts_strict_rule_and_rejects_widening_targets() {
    let valid_rule = ElevationRiskRule {
        rule_id: "r-valid".to_owned(),
        rule_name: "Valid elevation rule".to_owned(),
        source: ElevationSource::OnDemand,
        base_action: ElevationAction::Elevate,
        risk_checks: vec![
            RiskCheckConfig::DenyOsShells(DenyOsShellsCheck::default()),
            RiskCheckConfig::SignatureRequired(SignatureRequiredCheck::default()),
            RiskCheckConfig::Provenance(ProvenanceCheck::default()),
            RiskCheckConfig::UserWritableLocation(UserWritableLocationCheck::default()),
            RiskCheckConfig::DeviceRiskLevel(DeviceRiskLevelCheck::default()),
            RiskCheckConfig::RecentDetections(RecentDetectionsCheck::default()),
            RiskCheckConfig::VulnerabilityContext(VulnerabilityContextCheck::default()),
            RiskCheckConfig::Reputation(ReputationCheck::default()),
            RiskCheckConfig::LocalReputationScore(LocalReputationScoreCheck::default()),
            RiskCheckConfig::UserRisk(UserRiskCheck::default()),
            RiskCheckConfig::RateLimit(RateLimitCheck::default()),
            RiskCheckConfig::TimeAndNetwork(TimeAndNetworkCheck {
                schedule: Some(TimeWindow {
                    allowed_days: vec![Weekday::Mon],
                    start_minute_utc: 480,
                    end_minute_utc: 1020,
                }),
                ..TimeAndNetworkCheck::default()
            }),
        ],
        decision_hook: Some(valid_wasm_hook()),
    };

    let findings = lint_elevation_risk_rule(&valid_rule);
    assert!(
        findings.is_empty(),
        "expected no lint findings, got: {findings:?}"
    );
    assert!(!has_lint_errors(&findings));

    // Widening downgrade and escalate targets on a RequestApproval base rule fail lint.
    let widening_rule = ElevationRiskRule {
        rule_id: "r-widen".to_owned(),
        rule_name: "Widening rule".to_owned(),
        source: ElevationSource::Request,
        base_action: ElevationAction::RequestApproval,
        risk_checks: vec![
            RiskCheckConfig::UserWritableLocation(UserWritableLocationCheck {
                outcome: RiskVerdict::Downgrade(DowngradeTarget::LaunchFromProtectedCopy),
            }),
            RiskCheckConfig::Provenance(ProvenanceCheck {
                internet_outcome: RiskVerdict::Escalate(EscalateTarget::Mfa),
                removable_outcome: RiskVerdict::Deny,
                network_share_outcome: RiskVerdict::Deny,
            }),
        ],
        decision_hook: None,
    };

    let widen_findings = lint_elevation_risk_rule(&widening_rule);
    assert!(has_lint_errors(&widen_findings));
    assert!(
        widen_findings
            .iter()
            .any(|f| f.code == RiskLintCode::WideningDowngradeTarget)
    );
    assert!(
        widen_findings
            .iter()
            .any(|f| f.code == RiskLintCode::WideningEscalateTarget)
    );
    assert!(
        widen_findings
            .iter()
            .any(|f| f.code == RiskLintCode::MissingDenyOsShells)
    );
    for f in &widen_findings {
        assert!(!f.to_string().is_empty());
    }
}

#[test]
fn linter_catches_invalid_hook_and_check_settings() {
    let mut bad_hook = valid_wasm_hook();
    bad_hook.timeout_ms = MAX_HOOK_TIMEOUT_MS + 1;
    bad_hook.max_outcome = Some(HookOutcome::Elevate);
    bad_hook.fallback_outcome = HookOutcome::Allow;
    if let HookRuntimeDescriptor::Wasm(ref mut w) = bad_hook.runtime {
        w.sha256 = "not-a-sha256".to_owned();
        w.capabilities.http_get.allowed_hosts = vec![
            "*".to_owned(),
            "https://evil.example".to_owned(),
            "*.bad*.example".to_owned(),
        ];
    }

    let bad_rule = ElevationRiskRule {
        rule_id: "r-bad".to_owned(),
        rule_name: "Broken config".to_owned(),
        source: ElevationSource::Automatic,
        base_action: ElevationAction::Passive,
        risk_checks: vec![
            RiskCheckConfig::SignatureRequired(SignatureRequiredCheck {
                revocation_network_failure: RevocationNetworkFailure::FailOpen,
                ..SignatureRequiredCheck::default()
            }),
            RiskCheckConfig::SignatureRequired(SignatureRequiredCheck::default()),
            RiskCheckConfig::DeviceRiskLevel(DeviceRiskLevelCheck {
                medium_outcome: RiskVerdict::Deny,
                high_outcome: RiskVerdict::Escalate(EscalateTarget::Mfa),
                revoke_jit_on_high: false,
                ..DeviceRiskLevelCheck::default()
            }),
            RiskCheckConfig::RecentDetections(RecentDetectionsCheck {
                lookback_days: 0,
                ..RecentDetectionsCheck::default()
            }),
            RiskCheckConfig::Reputation(ReputationCheck {
                min_score: 120,
                below_threshold_outcome: RiskVerdict::Deny,
                on_unknown: RiskVerdict::Pass,
            }),
            RiskCheckConfig::RateLimit(RateLimitCheck {
                max_per_hour: 0,
                on_exceeded: RiskVerdict::Deny,
            }),
            RiskCheckConfig::TimeAndNetwork(TimeAndNetworkCheck {
                schedule: Some(TimeWindow {
                    allowed_days: Vec::new(),
                    start_minute_utc: 600,
                    end_minute_utc: 600,
                }),
                on_violation: RiskVerdict::Deny,
                ..TimeAndNetworkCheck::default()
            }),
        ],
        decision_hook: Some(bad_hook),
    };

    let findings = lint_elevation_risk_rule(&bad_rule);
    let codes: Vec<RiskLintCode> = findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&RiskLintCode::HookTimeoutOutOfRange));
    assert!(codes.contains(&RiskLintCode::WideningHookMaxOutcome));
    assert!(codes.contains(&RiskLintCode::WideningHookFallbackOutcome));
    assert!(codes.contains(&RiskLintCode::HookInvalidSha256));
    assert!(codes.contains(&RiskLintCode::InvalidHttpAllowlistEntry));
    assert!(codes.contains(&RiskLintCode::RevocationFailOpenAdvisory));
    assert!(codes.contains(&RiskLintCode::DuplicateCheckId));
    assert!(codes.contains(&RiskLintCode::DeviceRiskHighNotDenied));
    assert!(codes.contains(&RiskLintCode::ZeroDetectionLookback));
    assert!(codes.contains(&RiskLintCode::ReputationInvalidThreshold));
    assert!(codes.contains(&RiskLintCode::ZeroRateLimit));
    assert!(codes.contains(&RiskLintCode::InvalidTimeWindow));

    // PowerShell hook lint: advisory warning + untrusted error when missing publishers / unconstrained.
    let ps_rule = ElevationRiskRule {
        rule_id: "r-ps".to_owned(),
        rule_name: "PS hook".to_owned(),
        source: ElevationSource::Automatic,
        base_action: ElevationAction::Deny,
        risk_checks: Vec::new(),
        decision_hook: Some(DecisionHookConfig {
            id: "ps-1".to_owned(),
            runtime: HookRuntimeDescriptor::PowerShell(PowerShellHookPolicy {
                script_path: "hook.ps1".to_owned(),
                sha256: valid_sha256(),
                trusted_publishers: Vec::new(),
                run_as: PowerShellRunAs::System,
                constrained_language: false,
            }),
            sealed_settings: None,
            timeout_ms: DEFAULT_HOOK_TIMEOUT_MS,
            fallback_outcome: HookOutcome::Passive,
            max_outcome: Some(HookOutcome::Block),
        }),
    };
    let ps_findings = lint_elevation_risk_rule(&ps_rule);
    let ps_codes: Vec<RiskLintCode> = ps_findings.iter().map(|f| f.code).collect();
    assert!(ps_codes.contains(&RiskLintCode::PowerShellHookAdvisory));
    assert!(ps_codes.contains(&RiskLintCode::PowerShellHookUntrusted));
    assert!(ps_codes.contains(&RiskLintCode::WideningHookFallbackOutcome));

    // Block rule with Block fallback passes fallback check (no WideningHookFallbackOutcome).
    let ps_block_ok = ElevationRiskRule {
        rule_id: "r-ps-ok".to_owned(),
        rule_name: "PS block ok".to_owned(),
        source: ElevationSource::Automatic,
        base_action: ElevationAction::Deny,
        risk_checks: Vec::new(),
        decision_hook: Some(DecisionHookConfig {
            id: "ps-ok".to_owned(),
            runtime: HookRuntimeDescriptor::PowerShell(PowerShellHookPolicy {
                script_path: "hook.ps1".to_owned(),
                sha256: valid_sha256(),
                trusted_publishers: vec!["CN=Corp".to_owned()],
                run_as: PowerShellRunAs::User,
                constrained_language: true,
            }),
            sealed_settings: None,
            timeout_ms: DEFAULT_HOOK_TIMEOUT_MS,
            fallback_outcome: HookOutcome::Block,
            max_outcome: Some(HookOutcome::Block),
        }),
    };
    let ok_findings = lint_elevation_risk_rule(&ps_block_ok);
    assert!(!has_lint_errors(&ok_findings));
}

#[test]
fn serde_minimal_defaults_and_edge_cases() {
    // Deserialize every RiskCheckConfig variant with minimal JSON to exercise all serde defaults.
    let checks_json = r#"[
        {"check": "deny_os_shells"},
        {"check": "signature_required"},
        {"check": "provenance"},
        {"check": "user_writable_location"},
        {"check": "device_risk_level"},
        {"check": "recent_detections"},
        {"check": "vulnerability_context"},
        {"check": "reputation"},
        {"check": "local_reputation_score"},
        {"check": "user_risk"},
        {"check": "rate_limit"},
        {"check": "time_and_network"}
    ]"#;
    let checks: Vec<RiskCheckConfig> = serde_json::from_str(checks_json).unwrap();
    assert_eq!(checks.len(), 12);
    for c in &checks {
        assert!(!c.id().is_empty());
    }

    // Minimal DecisionHookConfig for both WASM and PowerShell.
    let wasm_json = format!(
        r#"{{"id":"w1","runtime":{{"runtime":"wasm","module_path":"m.wasm","sha256":"{}","capabilities":{{"http_get":{{}}}}}}}}"#,
        valid_sha256()
    );
    let wasm_cfg: DecisionHookConfig = serde_json::from_str(&wasm_json).unwrap();
    assert_eq!(wasm_cfg.timeout_ms, DEFAULT_HOOK_TIMEOUT_MS);
    assert_eq!(wasm_cfg.fallback_outcome, HookOutcome::Block);

    let ps_json = format!(
        r#"{{"id":"p1","runtime":{{"runtime":"power_shell","script_path":"s.ps1","sha256":"{}","trusted_publishers":["CN=Corp"]}}}}"#,
        valid_sha256()
    );
    let ps_cfg: DecisionHookConfig = serde_json::from_str(&ps_json).unwrap();
    assert_eq!(ps_cfg.runtime.kind(), HookRuntimeKind::PowerShell);

    // Exercise Request rank, PromptJustification rank, DowngradeTarget::DropAdmin,
    // empty allowlist pattern, and ElevationSource Display variants.
    assert!(
        HookOutcome::Request.restrictiveness_rank() > HookOutcome::Allow.restrictiveness_rank()
    );
    assert!(
        ElevationAction::PromptJustification.restrictiveness_rank()
            < ElevationAction::PromptMfa.restrictiveness_rank()
    );
    assert_eq!(
        DowngradeTarget::DropAdmin.to_action(),
        ElevationAction::DropAdmin
    );
    assert_eq!(ElevationSource::OnDemand.to_string(), "on_demand");
    assert_eq!(ElevationSource::SelfService.to_string(), "self_service");
    assert_eq!(ElevationSource::Request.to_string(), "request");
    assert_eq!(ElevationSource::Automatic.to_string(), "automatic");

    let empty_pat_policy = HttpGetPolicy {
        enabled: true,
        allowed_hosts: vec![String::new(), "   ".to_owned()],
        require_https: true,
        max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
    };
    assert!(matches!(
        check_http_host_allowed(&empty_pat_policy, "https://example.com/"),
        Err(HostCheckError::HostNotAllowlisted(_))
    ));

    // Exercise provenance with only one signal not overriding stricter verdict.
    let prov = ProvenanceCheck {
        internet_outcome: RiskVerdict::Deny,
        removable_outcome: RiskVerdict::Escalate(EscalateTarget::Mfa),
        network_share_outcome: RiskVerdict::Escalate(EscalateTarget::Justification),
    };
    let mut ctx = clean_signed_ctx();
    ctx.motw_zone = Some(MotwZone::Internet);
    ctx.origin_tag = Some(OriginTag::NetworkShare);
    assert_eq!(prov.evaluate(&ctx), RiskVerdict::Deny);

    // Exercise recent_detections with require_healthy_antimalware=false and healthy=false.
    let rd = RecentDetectionsCheck {
        require_healthy_antimalware: false,
        ..RecentDetectionsCheck::default()
    };
    ctx.antimalware_unhealthy = true;
    assert_eq!(rd.evaluate(&ctx), RiskVerdict::Pass);

    // Exercise time_and_network with default check and network zone match.
    let tn = TimeAndNetworkCheck::default();
    assert_eq!(tn.evaluate(&ctx), RiskVerdict::Pass);

    // Exercise wildcard + non-wildcard valid host in linter, and malformed non-wildcard with `*`.
    let mut hook_bad_star = valid_wasm_hook();
    if let HookRuntimeDescriptor::Wasm(ref mut w) = hook_bad_star.runtime {
        w.capabilities.http_get.allowed_hosts = vec!["api.*.example".to_owned(), String::new()];
    }
    let r = ElevationRiskRule {
        rule_id: "r-star".to_owned(),
        rule_name: "Bad star".to_owned(),
        source: ElevationSource::Automatic,
        base_action: ElevationAction::Elevate,
        risk_checks: Vec::new(),
        decision_hook: Some(hook_bad_star),
    };
    let star_findings = lint_elevation_risk_rule(&r);
    assert_eq!(
        star_findings
            .iter()
            .filter(|f| f.code == RiskLintCode::InvalidHttpAllowlistEntry)
            .count(),
        2
    );

    // Exercise RiskVerdict::Deny on Deny base rule (does not emit widening error).
    let deny_on_deny = ElevationRiskRule {
        rule_id: "r-dd".to_owned(),
        rule_name: "Deny on deny".to_owned(),
        source: ElevationSource::Automatic,
        base_action: ElevationAction::Deny,
        risk_checks: vec![RiskCheckConfig::DenyOsShells(DenyOsShellsCheck::default())],
        decision_hook: None,
    };
    assert!(!has_lint_errors(&lint_elevation_risk_rule(&deny_on_deny)));

    // Exercise RiskCheck::evaluate on every check config via trait object.
    for c in &checks {
        let _ = c.as_check().evaluate(&clean_signed_ctx());
    }
}
