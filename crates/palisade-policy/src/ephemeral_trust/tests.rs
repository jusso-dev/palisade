//! Exhaustive unit tests for `palisade_policy::ephemeral_trust` (#168).

use std::collections::BTreeMap;

use crate::model::Timestamp;

use super::*;

const T0: Timestamp = Timestamp(1_800_000_000);
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const AUTH_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn sample_policy() -> EphemeralTrustPolicy {
    EphemeralTrustPolicy {
        output_locations: vec![r"C:\dev\workspace".to_owned(), r"C:\dev\staging".to_owned()],
        ..EphemeralTrustPolicy::default()
    }
}

fn sample_entry(policy: &EphemeralTrustPolicy) -> EphemeralTrustEntry {
    let (expires_at, max_expires_at) = policy.compute_expiry(T0);
    EphemeralTrustEntry {
        sha256: SHA_A.to_owned(),
        authenticode_sha256: Some(AUTH_A.to_owned()),
        file_id: FileId {
            volume: 0xDEAD_BEEF,
            id: 42,
        },
        path: r"C:\dev\workspace\target\debug\app.exe".to_owned(),
        size: 65_536,
        builder_process: BuilderProcess {
            identity: r"C:\toolchains\rustc\bin\rustc.exe".to_owned(),
            sha256: SHA_B.to_owned(),
            signer: Some("CN=Internal Toolchain Signer".to_owned()),
        },
        builder_root_toolchain_id: "rust-stable".to_owned(),
        toolchain_version: "1.94.0".to_owned(),
        depth: 1,
        user_sid: "S-1-5-21-100-200-300-1001".to_owned(),
        device_id: "dev-laptop-01".to_owned(),
        created_at: T0,
        expires_at,
        max_expires_at,
        dev_mode_session_id: None,
        source: EphemeralTrustSource::ToolchainBuilt,
    }
}

fn sample_request(now: Timestamp) -> EphemeralTrustRequest {
    let mut versions = BTreeMap::new();
    versions.insert("rust-stable".to_owned(), "1.94.0".to_owned());
    EphemeralTrustRequest {
        sha256: SHA_A.to_owned(),
        authenticode_sha256: None,
        path: r"C:\dev\workspace\target\debug\app.exe".to_owned(),
        user_sid: "S-1-5-21-100-200-300-1001".to_owned(),
        device_id: "dev-laptop-01".to_owned(),
        now,
        origin: FileOrigin::Built,
        active_dev_mode_session_id: None,
        active_toolchain_versions: versions,
        execution_kind: ExecutionKind::ProcessExecute,
    }
}

#[test]
fn policy_defaults_and_serde_roundtrip() {
    let p = EphemeralTrustPolicy::default();
    assert_eq!(p.ttl_hours, DEFAULT_TTL_HOURS);
    assert!(!p.sliding);
    assert_eq!(p.max_lifetime_hours, DEFAULT_MAX_LIFETIME_HOURS);
    assert_eq!(p.scope, EphemeralTrustScope::User);
    assert_eq!(p.max_entries_per_user, DEFAULT_MAX_ENTRIES_PER_USER);
    assert_eq!(p.max_file_size_bytes, DEFAULT_MAX_FILE_SIZE_BYTES);
    assert!(!p.require_same_path);
    assert!(p.output_locations.is_empty());
    assert!(p.output_types.is_empty());
    assert!(!p.requires_dev_mode);
    assert!(!p.self_authorise_build_outputs);
    assert_eq!(p.remember, SelfAuthoriseRemember::ThisRun);
    assert!(!p.self_authorise_require_mfa);
    assert_eq!(p.self_authorise_quarantine_max_bytes, None);
    assert!(p.validate().is_ok());

    let parsed: EphemeralTrustPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(parsed, p);
    let encoded = serde_json::to_string(&p).unwrap();
    let decoded: EphemeralTrustPolicy = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, p);
}

#[test]
fn policy_validation_rejects_invalid_bounds_and_displays_messages() {
    let mut bad_ttl_zero = sample_policy();
    bad_ttl_zero.ttl_hours = 0;
    let err = bad_ttl_zero.validate().unwrap_err();
    assert_eq!(err, EphemeralTrustValidationError::InvalidTtlHours(0));
    assert!(err.to_string().contains("ttl_hours"));

    let mut bad_ttl_high = sample_policy();
    bad_ttl_high.ttl_hours = MAX_TTL_HOURS + 1;
    assert_eq!(
        bad_ttl_high.validate().unwrap_err(),
        EphemeralTrustValidationError::InvalidTtlHours(MAX_TTL_HOURS + 1)
    );

    let mut bad_max_zero = sample_policy();
    bad_max_zero.max_lifetime_hours = 0;
    let err = bad_max_zero.validate().unwrap_err();
    assert_eq!(
        err,
        EphemeralTrustValidationError::InvalidMaxLifetimeHours(0)
    );
    assert!(err.to_string().contains("max_lifetime_hours"));

    let mut bad_max_high = sample_policy();
    bad_max_high.max_lifetime_hours = MAX_TTL_HOURS + 1;
    assert_eq!(
        bad_max_high.validate().unwrap_err(),
        EphemeralTrustValidationError::InvalidMaxLifetimeHours(MAX_TTL_HOURS + 1)
    );

    let mut ttl_gt_max = sample_policy();
    ttl_gt_max.ttl_hours = 24;
    ttl_gt_max.max_lifetime_hours = 12;
    let err = ttl_gt_max.validate().unwrap_err();
    assert_eq!(
        err,
        EphemeralTrustValidationError::TtlExceedsMaxLifetime {
            ttl_hours: 24,
            max_lifetime_hours: 12,
        }
    );
    assert!(err.to_string().contains("cannot exceed"));

    let mut zero_entries = sample_policy();
    zero_entries.max_entries_per_user = 0;
    let err = zero_entries.validate().unwrap_err();
    assert_eq!(err, EphemeralTrustValidationError::ZeroMaxEntriesPerUser);
    assert!(err.to_string().contains("max_entries_per_user"));

    let mut zero_size = sample_policy();
    zero_size.max_file_size_bytes = 0;
    let err = zero_size.validate().unwrap_err();
    assert_eq!(err, EphemeralTrustValidationError::ZeroMaxFileSizeBytes);
    assert!(err.to_string().contains("max_file_size_bytes"));

    let mut empty_loc = sample_policy();
    empty_loc.output_locations.push("   ".to_owned());
    let err = empty_loc.validate().unwrap_err();
    assert_eq!(err, EphemeralTrustValidationError::EmptyOutputLocation);
    assert!(err.to_string().contains("output_locations"));
}

#[test]
fn policy_lint_flags_device_scope_self_auth_and_broad_locations() {
    let clean = sample_policy();
    assert!(clean.lint().is_empty());

    let mut risky = sample_policy();
    risky.scope = EphemeralTrustScope::Device;
    risky.self_authorise_build_outputs = true;
    risky.output_locations = vec![
        r"C:\".to_owned(),
        "%TEMP%".to_owned(),
        "%TMP%".to_owned(),
        "%USERPROFILE%".to_owned(),
        "/".to_owned(),
        r"C:\dev\safe".to_owned(),
    ];
    let findings = risky.lint();
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.code == EphemeralTrustLintCode::DeviceScopeWidensTrust)
            .count(),
        1
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.code == EphemeralTrustLintCode::SelfAuthorisationEnabled)
            .count(),
        1
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.code == EphemeralTrustLintCode::OverlyBroadOutputLocation)
            .count(),
        5
    );
    assert!(
        findings
            .iter()
            .all(|f| f.severity == EphemeralTrustLintSeverity::Warning)
    );
}

#[test]
fn model_helpers_cover_toolchain_modes_origins_sources_and_output_types() {
    assert!(!ToolchainTrustMode::None.grants_ephemeral_trust());
    assert!(ToolchainTrustMode::OutputsEphemeral.grants_ephemeral_trust());
    assert!(ToolchainTrustMode::ChainedBuilder.grants_ephemeral_trust());

    assert!(!FileOrigin::Built.is_blocked_for_ephemeral_trust());
    assert!(!FileOrigin::Local.is_blocked_for_ephemeral_trust());
    assert!(FileOrigin::Fetched.is_blocked_for_ephemeral_trust());
    assert!(FileOrigin::Internet.is_blocked_for_ephemeral_trust());
    assert!(FileOrigin::Email.is_blocked_for_ephemeral_trust());
    assert!(FileOrigin::Removable.is_blocked_for_ephemeral_trust());

    assert_eq!(FileOrigin::Built.to_string(), "built");
    assert_eq!(FileOrigin::Local.to_string(), "local");
    assert_eq!(FileOrigin::Fetched.to_string(), "fetched");
    assert_eq!(FileOrigin::Internet.to_string(), "internet");
    assert_eq!(FileOrigin::Email.to_string(), "email");
    assert_eq!(FileOrigin::Removable.to_string(), "removable");

    assert_eq!(
        EphemeralTrustSource::ToolchainBuilt.to_string(),
        "toolchain_built"
    );
    assert_eq!(
        EphemeralTrustSource::SelfAuthorised.to_string(),
        "self_authorised"
    );

    let mut policy = sample_policy();
    assert!(policy.matches_output_type(r"C:\dev\workspace\app.exe"));
    policy.output_types = vec![".exe".to_owned(), "dll".to_owned()];
    assert!(policy.matches_output_type(r"C:\dev\workspace\app.EXE"));
    assert!(policy.matches_output_type(r"C:\dev\workspace\lib.dll"));
    assert!(!policy.matches_output_type(r"C:\dev\workspace\notes.txt"));
}

#[test]
fn path_normalization_and_output_location_containment() {
    assert_eq!(normalize_path(""), None);
    assert_eq!(normalize_path("   "), None);
    assert_eq!(normalize_path("///"), None);
    assert_eq!(normalize_path(r"C:\dev\..\windows\cmd.exe"), None);
    assert_eq!(
        normalize_path("C:/Dev/./Workspace//App.exe"),
        Some(r"c:\dev\workspace\app.exe".to_owned())
    );
    assert_eq!(
        normalize_path(r"\\server\share\build\out.dll"),
        Some(r"\\server\share\build\out.dll".to_owned())
    );
    assert_eq!(
        normalize_path("/Users/dev/project/target/app"),
        Some(r"\users\dev\project\target\app".to_owned())
    );

    let locs = vec![
        r"C:\dev\workspace".to_owned(),
        "   ".to_owned(),
        "/Users/dev/proj".to_owned(),
    ];
    assert!(is_path_in_output_locations(r"C:\dev\workspace", &locs));
    assert!(is_path_in_output_locations(
        r"c:/DEV/workspace/target/app.exe",
        &locs
    ));
    assert!(is_path_in_output_locations(
        "/Users/dev/proj/bin/tool",
        &locs
    ));
    // Boundary check: prefix match without separator must fail.
    assert!(!is_path_in_output_locations(
        r"C:\dev\workspace_evil\app.exe",
        &locs
    ));
    // Copy to %TEMP% or traversal must fail.
    assert!(!is_path_in_output_locations(
        r"C:\Users\alice\AppData\Local\Temp\app.exe",
        &locs
    ));
    assert!(!is_path_in_output_locations(
        r"C:\dev\workspace\..\temp\app.exe",
        &locs
    ));
}

#[test]
fn evaluate_allows_valid_entry_and_handles_authenticode_and_sliding() {
    let mut policy = sample_policy();
    policy.sliding = true;
    let entry = sample_entry(&policy);
    let now = Timestamp(T0.0 + 4 * SECONDS_PER_HOUR);
    let req = sample_request(now);

    let decision = evaluate_ephemeral_trust(&policy, &req, std::slice::from_ref(&entry));
    assert!(decision.is_allowed());
    assert_eq!(
        decision,
        EphemeralTrustDecision::Allow {
            matched_index: 0,
            allow_reason: ALLOW_REASON_EPHEMERAL_BUILD_TRUST.to_owned(),
            source: EphemeralTrustSource::ToolchainBuilt,
            builder_root_toolchain_id: "rust-stable".to_owned(),
            sliding_new_expires_at: Some(Timestamp(now.0 + 12 * SECONDS_PER_HOUR)),
        }
    );

    // Authenticode match works even when flat sha256 differs (e.g. re-signed PE).
    let mut auth_req = sample_request(now);
    auth_req.sha256 = SHA_B.to_owned();
    auth_req.authenticode_sha256 = Some(AUTH_A.to_ascii_uppercase());
    auth_req.execution_kind = ExecutionKind::ImageLoad;
    assert!(
        evaluate_ephemeral_trust(&policy, &auth_req, std::slice::from_ref(&entry)).is_allowed()
    );

    // Sliding extension is clamped to max_expires_at and returns None when already at cap.
    let near_cap = Timestamp(entry.max_expires_at.0 - SECONDS_PER_HOUR);
    assert_eq!(
        policy.compute_sliding_expiry(near_cap, entry.expires_at, entry.max_expires_at),
        Some(entry.max_expires_at)
    );
    assert_eq!(
        policy.compute_sliding_expiry(near_cap, entry.max_expires_at, entry.max_expires_at),
        None
    );

    // Non-sliding returns None.
    policy.sliding = false;
    assert_eq!(
        policy.compute_sliding_expiry(now, entry.expires_at, entry.max_expires_at),
        None
    );
}

#[test]
fn evaluate_enforces_origin_copy_containment_and_same_path() {
    let mut policy = sample_policy();
    let entry = sample_entry(&policy);
    let now = Timestamp(T0.0 + 60);

    // Blocked origins rejected immediately.
    for origin in [
        FileOrigin::Fetched,
        FileOrigin::Internet,
        FileOrigin::Email,
        FileOrigin::Removable,
    ] {
        let mut req = sample_request(now);
        req.origin = origin;
        let d = evaluate_ephemeral_trust(&policy, &req, std::slice::from_ref(&entry));
        assert!(!d.is_allowed());
        assert_eq!(
            d,
            EphemeralTrustDecision::Deny {
                reason: EphemeralTrustDenyReason::BlockedOrigin(origin)
            }
        );
    }

    // Copy to %TEMP% blocked.
    let mut temp_req = sample_request(now);
    temp_req.path = r"C:\Users\alice\AppData\Local\Temp\app.exe".to_owned();
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &temp_req, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::OutsideOutputLocations
        }
    );

    // Copy to another allowed output_location succeeds when require_same_path is false.
    let mut copy_req = sample_request(now);
    copy_req.path = r"C:\dev\staging\app.exe".to_owned();
    assert!(
        evaluate_ephemeral_trust(&policy, &copy_req, std::slice::from_ref(&entry)).is_allowed()
    );

    // Same copy fails when require_same_path is true.
    policy.require_same_path = true;
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &copy_req, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::PathMismatch
        }
    );
}

#[test]
fn evaluate_enforces_device_user_expiry_toolchain_and_dev_mode() {
    let mut policy = sample_policy();
    let entry = sample_entry(&policy);
    let now = Timestamp(T0.0 + 60);

    // No matching digest.
    let mut no_match = sample_request(now);
    no_match.sha256 = SHA_B.to_owned();
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &no_match, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::NoMatchingEntry
        }
    );

    // Wrong device is ALWAYS blocked, even under Device scope.
    let mut wrong_dev = sample_request(now);
    wrong_dev.device_id = "other-laptop".to_owned();
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &wrong_dev, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::WrongDevice
        }
    );
    policy.scope = EphemeralTrustScope::Device;
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &wrong_dev, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::WrongDevice
        }
    );

    // Different user: allowed under Device scope, denied under User scope.
    let mut other_user = sample_request(now);
    other_user.user_sid = "S-1-5-21-100-200-300-1002".to_owned();
    assert!(
        evaluate_ephemeral_trust(&policy, &other_user, std::slice::from_ref(&entry)).is_allowed()
    );
    policy.scope = EphemeralTrustScope::User;
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &other_user, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::WrongUser
        }
    );

    // Expired at exact expires_at boundary.
    let expired_req = sample_request(entry.expires_at);
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &expired_req, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::Expired
        }
    );

    // Toolchain version mismatch.
    let mut stale_tc = sample_request(now);
    stale_tc
        .active_toolchain_versions
        .insert("rust-stable".to_owned(), "1.95.0".to_owned());
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &stale_tc, std::slice::from_ref(&entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::ToolchainVersionMismatch
        }
    );

    // Dev mode required / session binding.
    policy.requires_dev_mode = true;
    let mut dev_entry = entry.clone();
    dev_entry.dev_mode_session_id = Some("dev-sess-1".to_owned());
    let mut dev_req = sample_request(now);
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &dev_req, std::slice::from_ref(&dev_entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::DevModeSessionMismatch
        }
    );
    dev_req.active_dev_mode_session_id = Some("dev-sess-2".to_owned());
    assert_eq!(
        evaluate_ephemeral_trust(&policy, &dev_req, std::slice::from_ref(&dev_entry)),
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::DevModeSessionMismatch
        }
    );
    dev_req.active_dev_mode_session_id = Some("dev-sess-1".to_owned());
    assert!(
        evaluate_ephemeral_trust(&policy, &dev_req, std::slice::from_ref(&dev_entry)).is_allowed()
    );
}

#[test]
fn deny_reason_specificity_and_display_messages_are_complete() {
    let policy = sample_policy();
    let now = Timestamp(T0.0 + 60);

    // Multiple failing candidates: more specific failure (ToolchainVersionMismatch) wins over WrongDevice.
    let mut wrong_dev_entry = sample_entry(&policy);
    wrong_dev_entry.device_id = "other".to_owned();
    let mut wrong_tc_entry = sample_entry(&policy);
    wrong_tc_entry.toolchain_version = "0.0.1".to_owned();
    let mut req = sample_request(now);
    req.active_toolchain_versions
        .insert("rust-stable".to_owned(), "1.94.0".to_owned());
    let d = evaluate_ephemeral_trust(
        &policy,
        &req,
        &[wrong_dev_entry.clone(), wrong_tc_entry.clone()],
    );
    assert_eq!(
        d,
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::ToolchainVersionMismatch
        }
    );
    // Reverse order keeps the higher-specificity reason.
    let d_rev = evaluate_ephemeral_trust(&policy, &req, &[wrong_tc_entry, wrong_dev_entry]);
    assert_eq!(d_rev, d);

    let all_reasons = [
        EphemeralTrustDenyReason::BlockedOrigin(FileOrigin::Fetched),
        EphemeralTrustDenyReason::OutsideOutputLocations,
        EphemeralTrustDenyReason::DevModeSessionMismatch,
        EphemeralTrustDenyReason::ToolchainVersionMismatch,
        EphemeralTrustDenyReason::PathMismatch,
        EphemeralTrustDenyReason::Expired,
        EphemeralTrustDenyReason::WrongUser,
        EphemeralTrustDenyReason::WrongDevice,
        EphemeralTrustDenyReason::NoMatchingEntry,
    ];
    for pair in all_reasons.windows(2) {
        assert!(pair[0].specificity_rank() > pair[1].specificity_rank());
    }
    for reason in all_reasons {
        assert!(!reason.to_string().is_empty());
    }
}
