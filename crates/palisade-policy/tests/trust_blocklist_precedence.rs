//! Mandatory blocklist precedence invariant tests across every trust source (#114–#119, #125, ADR 0004).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::{Outcome, ReasonCode, TraceId};
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{ObjectFacts, PathVariables};
use palisade_policy::model::{Field, ObjectType, PolicyDocument};
use palisade_policy::trust::lineage::{
    AncestorObservation, CreatedByRule, ObservedOriginForRule, ParentTrustLevel, TrustedParent,
    evaluate_trusted_parent,
};
use palisade_policy::trust::location::{
    DEFAULT_ACL_RECHECK_INTERVAL_SECS, DeepCrawlConfig, DistributionToolPreset, LocationGrant,
    TrustedLocation, TrustedUrlSource, UnsafeLocationAction, distribution_tool_preset_template,
};
use palisade_policy::trust::owner::{OwnerTrustPolicy, OwnerTrustVerdict, SID_SYSTEM};
use palisade_policy::trust::updaters::builtin_updater_catalogue;
use palisade_policy::trust::{
    BlocklistScreen, ProcessIdentityAnchor, SignerAnchor, TrustCandidate, TrustMechanism,
    TrustResolution, resolve_trust_after_blocklist,
};

const BLOCKLISTED_SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CLEAN_SHA256: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn mandatory_blocklist_doc() -> PolicyDocument {
    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e50",
            "name": "Mandatory Blocklist Precedence Test",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e51"]
        },
        "rule_sets": [{
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e51",
            "name": "Recommended Blocklist",
            "kind": "blocklist",
            "mandatory": true,
            "rules": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e52",
                "name": "Block known LOLBin hash",
                "match": {
                    "criterion": {
                        "field": "hash.sha256",
                        "operator": "equals",
                        "values": [BLOCKLISTED_SHA256]
                    }
                },
                "action": { "type": "deny" }
            }]
        }]
    });
    PolicyDocument::from_json(&json.to_string()).unwrap()
}

fn screen_hash(policy: &Evaluator<'_>, sha256: &str) -> BlocklistScreen {
    let facts = ObjectFacts::new().with(Field::HashSha256, sha256);
    let vars = PathVariables::default();
    let ctx = EvaluationContext::default();
    let decision = policy.evaluate(
        &Subject {
            object_type: ObjectType::Executable,
            facts: &facts,
            variables: &vars,
            context: &ctx,
        },
        TraceId([0x12; 16]),
    );
    if sha256 == BLOCKLISTED_SHA256 {
        assert_eq!(decision.outcome(), Outcome::Blocked);
        assert_eq!(decision.reason_code(), ReasonCode::MandatoryDeny);
    }
    BlocklistScreen::from_decision(&decision)
}

#[test]
fn mandatory_blocklist_beats_every_trust_mechanism() {
    let doc = mandatory_blocklist_doc();
    let validated = doc.validate().unwrap();
    let compiled = Evaluator::new(&validated).unwrap();

    // Verify each trust mechanism individually matches a benign target, then prove
    // that when the target matches a mandatory blocklist rule, the blocklist ALWAYS wins.

    // 1. Owner trust matches SYSTEM on local NTFS
    let owner_policy = OwnerTrustPolicy::default_baseline();
    assert!(matches!(
        owner_policy.evaluate_owner(SID_SYSTEM, None, true, false),
        OwnerTrustVerdict::Trusted { .. }
    ));

    // 2. Trusted location matches target path
    let loc = TrustedLocation {
        id: "loc-app".to_owned(),
        name: "Managed Apps".to_owned(),
        path: r"C:\Program Files\ManagedApps".to_owned(),
        include_subfolders: true,
        exclude_paths: Vec::new(),
        grants: vec![LocationGrant::Execute],
        process_qualifier: None,
        require_signature: false,
        hash_snapshot: true,
        deep_crawl: DeepCrawlConfig::default(),
        on_unsafe_acl: UnsafeLocationAction::SuspendTrust,
        warn_only_reason: None,
        acl_recheck_interval_secs: DEFAULT_ACL_RECHECK_INTERVAL_SECS,
        is_removable: false,
        removable_device_id: None,
        expires_at_unix_secs: None,
        register: None,
    };
    assert!(loc.matches_path(r"C:\Program Files\ManagedApps\tool.exe"));

    // 3. Trusted URL matches HTTPS + signer
    let url_src = TrustedUrlSource {
        id: "url-corp".to_owned(),
        name: "Internal Releases".to_owned(),
        pattern: "https://dl.example.internal/releases".to_owned(),
        require_signature: true,
        required_signers: vec![SignerAnchor {
            publisher: "Example Org".to_owned(),
            product: None,
            leaf_thumbprint_sha256: None,
            min_version: None,
        }],
        browsers: Vec::new(),
        strict_redirects: true,
        expires_at_unix_secs: None,
        register: None,
    };
    assert!(url_src.matches_download(
        "https://dl.example.internal/releases/tool.exe",
        &[],
        Some("Example Org")
    ));

    // 4. Created-by rule matches origin
    let created_by = CreatedByRule {
        id: "cb-updater".to_owned(),
        name: "Updater temp".to_owned(),
        writer: ProcessIdentityAnchor {
            path: Some(r"C:\Program Files\Updater\upd.exe".to_owned()),
            signer: Some(SignerAnchor {
                publisher: "Example Org".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }),
            sha256: None,
            original_filename: None,
        },
        writer_parent: None,
        writer_user_sid: None,
        within_secs: Some(3600),
        file_path_pattern: Some(r"C:\Program Files\ManagedApps\tool.exe".to_owned()),
        file_signer: None,
        file_sha256: None,
    };
    let origin = ObservedOriginForRule {
        writer_path: r"C:\Program Files\Updater\upd.exe",
        writer_sha256: None,
        writer_signer: Some("Example Org"),
        writer_parent_path: None,
        writer_parent_sha256: None,
        writer_parent_signer: None,
        user_sid: Some(SID_SYSTEM),
        tagged_at_unix_secs: 1000,
        modified_by_other_writer: false,
    };
    assert!(created_by.matches(
        Some(&origin),
        r"C:\Program Files\ManagedApps\tool.exe",
        None,
        None,
        1500
    ));

    // 5. Trusted parent matches verified ancestor
    let trusted_parent = TrustedParent {
        id: "tp-ide".to_owned(),
        name: "Build IDE".to_owned(),
        parent: ProcessIdentityAnchor {
            path: Some(r"C:\Program Files\DevIDE\ide.exe".to_owned()),
            signer: Some(SignerAnchor {
                publisher: "Dev Tools Vendor".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }),
            sha256: None,
            original_filename: None,
        },
        level: ParentTrustLevel::Parent,
        child_constraint: None,
        override_reason: None,
        expires_at_unix_secs: None,
        register: None,
    };
    let ancestors = vec![AncestorObservation {
        process_key: "42-1".to_owned(),
        image_path: r"C:\Program Files\DevIDE\ide.exe".to_owned(),
        sha256: None,
        signer: Some("Dev Tools Vendor".to_owned()),
        creator_verified: true,
        spoofed_parent: false,
    }];
    assert!(evaluate_trusted_parent(
        &trusted_parent,
        &ancestors,
        r"C:\Program Files\ManagedApps\tool.exe",
        "exe",
        None,
        1500
    ));

    // 6. Distribution tool preset & built-in updater catalogue
    let dist = distribution_tool_preset_template(DistributionToolPreset::ConfigManagementAgent);
    let catalogue = builtin_updater_catalogue().unwrap();
    let updater_ref = catalogue.entries[0].source_ref();

    let all_candidates = vec![
        TrustCandidate {
            mechanism: TrustMechanism::TrustedInstallerDirect,
            source_id: "inst-direct".to_owned(),
        },
        TrustCandidate {
            mechanism: TrustMechanism::TrustedInstallerChained,
            source_id: "inst-chained".to_owned(),
        },
        TrustCandidate {
            mechanism: TrustMechanism::DistributionTool,
            source_id: dist.id,
        },
        TrustCandidate {
            mechanism: TrustMechanism::TrustedLocation,
            source_id: loc.id,
        },
        TrustCandidate {
            mechanism: TrustMechanism::TrustedUrl,
            source_id: url_src.id,
        },
        TrustCandidate {
            mechanism: TrustMechanism::OwnerTrust,
            source_id: SID_SYSTEM.to_owned(),
        },
        TrustCandidate {
            mechanism: TrustMechanism::CreatedBy,
            source_id: created_by.id,
        },
        TrustCandidate {
            mechanism: TrustMechanism::TrustedParent,
            source_id: trusted_parent.id,
        },
        TrustCandidate {
            mechanism: TrustMechanism::TrustedPrincipal,
            source_id: "tp-admin".to_owned(),
        },
        TrustCandidate {
            mechanism: TrustMechanism::UpdaterCatalogue,
            source_id: updater_ref,
        },
    ];

    // Against the mandatory blocklist hash: EVERY single mechanism is DENIED and recorded as suppressed!
    let blocked_screen = screen_hash(&compiled, BLOCKLISTED_SHA256);
    for cand in &all_candidates {
        let res = resolve_trust_after_blocklist(&blocked_screen, vec![cand.clone()]);
        match res {
            TrustResolution::DeniedByBlocklist {
                blocked_by,
                suppressed_trust_sources,
            } => {
                assert_eq!(blocked_by, "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e52");
                assert_eq!(suppressed_trust_sources, vec![cand.clone()]);
            }
            other => panic!(
                "mandatory blocklist MUST beat {:?}, got {other:?}",
                cand.mechanism
            ),
        }
    }

    // Even when ALL 10 trust sources match simultaneously, blocklist STILL wins!
    let combined = resolve_trust_after_blocklist(&blocked_screen, all_candidates.clone());
    assert!(matches!(
        combined,
        TrustResolution::DeniedByBlocklist {
            ref suppressed_trust_sources,
            ..
        } if suppressed_trust_sources.len() == 10
    ));

    // Against a clean (non-blocklisted) hash, each trust mechanism is allowed.
    let clear_screen = screen_hash(&compiled, CLEAN_SHA256);
    for cand in &all_candidates {
        assert_eq!(
            resolve_trust_after_blocklist(&clear_screen, vec![cand.clone()]),
            TrustResolution::AllowedByTrust(cand.clone())
        );
    }
}
