//! Evidence pack generation tests on a seeded lab tenant (#216).

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::exceptions::register::{ExceptionKind, ExceptionStatus, RiskLevel};
use palisade_proto::events::Uuid7;
use palisade_proto::evidence_pack::{self as pack_fmt, SignatureStatus, VerifyOptions};
use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, SoftwareSigner};
use palisade_proto::support_bundle::{self, ZipEntry};
use serde_json::{Value, json};

use super::*;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditLog, AuditOutcome, AuditSeverity, AuthMethod,
    NewAuditRecord,
};
use crate::mgmt::groups::{GroupKind, Platform};
use crate::mgmt::policy_lifecycle::{
    OverridePermission, PolicyDocument, PolicyScopeLevel, RevisionState,
};

const TENANT: &str = "01900000-0000-7000-8000-000000000001";
/// 2026-12-01T00:00:00Z
const AS_OF: i64 = 1_796_083_200;
const NOW: i64 = AS_OF + 3_600;

fn group(id: &str, name: &str, mode: EnforcementMode, built_in: bool) -> ComputerGroup {
    ComputerGroup {
        id: id.into(),
        tenant_id: TENANT.into(),
        parent_id: None,
        name: name.into(),
        description: String::new(),
        kind: GroupKind::Static,
        platform: Platform::Any,
        built_in,
        staging_only: false,
        mode,
        poll_interval_secs: 300,
        allow_auto_in: true,
        allow_auto_out: true,
        auto_deploy_on_publish: false,
        assigned_policy_ids: vec!["pol-1".into()],
        membership_query: None,
        readiness_override: None,
        revision: 1,
    }
}

fn computer(
    id: &str,
    host: &str,
    machine_type: &str,
    tags: &[&str],
    group: &str,
    mode: EnforcementMode,
) -> ManagedComputer {
    ManagedComputer {
        id: id.into(),
        tenant_id: TENANT.into(),
        primary_group_id: group.into(),
        additional_group_ids: vec![],
        hostname: host.into(),
        domain: "lab".into(),
        ou: String::new(),
        machine_type: machine_type.into(),
        os_build: 26100,
        os_edition: if machine_type == "server" {
            "Windows Server 2025".into()
        } else {
            "Windows 11 Enterprise".into()
        },
        agent_version: "1.4.0".into(),
        ip_address: "10.0.0.1".into(),
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        assignment_locked: false,
        assignment_reason: String::new(),
        desired_revisions: [("pol-1".to_owned(), 1)].into(),
        applied_revisions: [("pol-1".to_owned(), 1)].into(),
        mode,
        disabled: false,
        hardware_serial: None,
        device: None,
        hardware_uuid: None,
    }
}

fn rule(id: &str, rule_type: &str, action: &str, review_by: &str) -> PolicyRule {
    PolicyRule {
        id: id.into(),
        name: format!("{rule_type} {action}"),
        rule_type: rule_type.into(),
        action: action.into(),
        match_value: "x".into(),
        enabled: true,
        owner: "secops".into(),
        justification: "lab".into(),
        ticket_ref: None,
        review_by: Some(review_by.into()),
        tags: vec![],
    }
}

fn policy() -> (ManagedPolicy, Vec<PolicyRevision>) {
    let policy = ManagedPolicy {
        id: "pol-1".into(),
        tenant_id: TENANT.into(),
        name: "Lab baseline".into(),
        description: String::new(),
        platform: Platform::Any,
        scope_level: PolicyScopeLevel::Tenant,
        group_name_prefix: None,
        overridable: OverridePermission::None,
        require_review: true,
        required_reviewers: 1,
        active_revision_no: Some(1),
        deleted_at_secs: None,
        revision: 1,
    };
    let document = PolicyDocument {
        mode: EnforcementMode::Enforce,
        self_approval_enabled: false,
        rules: vec![
            rule("r-hash", "hash", "allow", "2027-06-01"),
            rule("r-pub", "publisher", "allow", "2027-06-01"),
            rule("r-drv", "driver", "deny", "2027-06-01"),
        ],
        rule_group_ids: vec![],
        settings: [("vulnerable_driver_blocklist".to_owned(), json!(true))].into(),
    };
    let revision = PolicyRevision {
        id: "rev-1".into(),
        tenant_id: TENANT.into(),
        policy_id: "pol-1".into(),
        revision_no: 1,
        content_sha256: document.content_sha256(),
        parent_revision_no: None,
        rolled_back_from: None,
        document,
        resolved_rule_groups: BTreeMap::new(),
        author_id: "author".into(),
        approvers: vec!["approver".into()],
        published_by: "publisher".into(),
        published_at_secs: AS_OF - 10 * DAY,
        reason: "initial".into(),
        ticket_ref: Some("CHG-1".into()),
        source: "console".into(),
        state: RevisionState::Active,
    };
    (policy, vec![revision])
}

fn event(host: &str, decision: &str, user: &str, at: i64) -> Map<String, Value> {
    serde_json::from_value(json!({
        "occurred_at": format_time(at),
        "computer": host,
        "decision": decision,
        "event_type": "process.exec",
        "user_name": format!("LAB\\{user}"),
        "file_path": format!("C:\\Users\\{user}\\Downloads\\tool.exe"),
        "command_line": format!("tool.exe --profile C:\\Users\\{user}\\cfg --token=Bearer abc.def.ghi"),
    }))
    .unwrap()
}

fn audit_chain() -> Vec<AuditEntry> {
    let log = AuditLog::default();
    let tenant: Uuid7 = TENANT.parse().unwrap();
    for (i, action) in ["policy.publish", "approval.grant"].iter().enumerate() {
        let id: Uuid7 = format!("01900000-0000-7000-8000-00000000010{i}")
            .parse()
            .unwrap();
        log.append(
            NewAuditRecord {
                tenant_id: tenant,
                on_behalf_of_tenant: None,
                actor_id: "u-1".into(),
                actor_kind: ActorKind::User,
                actor_display: "Alice Admin".into(),
                auth_method: AuthMethod::Password,
                session_id: None,
                source_ip: "10.1.1.1".into(),
                user_agent: "browser".into(),
                channel: AuditChannel::Console,
                action: (*action).into(),
                category: if i == 0 {
                    AuditCategory::Policy
                } else {
                    AuditCategory::Approval
                },
                outcome: AuditOutcome::Success,
                severity: AuditSeverity::Info,
                target_type: "policy".into(),
                target_id: "pol-1".into(),
                target_display: "Lab baseline".into(),
                before: None,
                after: Some(json!({"owner": "alice"})),
                reason: None,
                ticket_ref: None,
                request_id: "req".into(),
                correlation_id: None,
            },
            id,
            format_time(AS_OF - DAY * (5 - i64::try_from(i).unwrap())),
        );
    }
    log.all_for_tenant(TENANT)
}

/// A lab tenant: enforcing workstation and servers, one workstation in audit
/// mode, one unmanaged host, events from every class.
fn lab() -> EvidenceInputs {
    let mut events = Vec::new();
    for (i, host) in ["ws-01", "srv-web", "srv-db"].iter().enumerate() {
        let offset = i64::try_from(i).unwrap();
        events.push(event(host, "allow", "alice", AS_OF - DAY - offset));
        events.push(event(host, "block", "bob", AS_OF - 2 * DAY - offset));
    }
    // Outside the window and after as_of: excluded.
    events.push(event("ws-01", "block", "carol", AS_OF - 40 * DAY));
    events.push(event("ws-01", "block", "dave", AS_OF + 60));
    EvidenceInputs {
        tenant_id: TENANT.into(),
        tenant_name: "Lab".into(),
        groups: vec![
            group("g-ws", "Workstations", EnforcementMode::Enforce, false),
            group("g-srv", "Servers", EnforcementMode::Enforce, false),
            group("g-un", "Unmanaged", EnforcementMode::PassThrough, true),
        ],
        computers: vec![
            computer(
                "c-1",
                "ws-01",
                "workstation",
                &[],
                "g-ws",
                EnforcementMode::Enforce,
            ),
            computer(
                "c-2",
                "ws-02",
                "workstation",
                &[],
                "g-ws",
                EnforcementMode::Audit,
            ),
            computer(
                "c-3",
                "srv-web",
                "server",
                &["internet-facing"],
                "g-srv",
                EnforcementMode::Enforce,
            ),
            computer(
                "c-4",
                "srv-db",
                "server",
                &[],
                "g-srv",
                EnforcementMode::Enforce,
            ),
            computer(
                "c-5",
                "kiosk",
                "workstation",
                &[],
                "g-un",
                EnforcementMode::PassThrough,
            ),
        ],
        policies: vec![policy()],
        exceptions: vec![PolicyExceptionRecord {
            id: "exc-1".into(),
            tenant_id: TENANT.into(),
            kind: ExceptionKind::PathExclusion,
            object_ref: "C:\\Vendor\\tool.exe".into(),
            scope: json!({"groups": ["g-ws"]}),
            justification: "line of business".into(),
            compensating_controls: vec!["monitoring".into()],
            risk_before: RiskLevel::High,
            risk_after: RiskLevel::Low,
            caveats: None,
            owner_id: "owner".into(),
            approved_by: Some("approver".into()),
            ticket_ref: None,
            created_at_unix_secs: AS_OF - 30 * DAY,
            expires_at_unix_secs: Some(AS_OF + 60 * DAY),
            next_review_at_unix_secs: AS_OF + 90 * DAY,
            status: ExceptionStatus::Active,
            definition: json!({}),
            compensating_control_details: Vec::new(),
            accepted_by: None,
            accepted_at_unix_secs: None,
        }],
        events,
        audit: audit_chain(),
        attestations: vec![Attestation {
            id: "att-1".into(),
            tenant_id: TENANT.into(),
            ism_id: "ISM-0123".into(),
            outcome: Outcome::Effective,
            attester_id: "u-1".into(),
            attester: "Alice Admin".into(),
            statement: "Incident register reviewed.".into(),
            attested_at_secs: AS_OF - 7 * DAY,
            documents: vec![AttestationDocument {
                name: "incident-register.csv".into(),
                sha256: pack_fmt::sha256(b"date,incident\n").to_string(),
                size: 14,
                content: Arc::new(b"date,incident\n".to_vec()),
            }],
        }],
    }
}

fn params(level: MaturityLevel) -> PackParameters {
    PackRequest {
        target_level: level,
        as_of: Some(format_time(AS_OF)),
        ..PackRequest::default()
    }
    .resolve(TENANT, NOW)
    .unwrap()
}

fn signer() -> (SoftwareSigner, Kid) {
    let mut s = SoftwareSigner::new();
    let kid = s
        .generate(
            KeyPurpose::ContentSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    (s, kid)
}

fn files_by_name(zip: &[u8]) -> BTreeMap<String, Vec<u8>> {
    support_bundle::read_zip(zip, pack_fmt::MAX_PACK_BYTES)
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.data))
        .collect()
}

fn json_of(files: &BTreeMap<String, Vec<u8>>, name: &str) -> Value {
    serde_json::from_slice(files.get(name).unwrap_or_else(|| panic!("{name} missing"))).unwrap()
}

fn evaluation<'a>(built: &'a BuiltPack, id: &str) -> &'a Evaluation {
    built.evaluations.iter().find(|e| e.ism_id == id).unwrap()
}

#[test]
fn ml2_pack_has_every_ml2_application_control_folder_with_an_artefact() {
    let (s, kid) = signer();
    let built = build_pack(
        &lab(),
        &params(MaturityLevel::ML2),
        NOW,
        Some(&PackSigner { signer: &s, kid }),
    )
    .unwrap();
    let files = files_by_name(&built.pack.zip);
    let ml2: Vec<&Control> = CONTROLS
        .iter()
        .filter(|c| c.level.is_some_and(|l| l <= MaturityLevel::ML2))
        .collect();
    assert_eq!(ml2.len(), 14);
    for control in ml2 {
        let eval = json_of(
            &files,
            &format!("controls/{}/evaluation.json", control.ism_id),
        );
        assert_eq!(eval["schema"], EVALUATION_SCHEMA);
        let refs = eval["evidence_refs"].as_array().unwrap();
        assert!(!refs.is_empty(), "{} has no artefact", control.ism_id);
        for r in refs {
            assert!(
                files.contains_key(r.as_str().unwrap()),
                "{} references missing {r}",
                control.ism_id
            );
        }
    }
    // ML3-only controls are not in an ML2 pack.
    assert!(!files.contains_key("controls/ISM-1658/evaluation.json"));
    for required in [
        "index.html",
        "summary.pdf",
        "summary.json",
        "manifest.json",
        "manifest.sig",
        "signing/public_key.pem",
        "policy/index.json",
        "policy/content_packs.json",
        "coverage/hosts.json",
        "coverage/unregulated.json",
        "events/sample_allowed.json",
        "events/sample_blocked.json",
        "events/daily_counts.json",
        "logging/integrity.json",
        "logging/retention.json",
        "governance/exceptions.json",
        "governance/attestations.json",
        "governance/policy_changes.json",
        "governance/audit_excerpt.json",
    ] {
        assert!(files.contains_key(required), "{required} missing");
    }
    assert!(files["summary.pdf"].starts_with(b"%PDF-"));

    let public = s.public_key(&kid).unwrap();
    let report = pack_fmt::verify(
        &built.pack.zip,
        &VerifyOptions {
            trusted_keys: vec![public],
            require_signature: true,
        },
    )
    .unwrap();
    assert!(matches!(
        report.signature,
        SignatureStatus::Valid { pinned: true, .. }
    ));
}

#[test]
fn index_html_is_offline() {
    let built = build_pack(&lab(), &params(MaturityLevel::ML3), NOW, None).unwrap();
    let files = files_by_name(&built.pack.zip);
    let html = String::from_utf8(files["index.html"].clone()).unwrap();
    assert!(html.contains("default-src 'none'"));
    for external in ["http://", "https://", "//cdn", "<script", "src=\"http"] {
        assert!(!html.contains(external), "index.html references {external}");
    }
    for e in &built.evaluations {
        assert!(html.contains(&e.ism_id));
    }
    // Every local link resolves inside the pack.
    for part in html.split("href=\"").skip(1) {
        let target = part.split('"').next().unwrap();
        assert!(files.contains_key(target), "dangling link {target}");
    }
}

#[test]
fn altering_any_file_makes_verification_fail() {
    let (s, kid) = signer();
    let built = build_pack(
        &lab(),
        &params(MaturityLevel::ML2),
        NOW,
        Some(&PackSigner { signer: &s, kid }),
    )
    .unwrap();
    let opts = VerifyOptions {
        trusted_keys: vec![s.public_key(&kid).unwrap()],
        require_signature: true,
    };
    let entries = support_bundle::read_zip(&built.pack.zip, pack_fmt::MAX_PACK_BYTES).unwrap();
    for i in 0..entries.len() {
        let mut tampered = entries.clone();
        tampered[i].data.push(b' ');
        let zip = support_bundle::build_zip(&tampered, AS_OF, pack_fmt::MAX_PACK_BYTES).unwrap();
        assert!(
            pack_fmt::verify(&zip, &opts).is_err(),
            "altering {} must fail",
            entries[i].name
        );
    }
}

#[test]
fn event_samples_include_allowed_and_blocked_from_workstations_and_servers() {
    let built = build_pack(&lab(), &params(MaturityLevel::ML2), NOW, None).unwrap();
    let files = files_by_name(&built.pack.zip);
    for (name, decision) in [
        ("events/sample_allowed.json", "allow"),
        ("events/sample_blocked.json", "block"),
    ] {
        let sample = json_of(&files, name);
        let events = sample["events"].as_array().unwrap();
        let classes: BTreeSet<&str> = events
            .iter()
            .filter_map(|e| e["asset_class"].as_str())
            .collect();
        assert!(classes.contains("workstation"), "{name}: {classes:?}");
        assert!(
            classes.contains("internet_facing_server")
                && classes.contains("non_internet_facing_server"),
            "{name}: {classes:?}"
        );
        for e in events {
            assert_eq!(e["event"]["decision"], decision);
            assert_eq!(e["ism_0585_missing"], json!([]));
        }
        // Out-of-window and post-as_of events are excluded.
        let text = serde_json::to_string(events).unwrap();
        assert_eq!(events.len(), 3, "{name}: {text}");
    }
    let daily = json_of(&files, "events/daily_counts.json");
    let days = daily.as_array().unwrap();
    assert_eq!(days.len(), 31);
    let total: u64 = days
        .iter()
        .map(|d| d["allowed"].as_u64().unwrap() + d["blocked"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 6);
    assert_eq!(evaluation(&built, "ISM-1660").outcome, Outcome::Effective);
}

#[test]
fn sample_size_is_capped_per_asset_class() {
    let mut inputs = lab();
    for i in 0..20 {
        inputs
            .events
            .push(event("ws-01", "block", "erin", AS_OF - 3 * DAY - i));
    }
    let mut p = params(MaturityLevel::ML2);
    p.sample_size = 5;
    let built = build_pack(&inputs, &p, NOW, None).unwrap();
    let files = files_by_name(&built.pack.zip);
    let sample = json_of(&files, "events/sample_blocked.json");
    assert_eq!(sample["per_class"]["workstation"], 5);
    assert_eq!(sample["per_class"]["internet_facing_server"], 1);
}

#[test]
fn redaction_removes_raw_usernames_unless_identities_are_included() {
    let mut p = params(MaturityLevel::ML2);
    p.include_raw_events = true;
    let built = build_pack(&lab(), &p, NOW, None).unwrap();
    for (name, data) in files_by_name(&built.pack.zip) {
        if name == "summary.pdf" {
            continue;
        }
        let text = String::from_utf8_lossy(&data).to_ascii_lowercase();
        for user in ["alice", "bob"] {
            assert!(!text.contains(user), "{name} leaks `{user}`");
        }
        assert!(
            !text.contains("abc.def.ghi"),
            "{name} leaks a bearer secret"
        );
    }

    p.redaction_profile = RedactionProfile::IncludeIdentities;
    let built = build_pack(&lab(), &p, NOW, None).unwrap();
    let files = files_by_name(&built.pack.zip);
    let text = String::from_utf8_lossy(&files["events/sample_blocked.json"]).into_owned();
    assert!(text.contains("bob"));
    assert!(!text.contains("abc.def.ghi"), "secrets are always redacted");
}

#[test]
fn hosts_in_audit_fail_enforcement_controls() {
    let built = build_pack(&lab(), &params(MaturityLevel::ML3), NOW, None).unwrap();
    let ws = evaluation(&built, "ISM-0843");
    assert_eq!(ws.outcome, Outcome::Ineffective);
    // ws-01 enforcing; ws-02 audit; kiosk unregulated.
    assert_eq!(ws.scope_counts.total, 3);
    assert_eq!(ws.scope_counts.passing, 1);
    assert_eq!(ws.scope_counts.failing, 2);
    assert!(ws.explanation.contains("1 in audit mode"));
    assert_eq!(evaluation(&built, "ISM-1490").outcome, Outcome::Effective);
    assert_eq!(evaluation(&built, "ISM-1656").outcome, Outcome::Effective);
    assert_eq!(built.achieved_level, MaturityLevel::ML0);

    let files = files_by_name(&built.pack.zip);
    let evidence = json_of(&files, "controls/ISM-0843/evidence.json");
    let failing: BTreeSet<&str> = evidence["detail"]["failing_hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["hostname"].as_str().unwrap())
        .collect();
    assert_eq!(failing, ["kiosk", "ws-02"].into());
    let unregulated = json_of(&files, "coverage/unregulated.json");
    assert_eq!(unregulated.as_array().unwrap().len(), 1);
}

#[test]
fn process_controls_use_attestations_or_no_visibility() {
    let built = build_pack(&lab(), &params(MaturityLevel::ML3), NOW, None).unwrap();
    let attested = evaluation(&built, "ISM-0123");
    assert_eq!(attested.outcome, Outcome::Effective);
    assert_eq!(attested.evidence_quality, EvidenceQuality::Poor);
    let slot = attested.manual_attestation.as_ref().unwrap();
    assert!(slot.required);
    let doc = &slot.attestations[0].documents[0];
    assert_eq!(
        doc,
        "controls/ISM-0123/attestations/att-1/incident-register.csv"
    );
    assert!(attested.evidence_refs.contains(doc));
    let files = files_by_name(&built.pack.zip);
    assert_eq!(files[doc.as_str()], b"date,incident\n");

    for id in ["ISM-1906", "ISM-0140", "ISM-1907", "ISM-0109"] {
        let e = evaluation(&built, id);
        assert_eq!(e.outcome, Outcome::NoVisibility, "{id}");
        assert!(
            e.manual_attestation
                .as_ref()
                .unwrap()
                .attestations
                .is_empty()
        );
    }
}

#[test]
fn every_enforcing_lab_meets_ml1_with_policy_and_logging_evidence() {
    let mut inputs = lab();
    inputs
        .computers
        .retain(|c| c.mode == EnforcementMode::Enforce);
    let built = build_pack(&inputs, &params(MaturityLevel::ML3), NOW, None).unwrap();
    for id in ["ISM-0843", "ISM-1657", "ISM-1870"] {
        assert_eq!(evaluation(&built, id).outcome, Outcome::Effective, "{id}");
    }
    assert_eq!(evaluation(&built, "ISM-1544").outcome, Outcome::Effective);
    assert_eq!(evaluation(&built, "ISM-1582").outcome, Outcome::Effective);
    assert_eq!(evaluation(&built, "ISM-1815").outcome, Outcome::Effective);
    assert_eq!(evaluation(&built, "ISM-1658").outcome, Outcome::Effective);
    assert_eq!(evaluation(&built, "ISM-1659").outcome, Outcome::Effective);
    assert_eq!(evaluation(&built, "ISM-0955").outcome, Outcome::Effective);
    assert_eq!(evaluation(&built, "ISM-0585").outcome, Outcome::Effective);
    // ML2 needs process attestations Palisade cannot see.
    assert_eq!(built.achieved_level, MaturityLevel::ML1);
}

#[test]
fn stale_reviews_and_broken_audit_chains_are_ineffective() {
    let mut inputs = lab();
    inputs.policies[0].1[0].document.rules[0].review_by = Some("2025-01-01".into());
    inputs.audit[1].action = "tampered".into();
    let built = build_pack(&inputs, &params(MaturityLevel::ML2), NOW, None).unwrap();
    assert_eq!(evaluation(&built, "ISM-1582").outcome, Outcome::Ineffective);
    assert_eq!(evaluation(&built, "ISM-1815").outcome, Outcome::Ineffective);
    let files = files_by_name(&built.pack.zip);
    let stale = json_of(&files, "governance/stale_rules.json");
    assert_eq!(stale[0]["rule_id"], "r-hash");
    assert_eq!(stale[0]["status"], "overdue");
}

#[test]
fn regeneration_for_the_same_as_of_is_identical_apart_from_the_manifest() {
    let a = build_pack(&lab(), &params(MaturityLevel::ML2), NOW, None).unwrap();
    let mut later = lab();
    // Data arriving after as_of does not change the evaluation.
    later
        .events
        .push(event("ws-01", "allow", "zoe", AS_OF + 30));
    let b = build_pack(&later, &params(MaturityLevel::ML2), NOW + 86_400, None).unwrap();
    assert_eq!(
        a.pack.manifest.content_sha256,
        b.pack.manifest.content_sha256
    );
    assert_ne!(a.pack.manifest.generated_at, b.pack.manifest.generated_at);
    let strip = |zip: &[u8]| {
        let mut f = files_by_name(zip);
        f.remove("manifest.json");
        f
    };
    assert_eq!(strip(&a.pack.zip), strip(&b.pack.zip));
}

#[test]
fn evaluation_json_matches_its_schema() {
    let built = build_pack(&lab(), &params(MaturityLevel::ML3), NOW, None).unwrap();
    let files = files_by_name(&built.pack.zip);
    let schema = serde_json::to_value(schemars::schema_for!(Evaluation)).unwrap();
    let required: BTreeSet<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let properties: BTreeSet<&str> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let outcomes: BTreeSet<&str> = [
        "Not assessed",
        "Effective",
        "Alternate control",
        "Ineffective",
        "No visibility",
        "Not implemented",
        "Not applicable",
    ]
    .into();
    for e in &built.evaluations {
        let raw = &files[&format!("controls/{}/evaluation.json", e.ism_id)];
        let value: Value = serde_json::from_slice(raw).unwrap();
        let keys: BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert!(required.is_subset(&keys), "{}: missing required", e.ism_id);
        assert!(keys.is_subset(&properties), "{}: unknown key", e.ism_id);
        assert!(outcomes.contains(value["outcome"].as_str().unwrap()));
        assert!(
            ["Excellent", "Good", "Fair", "Poor"]
                .contains(&value["evidence_quality"].as_str().unwrap())
        );
        // Round-trips through the strict type.
        let parsed: Evaluation = serde_json::from_value(value).unwrap();
        assert_eq!(&parsed, e);
    }
}

#[test]
fn scope_filters_hosts_and_rejects_unknown_groups() {
    let mut p = params(MaturityLevel::ML2);
    p.scope.asset_classes = vec![AssetClass::InternetFacingServer];
    let built = build_pack(&lab(), &p, NOW, None).unwrap();
    assert_eq!(
        evaluation(&built, "ISM-0843").outcome,
        Outcome::NotApplicable
    );
    assert_eq!(evaluation(&built, "ISM-1490").outcome, Outcome::Effective);
    let files = files_by_name(&built.pack.zip);
    let sample = json_of(&files, "events/sample_blocked.json");
    assert_eq!(sample["events"].as_array().unwrap().len(), 1);

    p.scope = PackScope {
        group_ids: vec!["nope".into()],
        asset_classes: vec![],
    };
    assert!(matches!(
        build_pack(&lab(), &p, NOW, None),
        Err(EvidenceBuildError::InvalidRequest(_))
    ));
}

#[test]
fn request_validation() {
    let ok = PackRequest::default().resolve(TENANT, NOW).unwrap();
    assert_eq!(ok.target_level, MaturityLevel::ML2);
    assert_eq!(ok.strategies, vec![Strategy::ApplicationControl]);
    assert_eq!(ok.sample_window_days, 30);
    assert_eq!(ok.sample_size, 50);
    assert_eq!(ok.as_of_unix, NOW);
    assert_eq!(ok.redaction_profile, RedactionProfile::HashIdentities);
    for bad in [
        PackRequest {
            target_level: MaturityLevel::ML0,
            ..PackRequest::default()
        },
        PackRequest {
            as_of: Some("yesterday".into()),
            ..PackRequest::default()
        },
        PackRequest {
            as_of: Some(format_time(NOW + 10)),
            ..PackRequest::default()
        },
        PackRequest {
            sample_window_days: Some(0),
            ..PackRequest::default()
        },
        PackRequest {
            sample_size: Some(10_000),
            ..PackRequest::default()
        },
    ] {
        assert!(bad.resolve(TENANT, NOW).is_err(), "{bad:?}");
    }
    let parsed: PackRequest = serde_json::from_value(json!({
        "target_level": "ML3",
        "scope": {"asset_classes": ["workstation"]},
        "sample_window_days": 7,
        "redaction_profile": "include_identities"
    }))
    .unwrap();
    assert_eq!(parsed.target_level, MaturityLevel::ML3);
    assert!(serde_json::from_value::<PackRequest>(json!({"bogus": 1})).is_err());
}

#[test]
fn asset_classes_follow_machine_type_and_tags() {
    let ws = computer("a", "a", "workstation", &[], "g", EnforcementMode::Enforce);
    let ifs = computer(
        "b",
        "b",
        "server",
        &["Internet-Facing"],
        "g",
        EnforcementMode::Enforce,
    );
    let nifs = computer("c", "c", "dc", &[], "g", EnforcementMode::Enforce);
    assert_eq!(asset_class(&ws), AssetClass::Workstation);
    assert_eq!(asset_class(&ifs), AssetClass::InternetFacingServer);
    assert_eq!(asset_class(&nifs), AssetClass::NonInternetFacingServer);
}

#[test]
fn profile_paths_are_pseudonymised() {
    let r = Redactor {
        profile: RedactionProfile::HashIdentities,
        salt: "s".into(),
    };
    let out = r.scrub_profile_paths(r"C:\Users\mallory\x and C:\Users\Public\y and /home/eve/z");
    assert!(!out.contains("mallory") && !out.contains("eve"));
    assert!(out.contains(r"C:\Users\Public\y"));
    assert_eq!(r.scrub_profile_paths(&out), out, "pseudonyms are stable");
}

#[test]
fn store_lists_and_expires_packs() {
    let store = EvidenceStore::with_retention_days(1);
    let built = build_pack(&lab(), &params(MaturityLevel::ML2), NOW, None).unwrap();
    let p = params(MaturityLevel::ML2);
    let info = store.insert("pack-1".into(), TENANT, &built, &p, "u-1", NOW);
    assert_eq!(info.sha256, built.pack.sha256.to_string());
    assert_eq!(store.list(TENANT, NOW).len(), 1);
    assert!(store.list("other", NOW).is_empty());
    assert!(store.get(TENANT, "pack-1", NOW).is_some());
    assert!(store.get("other", "pack-1", NOW).is_none());
    assert!(store.get(TENANT, "pack-1", NOW + DAY).is_none());
    assert!(store.list(TENANT, NOW + DAY).is_empty());
}

#[test]
fn document_names_are_safe() {
    assert!(valid_document_name("soc-runbook_v2.pdf"));
    for bad in ["", ".hidden", "../x", "a/b", "a b", &"x".repeat(101)] {
        assert!(!valid_document_name(bad), "{bad}");
    }
}

#[test]
fn reserved_names_never_collide_with_evidence() {
    let (files, _, _) = build_files(&lab(), &params(MaturityLevel::ML3)).unwrap();
    let names: Vec<&str> = files.iter().map(|f: &ZipEntry| f.name.as_str()).collect();
    for reserved in [
        pack_fmt::MANIFEST_PATH,
        pack_fmt::SIGNATURE_PATH,
        pack_fmt::PUBLIC_KEY_PATH,
        pack_fmt::VERIFY_INSTRUCTIONS_PATH,
    ] {
        assert!(!names.contains(&reserved));
    }
    let unique: BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(unique.len(), names.len(), "duplicate file names");
}
