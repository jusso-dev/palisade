//! Comprehensive unit tests for `palisade_policy::gitops` (#193).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::layout::{
    CANONICAL_DIRS, CONFIG_FILE, GITATTRIBUTES_FILE, LINT_CONFIG_FILE, LayoutError, LintConfig,
    PolicyPatch, PromotionStrategy, RepoConfig, ScaffoldOptions, SimulationThresholds,
    load_layout_from_map, scaffold_repo,
};
use super::plan::{
    DriftReport, FieldDiff, GitOpsExitCode, MANAGED_BY_ANNOTATION, ManagedObject, PlanActionKind,
    PlanError, PlanFile, PlanOptions, ResourceKind, SuggestedRulePatch, check_stale_revisions,
    compute_bundle_hash, compute_plan, detect_drift, diff_json_values, evaluate_gate_exit_code,
    export_drift_patch, export_suggested_patch, is_managed_by, managed_by_owner, managed_by_value,
    object_key,
};
use super::report::{
    ChangeKind, CiGateInput, CiReportInput, CommentForge, CommentOutcome, EnvSimulationImpact,
    ExistingComment, ForgeKind, LintDiagnostic, LintSeverity, LintSummary, PrCommentTarget,
    ReportError, RiskFlag, SimulationImpact, TestFailure, TestSummary, comment_marker,
    compute_semantic_diff, detect_risky_rule_change, evaluate_ci_gates, is_user_writable_path,
    post_or_update_sticky_comment, render_markdown_report,
};

fn sample_policy_obj(
    id: &str,
    name: &str,
    mode: &str,
    rev: u64,
    owner: Option<&str>,
) -> ManagedObject {
    let mut annotations = BTreeMap::new();
    if let Some(repo) = owner {
        annotations.insert(MANAGED_BY_ANNOTATION.to_owned(), managed_by_value(repo));
    }
    ManagedObject {
        kind: ResourceKind::Policy,
        id: id.to_owned(),
        name: name.to_owned(),
        tenant_id: Some("root".to_owned()),
        revision: rev,
        annotations,
        spec: json!({
            "id": id,
            "name": name,
            "mode": mode,
            "blocklists": ["recommended-blocklist"],
            "rules": [
                {
                    "id": "r-1",
                    "action": "allow",
                    "rule_type": "publisher",
                    "match_value": "CN=Example Vendor",
                    "owner": "sec-ops",
                    "justification": "Core signed tools"
                }
            ]
        }),
    }
}

#[test]
fn scaffold_repo_loads_and_applies_prod_overlay() {
    assert_eq!(CANONICAL_DIRS.len(), 10);
    let opts = ScaffoldOptions::default();
    let files = scaffold_repo(&opts);
    assert!(files.contains_key(CONFIG_FILE));
    assert!(files.contains_key(LINT_CONFIG_FILE));
    assert!(files.contains_key(GITATTRIBUTES_FILE));
    assert!(files[GITATTRIBUTES_FILE].contains("*.yaml text eol=lf"));
    assert!(files.contains_key(".github/workflows/palisade-gitops.yml"));
    assert!(files[".github/workflows/palisade-gitops.yml"].contains("ubuntu-latest"));

    // Load without env overlay -> base mode is audit.
    let base = load_layout_from_map(&files, None).unwrap();
    assert_eq!(base.applied_patches, 0);
    assert_eq!(base.objects.len(), 2);
    // Dependency ordering: RuleGroup before Policy.
    assert_eq!(base.objects[0].kind, ResourceKind::RuleGroup);
    assert_eq!(base.objects[1].kind, ResourceKind::Policy);
    assert_eq!(base.objects[1].spec["mode"], "audit");
    assert_eq!(base.objects[1].tenant_id.as_deref(), Some("root"));

    // Load with prod overlay -> mode patched to enforce.
    let prod = load_layout_from_map(&files, Some("prod")).unwrap();
    assert_eq!(prod.applied_patches, 1);
    assert_eq!(prod.env.as_deref(), Some("prod"));
    assert_eq!(prod.objects[1].spec["mode"], "enforce");
    assert_ne!(base.bundle_hash, prod.bundle_hash);

    // Check promotion strategies parsed cleanly.
    assert_eq!(
        prod.config.environments["dev"].promotion,
        PromotionStrategy::Directory
    );
    assert_eq!(
        prod.config.environments["staging"].promotion,
        PromotionStrategy::Branch {
            branch: "main".to_owned()
        }
    );
    assert_eq!(
        prod.config.environments["prod"].promotion,
        PromotionStrategy::Tag {
            prefix: "palisade/prod/".to_owned()
        }
    );

    // Scaffold without default_tenant.
    let no_tenant_opts = ScaffoldOptions {
        default_tenant: None,
        ..ScaffoldOptions::default()
    };
    let files2 = scaffold_repo(&no_tenant_opts);
    let loaded2 = load_layout_from_map(&files2, None).unwrap();
    assert_eq!(loaded2.config.server.default_tenant, None);
}

#[test]
fn multi_tenant_layout_and_all_resource_dirs() {
    let mut files = BTreeMap::new();
    files.insert(
        CONFIG_FILE.to_owned(),
        "\
server:
  url: https://palisade.example.internal
tenants:
  tenants/acme:
    tenant_id: tenant-acme
    display_name: Acme Corp
  tenants/acme/sub:
    tenant_id: tenant-acme-sub
environments:
  staging:
    tenant_id: tenant-staging-fallback
"
        .to_owned(),
    );
    files.insert(
        "tenants/acme/policies/base.yaml".to_owned(),
        "\
schema_version: 1.0.0
metadata:
  annotations:
    palisade.dev/managed-by: gitops:repo-1
    ignored_num: 42
policy:
  id: pol-acme
  name: Acme Policy
  mode: audit
"
        .to_owned(),
    );
    files.insert(
        "tenants/acme/sub/groups/workstations.yaml".to_owned(),
        "id: grp-1\nname: Workstations\n".to_owned(),
    );
    files.insert(
        "assignments/assign.yaml".to_owned(),
        "id: asg-1\n".to_owned(),
    );
    files.insert(
        "assignments/assign2.yaml".to_owned(),
        "id: asg-2\n".to_owned(),
    );
    files.insert(
        "messages/block.yaml".to_owned(),
        "id: msg-1\nname: Block\n".to_owned(),
    );
    files.insert(
        "catalogue/app.yaml".to_owned(),
        "id: cat-1\nname: App\n".to_owned(),
    );
    files.insert(
        "exceptions/exc.yaml".to_owned(),
        "id: exc-1\nname: Exc\n".to_owned(),
    );
    files.insert(
        "blocklists/bl.json".to_owned(),
        "{\"id\":\"bl-1\",\"name\":\"BL\"}".to_owned(),
    );
    files.insert("tests/basic.yaml".to_owned(), "cases: []\n".to_owned());
    files.insert("corpus/events.jsonl".to_owned(), "{}\n".to_owned());
    files.insert("README.md".to_owned(), "# Docs\n".to_owned());
    files.insert("top.yaml".to_owned(), "id: ignored\n".to_owned());
    files.insert(
        "unknown-dir/item.yaml".to_owned(),
        "id: ignored\n".to_owned(),
    );

    let loaded = load_layout_from_map(&files, Some("staging")).unwrap();
    assert_eq!(loaded.test_files, vec!["tests/basic.yaml"]);
    assert_eq!(loaded.corpus_files, vec!["corpus/events.jsonl"]);
    assert_eq!(loaded.objects.len(), 8);

    // Check dependency order across all kinds (and ID tie-breaking within same kind).
    let kinds: Vec<ResourceKind> = loaded.objects.iter().map(|o| o.kind).collect();
    assert_eq!(
        kinds,
        vec![
            ResourceKind::Policy,
            ResourceKind::Group,
            ResourceKind::Assignment,
            ResourceKind::Assignment,
            ResourceKind::Message,
            ResourceKind::Catalogue,
            ResourceKind::Exception,
            ResourceKind::Blocklist,
        ]
    );
    // Longest prefix tenant mapping wins.
    assert_eq!(loaded.objects[0].tenant_id.as_deref(), Some("tenant-acme"));
    assert_eq!(
        loaded.objects[0]
            .annotations
            .get(MANAGED_BY_ANNOTATION)
            .map(String::as_str),
        Some("gitops:repo-1")
    );
    assert_eq!(
        loaded.objects[1].tenant_id.as_deref(),
        Some("tenant-acme-sub")
    );
    // Root-level resource falls back to environment tenant_id.
    assert_eq!(
        loaded.objects[2].tenant_id.as_deref(),
        Some("tenant-staging-fallback")
    );
    // Name falls back to ID when absent.
    assert_eq!(loaded.objects[2].name, "asg-1");

    // Exact tenant prefix match.
    assert_eq!(
        loaded
            .config
            .resolve_tenant_for_path("tenants/acme")
            .map(|t| t.tenant_id.as_str()),
        Some("tenant-acme")
    );
    assert!(loaded.config.overlay_dir_for("staging").as_deref() == Some("environments/staging"));
    assert!(loaded.config.overlay_dir_for("nope").is_none());
}

#[test]
fn layout_validation_and_error_paths() {
    // Missing palisade.yaml
    let err = load_layout_from_map(&BTreeMap::new(), None).unwrap_err();
    assert_eq!(err, LayoutError::MissingConfig);
    assert!(err.to_string().contains(CONFIG_FILE));

    // Bad YAML syntax in palisade.yaml
    let err = RepoConfig::from_yaml("server: [unclosed").unwrap_err();
    assert!(matches!(err, LayoutError::Parse { .. }));
    assert!(err.to_string().contains("failed to parse"));

    // Unknown field in palisade.yaml
    let err = RepoConfig::from_yaml("server:\n  url: https://a.example\nextra: 1\n").unwrap_err();
    assert!(matches!(err, LayoutError::Parse { .. }));

    // Bad URL
    let err = RepoConfig::from_yaml("server:\n  url: ftp://bad.example\n").unwrap_err();
    assert!(matches!(err, LayoutError::Validation(_)));
    assert!(err.to_string().contains("invalid GitOps configuration"));

    // Bad lint profile
    let err =
        RepoConfig::from_yaml("server:\n  url: http://localhost:8443\nlint:\n  profile: unknown\n")
            .unwrap_err();
    assert!(err.to_string().contains("lint.profile"));

    // Bad lint fail_on
    let err = RepoConfig::from_yaml(
        "server:\n  url: https://localhost:8443\nlint:\n  fail_on: critical\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("lint.fail_on"));

    // Bad tenant dir traversal & empty tenant_id
    let err = RepoConfig::from_yaml(
        "server:\n  url: https://a.example\ntenants:\n  ../escape:\n    tenant_id: t1\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("clean relative path"));

    let err = RepoConfig::from_yaml(
        "server:\n  url: https://a.example\ntenants:\n  acme:\n    tenant_id: \"   \"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("tenant_id"));

    // Bad environment name & overlay_dir
    let err =
        RepoConfig::from_yaml("server:\n  url: https://a.example\nenvironments:\n  a/b: {}\n")
            .unwrap_err();
    assert!(err.to_string().contains("single safe path segment"));

    let err = RepoConfig::from_yaml(
        "server:\n  url: https://a.example\nenvironments:\n  prod:\n    overlay_dir: ../evil\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("overlay_dir"));

    // Unknown environment
    let mut files = BTreeMap::new();
    files.insert(
        CONFIG_FILE.to_owned(),
        "server:\n  url: https://a.example\n".to_owned(),
    );
    let err = load_layout_from_map(&files, Some("ghost")).unwrap_err();
    assert_eq!(err, LayoutError::UnknownEnvironment("ghost".to_owned()));
    assert!(err.to_string().contains("ghost"));

    // Unsafe repo path
    let mut bad_path = files.clone();
    bad_path.insert("../outside.yaml".to_owned(), "id: x\n".to_owned());
    assert!(matches!(
        load_layout_from_map(&bad_path, None),
        Err(LayoutError::Validation(_))
    ));

    // Bad manifest YAML, non-object manifest, missing id
    let mut bad_manifest = files.clone();
    bad_manifest.insert("policies/bad.yaml".to_owned(), "not: [valid".to_owned());
    assert!(matches!(
        load_layout_from_map(&bad_manifest, None),
        Err(LayoutError::Parse { .. })
    ));

    let mut non_obj = files.clone();
    non_obj.insert("policies/list.yaml".to_owned(), "- a\n- b\n".to_owned());
    assert!(matches!(
        load_layout_from_map(&non_obj, None),
        Err(LayoutError::Parse { .. })
    ));

    let mut missing_id = files.clone();
    missing_id.insert("policies/noid.yaml".to_owned(), "name: X\n".to_owned());
    assert!(matches!(
        load_layout_from_map(&missing_id, None),
        Err(LayoutError::Parse { .. })
    ));

    // Patch errors: bad patch yaml, missing target, non-object base
    let err = PolicyPatch::from_yaml("p.yaml", "target_id: [").unwrap_err();
    assert!(matches!(err, LayoutError::Parse { .. }));
    let err = PolicyPatch::from_yaml("p.yaml", "unknown_field: 1\n").unwrap_err();
    assert!(matches!(err, LayoutError::Parse { .. }));

    let mut missing_target = BTreeMap::new();
    missing_target.insert(
        CONFIG_FILE.to_owned(),
        "server:\n  url: https://a.example\nenvironments:\n  prod: {}\n".to_owned(),
    );
    missing_target.insert(
        "environments/prod/p.yaml".to_owned(),
        "target_id: missing\nset_mode: enforce\n".to_owned(),
    );
    let err = load_layout_from_map(&missing_target, Some("prod")).unwrap_err();
    assert!(matches!(err, LayoutError::PatchError(_)));
    assert!(err.to_string().contains("overlay patch failed"));

    // PolicyPatch apply_to_value: add/replace/remove rules, patch_fields, non-object error
    let patch = PolicyPatch {
        target_id: "pol-1".to_owned(),
        target_kind: ResourceKind::Policy,
        set_mode: Some("enforce".to_owned()),
        add_rules: vec![
            json!({"id": "r-1", "action": "deny"}),
            json!({"id": "r-3", "action": "allow"}),
            json!({"action": "allow"}),
        ],
        remove_rule_ids: vec!["r-2".to_owned()],
        patch_fields: BTreeMap::from([("description".to_owned(), json!("Prod override"))]),
    };
    let patched = patch
        .apply_to_value(&json!({
            "mode": "audit",
            "rules": [
                {"id": "r-1", "action": "allow"},
                {"id": "r-2", "action": "allow"}
            ]
        }))
        .unwrap();
    assert_eq!(patched["mode"], "enforce");
    assert_eq!(patched["description"], "Prod override");
    let rules = patched["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0]["action"], "deny");
    assert_eq!(rules[1]["id"], "r-3");

    // Patching object with no pre-existing rules array creates one.
    let patched_no_rules = patch.apply_to_value(&json!({"mode": "audit"})).unwrap();
    assert_eq!(patched_no_rules["rules"].as_array().unwrap().len(), 3);

    // Non-object base fails.
    assert!(matches!(
        patch.apply_to_value(&json!("scalar")),
        Err(LayoutError::PatchError(_))
    ));

    // Patch without set_mode and without remove_rule_ids (add-only).
    let add_only = PolicyPatch {
        target_id: "pol-1".to_owned(),
        target_kind: ResourceKind::Policy,
        set_mode: None,
        add_rules: vec![json!({"id": "r-9", "action": "allow"})],
        remove_rule_ids: Vec::new(),
        patch_fields: BTreeMap::new(),
    };
    let added_only_res = add_only.apply_to_value(&json!({"rules": []})).unwrap();
    assert_eq!(added_only_res["rules"].as_array().unwrap().len(), 1);

    // LintConfig default check.
    let lint_def = LintConfig::default();
    assert_eq!(lint_def.profile, "ml2");
    assert_eq!(lint_def.fail_on, "error");
    assert!(lint_def.require_governance_metadata);
}

#[test]
fn planner_ownership_dependency_ordering_prune_adopt_and_stale_check() {
    assert_eq!(ResourceKind::from_dir("nope"), None);
    assert_eq!(ResourceKind::RuleGroup.to_string(), "rule_group");
    assert_eq!(object_key(ResourceKind::Policy, "p1"), "policy:p1");

    let mut ann = BTreeMap::new();
    assert_eq!(managed_by_owner(&ann), None);
    ann.insert(MANAGED_BY_ANNOTATION.to_owned(), "gitops:repo-a".to_owned());
    assert!(is_managed_by(&ann, "repo-a"));
    assert!(!is_managed_by(&ann, "repo-b"));

    // Desired objects out of dependency order: Policy, Assignment, RuleGroup, Group.
    let desired = vec![
        sample_policy_obj("pol-1", "Base Policy", "enforce", 0, None),
        sample_policy_obj("pol-same", "Same Policy", "audit", 0, None),
        sample_policy_obj("pol-unmanaged", "Unmanaged", "enforce", 0, None),
        sample_policy_obj("pol-foreign", "Foreign", "enforce", 0, None),
        ManagedObject {
            kind: ResourceKind::RuleGroup,
            id: "rg-1".to_owned(),
            name: "RG 1".to_owned(),
            tenant_id: Some("root".to_owned()),
            revision: 0,
            annotations: BTreeMap::new(),
            spec: json!({"id": "rg-1", "rules": []}),
        },
        ManagedObject {
            kind: ResourceKind::Assignment,
            id: "asg-1".to_owned(),
            name: "Assign 1".to_owned(),
            tenant_id: None,
            revision: 0,
            annotations: BTreeMap::new(),
            spec: json!({"id": "asg-1"}),
        },
        ManagedObject {
            kind: ResourceKind::Group,
            id: "grp-1".to_owned(),
            name: "Group 1".to_owned(),
            tenant_id: None,
            revision: 0,
            annotations: BTreeMap::new(),
            spec: json!({"id": "grp-1"}),
        },
    ];

    // Live server state.
    let current = vec![
        sample_policy_obj("pol-1", "Base Policy", "audit", 4, Some("repo-a")),
        sample_policy_obj("pol-same", "Same Policy", "audit", 2, Some("repo-a")),
        sample_policy_obj("pol-unmanaged", "Unmanaged", "audit", 1, None),
        sample_policy_obj("pol-foreign", "Foreign", "audit", 3, Some("repo-other")),
        // Managed objects removed from Git -> deleted when prune=true in reverse dependency order.
        sample_policy_obj("pol-orphan-b", "Orphan B", "audit", 7, Some("repo-a")),
        sample_policy_obj("pol-orphan", "Orphan Policy", "audit", 7, Some("repo-a")),
        ManagedObject {
            kind: ResourceKind::RuleGroup,
            id: "rg-orphan".to_owned(),
            name: "Orphan RG".to_owned(),
            tenant_id: Some("root".to_owned()),
            revision: 5,
            annotations: BTreeMap::from([(
                MANAGED_BY_ANNOTATION.to_owned(),
                managed_by_value("repo-a"),
            )]),
            spec: json!({"id": "rg-orphan"}),
        },
        // Unmanaged orphan must never be pruned.
        sample_policy_obj("pol-manual", "Manual", "audit", 9, None),
    ];

    let opts = PlanOptions {
        repo_id: "repo-a".to_owned(),
        env: "prod".to_owned(),
        commit_sha: "abc1234".to_owned(),
        created_at: "2026-12-11T00:00:00Z".to_owned(),
        prune: true,
        adopt: false,
    };
    let plan = compute_plan(&desired, &current, &opts);
    assert!(plan.has_changes());
    assert_eq!(plan.summary.creates, 3); // rg-1, grp-1, asg-1
    assert_eq!(plan.summary.updates, 1); // pol-1
    assert_eq!(plan.summary.unchanged, 1); // pol-same
    assert_eq!(plan.summary.skipped_unmanaged, 2); // pol-unmanaged + pol-foreign
    assert_eq!(plan.summary.deletes, 3); // pol-orphan, pol-orphan-b before rg-orphan

    // Verify dependency order: rg-1 (Create) before pol-1 (Update), grp-1 before asg-1.
    let pos = |id: &str| plan.actions.iter().position(|a| a.id == id).unwrap();
    assert!(pos("rg-1") < pos("pol-1"));
    assert!(pos("grp-1") < pos("asg-1"));
    // Prune reverse order: policy deleted before rule_group.
    assert!(pos("pol-orphan") < pos("rg-orphan"));
    assert!(plan.actions.iter().all(|a| a.id != "pol-manual"));

    // Plan JSON round-trip & error.
    let raw = plan.to_json().unwrap();
    let parsed = PlanFile::from_json(&raw).unwrap();
    assert_eq!(parsed, plan);
    let err = PlanFile::from_json("{bad").unwrap_err();
    assert!(err.to_string().contains("plan error"));
    let _ = PlanError("x".to_owned());

    // Stale revision check: matching passes, changed fails with exit code 6.
    assert!(check_stale_revisions(&plan, &plan.server_revisions).is_ok());
    let mut bumped = plan.server_revisions.clone();
    bumped.insert("policy:pol-1".to_owned(), 5);
    let stale_err = check_stale_revisions(&plan, &bumped).unwrap_err();
    assert_eq!(stale_err.exit_code, GitOpsExitCode::StalePlan);
    assert_eq!(stale_err.exit_code.code(), 6);
    assert_eq!(stale_err.conflicts.len(), 1);
    assert!(stale_err.to_string().contains("exit 6"));

    // Adopt mode adopts unmanaged object but still skips foreign-owned object.
    let adopt_opts = PlanOptions {
        adopt: true,
        prune: false,
        ..opts
    };
    let adopt_plan = compute_plan(&desired, &current, &adopt_opts);
    assert_eq!(adopt_plan.summary.adopts, 1);
    assert_eq!(adopt_plan.summary.skipped_unmanaged, 1);
    assert_eq!(adopt_plan.summary.deletes, 0);
    assert!(
        adopt_plan
            .actions
            .iter()
            .any(|a| a.id == "pol-unmanaged" && a.action == PlanActionKind::Adopt)
    );

    // No-change plan.
    let noop_plan = compute_plan(
        &[sample_policy_obj(
            "pol-same",
            "Same Policy",
            "audit",
            0,
            None,
        )],
        &[sample_policy_obj(
            "pol-same",
            "Same Policy",
            "audit",
            2,
            Some("repo-a"),
        )],
        &adopt_opts,
    );
    assert!(!noop_plan.has_changes());
}

#[test]
fn json_diff_bundle_hash_exit_codes_drift_and_patch_export() {
    // Field diff covers object add/remove/modify, array add/remove/modify, scalar root diff, and key escaping.
    let diffs = diff_json_values(
        &json!({"a/b": 1, "keep": true, "old": "x", "arr": [1, 2]}),
        &json!({"a/b": 2, "keep": true, "new": "y", "arr": [1, 3, 4]}),
    );
    assert!(diffs.iter().any(|d| d.path == "/a~1b"));
    assert!(diffs.iter().any(|d| d.path == "/old" && d.after.is_none()));
    assert!(diffs.iter().any(|d| d.path == "/new" && d.before.is_none()));
    assert!(diffs.iter().any(|d| d.path == "/arr/1"));
    assert!(
        diffs
            .iter()
            .any(|d| d.path == "/arr/2" && d.before.is_none())
    );

    let shrink = diff_json_values(&json!([1, 2]), &json!([1]));
    assert_eq!(shrink.len(), 1);
    assert_eq!(shrink[0].path, "/1");

    let scalar = diff_json_values(&json!("a"), &json!("b"));
    assert_eq!(scalar[0].path, "/");

    // Bundle hash is key-order and object-order invariant.
    let o1 = ManagedObject {
        kind: ResourceKind::Policy,
        id: "p1".to_owned(),
        name: "P1".to_owned(),
        tenant_id: None,
        revision: 0,
        annotations: BTreeMap::new(),
        spec: json!({"b": [1, {"y": 2, "x": 1}], "a": 0}),
    };
    let o2 = ManagedObject {
        spec: json!({"a": 0, "b": [1, {"x": 1, "y": 2}]}),
        ..o1.clone()
    };
    assert_eq!(compute_bundle_hash(&[o1]), compute_bundle_hash(&[o2]));
    let scalar_obj = ManagedObject {
        kind: ResourceKind::Message,
        id: "m1".to_owned(),
        name: "M1".to_owned(),
        tenant_id: None,
        revision: 0,
        annotations: BTreeMap::new(),
        spec: Value::String("hello".to_owned()),
    };
    assert_eq!(compute_bundle_hash(&[scalar_obj]).len(), 64);

    // Detailed exit code priority table.
    assert_eq!(
        evaluate_gate_exit_code(true, true, true, true, true, true).code(),
        6
    );
    assert_eq!(
        evaluate_gate_exit_code(false, true, true, true, true, true).code(),
        10
    );
    assert_eq!(
        evaluate_gate_exit_code(false, false, true, true, true, true).code(),
        12
    );
    assert_eq!(
        evaluate_gate_exit_code(false, false, false, true, true, true).code(),
        14
    );
    assert_eq!(
        evaluate_gate_exit_code(false, false, false, false, true, true).code(),
        13
    );
    assert_eq!(
        evaluate_gate_exit_code(false, false, false, false, true, false).code(),
        0
    );

    // Drift detection & export.
    let desired = vec![
        sample_policy_obj("pol-1", "P1", "enforce", 0, None),
        sample_policy_obj("pol-2", "P2", "audit", 0, None),
        sample_policy_obj("pol-missing", "P3", "audit", 0, None),
    ];
    let live = vec![
        sample_policy_obj("pol-1", "P1", "audit", 4, Some("repo-a")), // drifted!
        sample_policy_obj("pol-2", "P2", "audit", 2, Some("repo-a")), // in sync
        sample_policy_obj("pol-other", "Other", "audit", 1, None),    // unmanaged
    ];
    let drift = detect_drift(&desired, &live, "repo-a", "prod", "sha-1");
    assert!(drift.is_drifted());
    assert_eq!(drift.in_sync_count, 1);
    assert_eq!(drift.drifted.len(), 2);
    let patch_yaml = export_drift_patch(&drift);
    assert!(patch_yaml.contains("target_id: pol-1"));
    assert!(patch_yaml.contains("set_mode: audit"));
    assert!(patch_yaml.contains("patch_fields:"));

    // Drifted object whose live_spec has ONLY `mode` (no extra patch_fields).
    let mode_only_drift = detect_drift(
        &[ManagedObject {
            spec: json!({"mode": "enforce"}),
            ..sample_policy_obj("pol-m", "PM", "enforce", 0, None)
        }],
        &[ManagedObject {
            spec: json!({"mode": "audit"}),
            ..sample_policy_obj("pol-m", "PM", "audit", 1, Some("repo-a"))
        }],
        "repo-a",
        "prod",
        "sha-1",
    );
    assert!(!export_drift_patch(&mode_only_drift).contains("patch_fields:"));

    let empty_drift = DriftReport {
        repo_id: "repo-a".to_owned(),
        env: "prod".to_owned(),
        commit_sha: "sha-1".to_owned(),
        drifted: Vec::new(),
        in_sync_count: 1,
    };
    assert!(!empty_drift.is_drifted());
    assert!(export_drift_patch(&empty_drift).contains("No drifted"));

    // Suggested patch export.
    assert!(export_suggested_patch(&[]).contains("No suggested"));
    let suggested = vec![SuggestedRulePatch {
        id: "sug-1".to_owned(),
        policy_id: "pol-1".to_owned(),
        rule_id: "r-new".to_owned(),
        rule: json!({"id": "r-new", "action": "allow", "rule_type": "hash", "match_value": "abcd"}),
        reason: "Approved via console".to_owned(),
        approved_by: "alice".to_owned(),
        created_at: "2026-12-11T00:00:00Z".to_owned(),
    }];
    let sug_yaml = export_suggested_patch(&suggested);
    assert!(sug_yaml.contains("target_id: pol-1"));
    assert!(sug_yaml.contains("add_rules:"));
    assert!(sug_yaml.contains("approved_by: alice"));
    let _ = FieldDiff {
        path: "/x".to_owned(),
        before: None,
        after: None,
    };
}

struct MockForge {
    kind: ForgeKind,
    comments: RefCell<Vec<ExistingComment>>,
    written: RefCell<Option<(String, String)>>,
    fail_list: bool,
}

impl CommentForge for MockForge {
    fn forge_kind(&self) -> ForgeKind {
        self.kind
    }

    fn list_comments(
        &self,
        _target: &PrCommentTarget,
    ) -> Result<Vec<ExistingComment>, ReportError> {
        if self.fail_list {
            return Err(ReportError("network error".to_owned()));
        }
        Ok(self.comments.borrow().clone())
    }

    fn create_comment(&self, _target: &PrCommentTarget, body: &str) -> Result<String, ReportError> {
        let id = format!("c-{}", self.comments.borrow().len() + 1);
        self.comments.borrow_mut().push(ExistingComment {
            id: id.clone(),
            body: body.to_owned(),
        });
        Ok(id)
    }

    fn update_comment(
        &self,
        _target: &PrCommentTarget,
        comment_id: &str,
        body: &str,
    ) -> Result<(), ReportError> {
        if let Some(c) = self
            .comments
            .borrow_mut()
            .iter_mut()
            .find(|c| c.id == comment_id)
        {
            c.body = body.to_owned();
        }
        Ok(())
    }

    fn write_markdown_file(&self, path: &str, body: &str) -> Result<usize, ReportError> {
        *self.written.borrow_mut() = Some((path.to_owned(), body.to_owned()));
        Ok(body.len())
    }
}

struct NoFileForge;
impl CommentForge for NoFileForge {
    fn forge_kind(&self) -> ForgeKind {
        ForgeKind::GenericWebhook
    }
    fn list_comments(&self, _: &PrCommentTarget) -> Result<Vec<ExistingComment>, ReportError> {
        Ok(Vec::new())
    }
    fn create_comment(&self, _: &PrCommentTarget, _: &str) -> Result<String, ReportError> {
        Ok("id".to_owned())
    }
    fn update_comment(&self, _: &PrCommentTarget, _: &str, _: &str) -> Result<(), ReportError> {
        Ok(())
    }
}

#[test]
fn semantic_diff_risk_detection_ci_gates_markdown_report_and_sticky_comments() {
    assert!(is_user_writable_path("%UserProfile%\\Downloads\\*"));
    assert!(is_user_writable_path("/tmp"));
    assert!(!is_user_writable_path("C:\\Program Files\\Tool\\app.exe"));

    let flags = detect_risky_rule_change("allow", "path", "%UserProfile%\\Downloads\\*", "", "");
    assert!(flags.contains(&RiskFlag::UserWritableAllow));
    assert!(flags.contains(&RiskFlag::MissingGovernanceMetadata));

    let default_allow = detect_risky_rule_change("allow", "path", "*", "sec", "just");
    assert_eq!(default_allow, vec![RiskFlag::DefaultAllow]);
    assert_eq!(RiskFlag::DefaultAllow.label(), "HIGH: default-allow rule");
    assert!(detect_risky_rule_change("deny", "hash", "abcd", "sec", "just").is_empty());

    // Identical objects produce no semantic diff; object without `rules` array is handled cleanly.
    let no_rules_obj = ManagedObject {
        kind: ResourceKind::Group,
        id: "grp-empty".to_owned(),
        name: "Empty Group".to_owned(),
        tenant_id: None,
        revision: 1,
        annotations: BTreeMap::new(),
        spec: json!({"id": "grp-empty"}),
    };
    assert!(
        compute_semantic_diff(
            std::slice::from_ref(&no_rules_obj),
            std::slice::from_ref(&no_rules_obj),
        )
        .is_empty()
    );

    // Semantic diff with risky changes: mode downgrade, blocklist removal, PAL2001 rule, modified rule, removed rule.
    let before = [sample_policy_obj(
        "pol-1",
        "Corp Policy",
        "enforce",
        1,
        Some("r1"),
    )];
    let after = vec![ManagedObject {
        kind: ResourceKind::Policy,
        id: "pol-1".to_owned(),
        name: "Corp Policy".to_owned(),
        tenant_id: Some("root".to_owned()),
        revision: 0,
        annotations: BTreeMap::new(),
        spec: json!({
            "policy": {"mode": "audit"},
            "blocklists": [],
            "rules": [
                {"no_id": true},
                {
                    "id": "r-dl",
                    "action": "allow",
                    "rule_type": "path",
                    "match_value": "%UserProfile%\\Downloads\\*",
                    "owner": "",
                    "justification": ""
                },
                {
                    "id": "r-1",
                    "action": "allow",
                    "rule_type": "publisher",
                    "match_value": "CN=Updated Vendor",
                    "owner": "sec-ops",
                    "justification": "Rotated cert"
                }
            ]
        }),
    }];
    // Also cover removed rule + unchanged rule branch.
    let before_with_extra = vec![ManagedObject {
        spec: json!({
            "mode": "enforce",
            "blocklists": ["recommended-blocklist"],
            "rules": [
                {
                    "id": "r-1",
                    "action": "allow",
                    "rule_type": "publisher",
                    "match_value": "CN=Example Vendor",
                    "owner": "sec-ops",
                    "justification": "Core"
                },
                {
                    "id": "r-removed",
                    "action": "deny",
                    "rule_type": "hash",
                    "match_value": "deadbeef",
                    "owner": "sec-ops",
                    "justification": "Old"
                },
                {
                    "id": "r-same",
                    "action": "allow",
                    "rule_type": "hash",
                    "match_value": "1234",
                    "owner": "sec-ops",
                    "justification": "Same"
                }
            ]
        }),
        ..before[0].clone()
    }];
    let mut after_with_same = after.clone();
    after_with_same[0]
        .spec
        .as_object_mut()
        .unwrap()
        .get_mut("rules")
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "r-same",
            "action": "allow",
            "rule_type": "hash",
            "match_value": "1234",
            "owner": "sec-ops",
            "justification": "Same"
        }));

    let diffs = compute_semantic_diff(&before_with_extra, &after_with_same);
    assert_eq!(diffs.len(), 1);
    assert_eq!(
        diffs[0].mode_change,
        Some(("enforce".to_owned(), "audit".to_owned()))
    );
    assert!(
        diffs[0]
            .object_risks
            .contains(&RiskFlag::ModeDowngradedToAudit)
    );
    assert!(
        diffs[0]
            .object_risks
            .contains(&RiskFlag::BlocklistUnsubscribed)
    );
    assert!(
        diffs[0]
            .rule_changes
            .iter()
            .any(|r| r.rule_id == "r-dl" && r.change == ChangeKind::Added)
    );
    assert!(
        diffs[0]
            .rule_changes
            .iter()
            .any(|r| r.rule_id == "r-1" && r.change == ChangeKind::Modified)
    );
    assert!(
        diffs[0]
            .rule_changes
            .iter()
            .any(|r| r.rule_id == "r-removed" && r.change == ChangeKind::Removed)
    );

    let lint = LintSummary {
        profile: "ml2".to_owned(),
        errors: 1,
        warnings: 1,
        info: 1,
        sarif_url: Some("https://forge.example/sarif/1".to_owned()),
        top_diagnostics: vec![
            LintDiagnostic {
                code: "PAL2001".to_owned(),
                severity: LintSeverity::Error,
                path: "policies/corp.yaml".to_owned(),
                message: "Allow rule on user-writable Downloads path".to_owned(),
            },
            LintDiagnostic {
                code: "PAL2005".to_owned(),
                severity: LintSeverity::Warning,
                path: "policies/corp.yaml".to_owned(),
                message: "Mode downgraded".to_owned(),
            },
            LintDiagnostic {
                code: "PAL1001".to_owned(),
                severity: LintSeverity::Info,
                path: "policies/corp.yaml".to_owned(),
                message: "Info note".to_owned(),
            },
        ],
    };
    let sim = SimulationImpact {
        environments: vec![EnvSimulationImpact {
            env: "prod".to_owned(),
            newly_blocked: 120,
            newly_allowed: 250,
            affected_hosts: 40,
            top_files: vec!["tool.exe".to_owned()],
            top_hosts: vec!["wkst-01".to_owned()],
        }],
    };
    let thresholds = SimulationThresholds {
        max_newly_blocked: Some(50),
        max_newly_allowed: Some(100),
        max_affected_hosts: Some(25),
        corpus: None,
    };
    let tests = TestSummary {
        passed: 3,
        failed: 1,
        skipped: 0,
        failures: vec![TestFailure {
            name: "deny_downloads".to_owned(),
            message: "expected deny, got allow".to_owned(),
        }],
    };
    let gates = evaluate_ci_gates(&CiGateInput {
        semantic_diffs: &diffs,
        lint: &lint,
        simulation: &sim,
        thresholds: &thresholds,
        tests: &tests,
        require_governance_metadata: true,
        has_changes: true,
        detailed_exitcode: true,
    });
    assert!(!gates.passed);
    assert_eq!(gates.exit_code, GitOpsExitCode::LintFailed);
    assert!(gates.checks.iter().all(|c| !c.passed));

    let plan = compute_plan(
        &after_with_same,
        &before_with_extra,
        &PlanOptions {
            repo_id: "r1".to_owned(),
            env: "prod".to_owned(),
            commit_sha: "deadbeef".to_owned(),
            created_at: "2026-12-11T00:00:00Z".to_owned(),
            prune: false,
            adopt: false,
        },
    );
    let md = render_markdown_report(&CiReportInput {
        base_ref: "main",
        head_ref: "feat/downloads",
        marker_key: "prod",
        semantic_diffs: &diffs,
        lint: &lint,
        simulation: &sim,
        tests: &tests,
        gates: &gates,
        plan: &plan,
    });
    assert!(md.contains(&comment_marker("prod")));
    assert!(md.contains("FAILED"));
    assert!(md.contains("PAL2001"));
    assert!(md.contains("ISM-1544/1659"));
    assert!(md.contains("mode downgraded to audit"));
    assert!(md.contains("<details>"));
    assert!(md.contains("View SARIF upload"));

    // Clean passing report with empty diffs/sim/diagnostics and non-downgrade mode change.
    let audit_to_enforce = compute_semantic_diff(
        &[sample_policy_obj("p2", "P2", "audit", 1, None)],
        &[sample_policy_obj("p2", "P2", "enforce", 0, None)],
    );
    assert!(audit_to_enforce[0].object_risks.is_empty());

    let clean_lint = LintSummary {
        profile: "baseline".to_owned(),
        ..LintSummary::default()
    };
    let clean_sim = SimulationImpact {
        environments: vec![EnvSimulationImpact {
            env: "staging".to_owned(),
            ..EnvSimulationImpact::default()
        }],
    };
    let clean_tests = TestSummary {
        passed: 2,
        failed: 0,
        skipped: 0,
        failures: Vec::new(),
    };
    let clean_gates = evaluate_ci_gates(&CiGateInput {
        semantic_diffs: &[],
        lint: &clean_lint,
        simulation: &clean_sim,
        thresholds: &SimulationThresholds::default(),
        tests: &clean_tests,
        require_governance_metadata: true,
        has_changes: false,
        detailed_exitcode: true,
    });
    assert!(clean_gates.passed);
    assert_eq!(clean_gates.exit_code, GitOpsExitCode::NoChanges);

    let clean_md = render_markdown_report(&CiReportInput {
        base_ref: "main",
        head_ref: "main",
        marker_key: "staging",
        semantic_diffs: &[],
        lint: &clean_lint,
        simulation: &SimulationImpact::default(),
        tests: &clean_tests,
        gates: &clean_gates,
        plan: &plan,
    });
    assert!(clean_md.contains("PASSED"));
    assert!(clean_md.contains("No semantic policy rule changes detected."));
    assert!(clean_md.contains("No simulation corpus evaluated."));

    // Render audit->enforce mode change + clean sim table with empty top_files/top_hosts.
    let upgrade_md = render_markdown_report(&CiReportInput {
        base_ref: "main",
        head_ref: "enforce",
        marker_key: "staging",
        semantic_diffs: &audit_to_enforce,
        lint: &clean_lint,
        simulation: &clean_sim,
        tests: &clean_tests,
        gates: &clean_gates,
        plan: &plan,
    });
    assert!(upgrade_md.contains("`audit` -> `enforce`"));

    // Lint-only error without PAL2001.
    let err_only_lint = LintSummary {
        profile: "ml1".to_owned(),
        errors: 2,
        ..LintSummary::default()
    };
    let err_only_gates = evaluate_ci_gates(&CiGateInput {
        semantic_diffs: &[],
        lint: &err_only_lint,
        simulation: &SimulationImpact::default(),
        thresholds: &SimulationThresholds::default(),
        tests: &clean_tests,
        require_governance_metadata: false,
        has_changes: false,
        detailed_exitcode: false,
    });
    assert!(!err_only_gates.passed);

    // Sticky PR comment manager: ForgeKind::parse, create -> update, generic file write, errors.
    assert_eq!(ForgeKind::parse("github"), Some(ForgeKind::GitHub));
    assert_eq!(
        ForgeKind::parse("gitlab-compatible"),
        Some(ForgeKind::GitLabCompatible)
    );
    assert_eq!(
        ForgeKind::parse("generic-webhook"),
        Some(ForgeKind::GenericWebhook)
    );
    assert_eq!(ForgeKind::parse("unknown"), None);

    let forge = MockForge {
        kind: ForgeKind::GitHub,
        comments: RefCell::new(Vec::new()),
        written: RefCell::new(None),
        fail_list: false,
    };
    let target = PrCommentTarget {
        repo: "jusso-dev/palisade".to_owned(),
        pr_number: 42,
        marker_key: "prod".to_owned(),
        output_path: None,
    };
    // First call creates (prepends marker because body lacks it).
    let created = post_or_update_sticky_comment(&forge, &target, "Hello report").unwrap();
    assert_eq!(
        created,
        CommentOutcome::Created {
            comment_id: "c-1".to_owned()
        }
    );
    // Second call updates existing comment in place (already has marker).
    let updated = post_or_update_sticky_comment(&forge, &target, &md).unwrap();
    assert_eq!(
        updated,
        CommentOutcome::Updated {
            comment_id: "c-1".to_owned()
        }
    );
    assert_eq!(forge.comments.borrow().len(), 1);

    // Generic webhook forge writes Markdown file.
    let file_forge = MockForge {
        kind: ForgeKind::GenericWebhook,
        comments: RefCell::new(Vec::new()),
        written: RefCell::new(None),
        fail_list: false,
    };
    let file_target = PrCommentTarget {
        output_path: Some("report.md".to_owned()),
        ..target.clone()
    };
    let wrote = post_or_update_sticky_comment(&file_forge, &file_target, &md).unwrap();
    assert!(matches!(wrote, CommentOutcome::WrittenToFile { .. }));
    assert!(file_forge.written.borrow().is_some());

    // Default write_markdown_file error and list_comments error.
    let err = post_or_update_sticky_comment(&NoFileForge, &file_target, &md).unwrap_err();
    assert!(err.to_string().contains("report error"));
    let failing = MockForge {
        kind: ForgeKind::GitLabCompatible,
        comments: RefCell::new(Vec::new()),
        written: RefCell::new(None),
        fail_list: true,
    };
    assert!(post_or_update_sticky_comment(&failing, &target, &md).is_err());
}
