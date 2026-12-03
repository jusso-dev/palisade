//! Property tests turning every historical `palisade-policy` bug fix and Z3
//! counterexample into a permanent regression guard.

#![allow(missing_docs)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use palisade_core::path::VolumeMap;
use palisade_core::{Mode, ObjectType};
use palisade_policy::analysis::{self, Facts, FindingCode};
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::TraceId;
use palisade_policy::demand::FactSet;
use palisade_policy::dsl;
use palisade_policy::engine::{Engine, EngineConfig, FileIdentity, Request, SystemClock};
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{
    MediaMount, ObjectFacts, PathFact, PathVariables, SignatureSource, SignerDetails, SignerFact,
    SignerStatus,
};
use palisade_policy::learning::{CompiledScope, DeniedLocationExceptions, TriggerState};
use palisade_policy::mode::DeviceState;
use palisade_policy::mode::machine::{
    Governance, ModeMachine, Now, Request as ModeRequest, TransitionError,
};
use palisade_policy::model::learning::{LearningScope, LearningTrigger, ProcessScope};
use palisade_policy::model::{
    ActionKind, Criterion, Field, FileUploadSettings, Operator, PolicyDocument, Timestamp,
};
use palisade_policy::ops::{CompiledCriterion, EvalContext, Note, Tri};
use palisade_policy::unknown::VolumeKind;
use proptest::prelude::*;
use serde_json::json;

const POLICY_ID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const SET_A: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001";
const SET_B: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002";
const RULE_1: &str = "01936b2e-0001-7b3d-9f21-0a1b2c3d4e5f";
const RULE_2: &str = "01936b2e-0002-7b3d-9f21-0a1b2c3d4e5f";

fn make_doc(
    model: &str,
    case_defaults: serde_json::Value,
    rule_sets: Vec<serde_json::Value>,
) -> PolicyDocument {
    let ids: Vec<String> = rule_sets
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": POLICY_ID,
            "name": "PropTest",
            "revision": 1,
            "mode": "enforce",
            "precedence_model": model,
            "rule_sets": ids,
            "settings": { "case_sensitivity_defaults": case_defaults },
        },
        "rule_sets": rule_sets,
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

proptest! {
    /// BUG-POL-1 (Z3 counterexample): Indexed evaluation MUST match linear
    /// evaluation for `match_ads: true` rules on Alternate Data Streams.
    #[test]
    fn prop_bug_pol_1_ads_indexed_matches_mandatory_deny(
        folder in "[A-Za-z0-9]{1,8}",
        file in "[A-Za-z0-9]{1,8}",
        stream in "[A-Za-z0-9]{1,8}",
        use_stream in any::<bool>(),
    ) {
        let base_path = format!("C:\\{folder}\\{file}.txt");
        let subject_path = if use_stream {
            format!("{base_path}:{stream}")
        } else {
            base_path.clone()
        };
        let doc = make_doc("deny_wins", json!({}), vec![
            json!({
                "id": SET_A, "name": "Mand", "kind": "blocklist", "mandatory": true,
                "rules": [{
                    "id": RULE_1, "name": "DenyADS", "object_types": ["executable"],
                    "match": {"criterion": {
                        "field": "path.full", "operator": "equals",
                        "values": [base_path], "match_ads": true
                    }},
                    "action": {"type": "deny"}
                }]
            }),
            json!({
                "id": SET_B, "name": "Allow", "kind": "allowlist",
                "rules": [{
                    "id": RULE_2, "name": "AllowDir", "object_types": ["executable"],
                    "match": {"criterion": {
                        "field": "path.directory", "operator": "starts_with",
                        "values": [format!("C:\\{folder}")]
                    }},
                    "action": {"type": "allow"}
                }]
            }),
        ]);
        let validated = doc.validate().unwrap();
        let eval = Evaluator::new(&validated).unwrap();
        let vm = VolumeMap::new();
        let facts = ObjectFacts::new().with_path(
            PathFact::new(&subject_path, &vm)
                .with_user_writable(false)
                .with_volume(VolumeKind::Fixed),
        );
        let vars = PathVariables::new();
        let ctx = EvaluationContext::new();
        let subj = Subject {
            object_type: ObjectType::Executable,
            facts: &facts,
            variables: &vars,
            context: &ctx,
        };
        let d = eval
            .evaluate_in(&subj, &DeviceState::of(&validated.document().policy), TraceId([0; 16]))
            .unwrap();
        prop_assert!(d.outcome().stops(), "mandatory deny with match_ads must block {subject_path}");
        let matched = d.matched_rule().map(|r| r.rule_id.to_string());
        prop_assert_eq!(matched.as_deref(), Some(RULE_1));
    }

    /// BUG-POL-2 + P1 (c29f79668) + P2 (6048d6fe8): Without `may_disable_enforcement`,
    /// no multi-step sequence (including Enforce -> Audit/Learning -> Disabled) may
    /// ever reach `Mode::Disabled`, and whitespace-only reasons are always rejected.
    #[test]
    fn prop_bug_pol_2_two_step_disable_blocked_and_blank_reasons_rejected(
        mid_mode in prop_oneof![Just(Mode::Audit), Just(Mode::Learning)],
        may_weaken_perm in any::<bool>(),
        ws_reason in "[ \t\r\n]{0,8}",
        ttl in 60i64..86_400,
    ) {
        let mut m = ModeMachine::new(Mode::Enforce);
        let gov = Governance {
            may_weaken_permanently: may_weaken_perm,
            may_disable_enforcement: false,
            readiness_ack_required: true,
            ..Governance::default()
        };
        let now = Now { wall_secs: 1_700_000_000, monotonic_secs: 100 };

        // Blank / whitespace reason on weakening must fail.
        let mut blank_req = ModeRequest::new(mid_mode, "op");
        blank_req.reason = Some(ws_reason);
        blank_req.ticket = Some("INC-1".to_owned());
        blank_req.expires_at = Some(now.wall_secs + ttl);
        prop_assert!(m.transition(&blank_req, &gov, now).is_err());

        // Step 1: weaken Enforce -> Audit/Learning with time box.
        let mut step1 = ModeRequest::new(mid_mode, "op");
        step1.reason = Some("maintenance".to_owned());
        step1.ticket = Some("INC-1".to_owned());
        step1.expires_at = Some(now.wall_secs + ttl);
        prop_assert!(m.transition(&step1, &gov, now).is_ok());

        // Step 2: attempt to disable while time-boxed from Enforce -> MUST fail!
        let mut step2 = ModeRequest::new(Mode::Disabled, "op");
        step2.reason = Some("try bypass".to_owned());
        step2.ticket = Some("INC-2".to_owned());
        let now2 = Now { wall_secs: now.wall_secs + 10, monotonic_secs: 110 };
        let res = m.transition(&step2, &gov, now2);
        prop_assert_eq!(res, Err(TransitionError::DisablePermissionRequired));
        prop_assert_eq!(m.current(now2).0, mid_mode);
    }

    /// BUG-POL-3 (Z3 counterexample): Static subsumption `IneffectiveVsMandatory`
    /// must respect `settings.case_sensitivity_defaults` so valid policies are
    /// never falsely flagged when default case sensitivity is `true`.
    #[test]
    fn prop_bug_pol_3_subsumption_respects_case_sensitivity_defaults(
        word in "[a-z]{3,10}",
    ) {
        let upper = word.to_ascii_uppercase();
        let doc = make_doc("deny_wins", json!({"meta": true}), vec![
            json!({
                "id": SET_A, "name": "Mand", "kind": "blocklist", "mandatory": true,
                "rules": [{
                    "id": RULE_1, "name": "MandUpper", "object_types": ["executable"],
                    "match": {"criterion": {
                        "field": "meta.product_name", "operator": "equals", "values": [upper]
                    }},
                    "action": {"type": "deny"}
                }]
            }),
            json!({
                "id": SET_B, "name": "Allow", "kind": "allowlist",
                "rules": [{
                    "id": RULE_2, "name": "AllowLower", "object_types": ["executable"],
                    "match": {"criterion": {
                        "field": "meta.product_name", "operator": "equals",
                        "values": [word.clone()], "case_sensitive": true
                    }},
                    "action": {"type": "allow"}
                }]
            }),
        ]);
        let findings = analysis::analyse(&doc, &Facts::default(), Timestamp::checked(1_700_000_000).unwrap());
        let false_ineffective = findings
            .iter()
            .any(|f| f.code == FindingCode::IneffectiveVsMandatory);
        prop_assert!(!false_ineffective, "RULE_2 matches lowercase `{word}` which RULE_1 does not!");
    }

    /// BUG-POL-4 (Z3 counterexample): Static `first_match` shadowing must obey
    /// `RuleSet::band` identically to runtime `FirstMatch::pick`.
    #[test]
    fn prop_bug_pol_4_first_match_analysis_obeys_band(
        val in "[a-z0-9]{4,12}",
        ord_high_band in 1u32..50,
        ord_low_band in 51u32..100,
    ) {
        let mut doc = make_doc("first_match", json!({}), vec![
            json!({
                "id": SET_A, "name": "Band2", "kind": "allowlist",
                "rules": [{
                    "id": RULE_1, "name": "R1", "order": ord_high_band,
                    "object_types": ["executable"],
                    "match": {"criterion": {
                        "field": "meta.product_name", "operator": "equals", "values": [val.clone()]
                    }},
                    "action": {"type": "allow"}
                }]
            }),
            json!({
                "id": SET_B, "name": "Band1", "kind": "allowlist",
                "rules": [{
                    "id": RULE_2, "name": "R2", "order": ord_low_band,
                    "object_types": ["executable"],
                    "match": {"criterion": {
                        "field": "meta.product_name", "operator": "equals", "values": [val]
                    }},
                    "action": {"type": "allow"}
                }]
            }),
        ]);
        doc.rule_sets[0].band = 2;
        doc.rule_sets[1].band = 1;
        let findings = analysis::analyse(&doc, &Facts::default(), Timestamp::checked(1_700_000_000).unwrap());
        for f in findings.iter().filter(|f| f.code == FindingCode::Shadowed) {
            prop_assert_eq!(f.rule_refs[0].rule_id.to_string(), RULE_1);
            prop_assert_eq!(f.rule_refs[1].rule_id.to_string(), RULE_2);
        }
    }

    /// P4 (1eee5072a): `DeniedLocationExceptions::with_trusted_signer_tbs` only
    /// accepts exact 64-character ASCII hex digests and matches case-insensitively
    /// only for trusted signers.
    #[test]
    fn prop_p4_tbs_digest_strictly_64_hex(
        raw in prop_oneof![
            "[0-9a-fA-F]{64}",
            "[0-9a-fA-F]{0,63}",
            "[0-9a-fA-F]{65,80}",
            "[^0-9a-fA-F]{1,64}",
        ],
        trusted in any::<bool>(),
    ) {
        let trimmed = raw.trim();
        let valid_hex = trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
        let ex = DeniedLocationExceptions::default().with_trusted_signer_tbs(&raw);
        prop_assert_eq!(!ex.is_empty(), valid_hex);

        let mut signer = SignerFact::new(
            if trusted { SignerStatus::Valid } else { SignerStatus::Expired },
            SignatureSource::Embedded,
        );
        signer.details = SignerDetails {
            leaf_tbs_hash: Some(trimmed.to_ascii_uppercase()),
            ..SignerDetails::default()
        };
        let facts = ObjectFacts::new().with_signers(vec![signer]);
        prop_assert_eq!(ex.matches(&facts, false).is_some(), valid_hex && trusted);
    }

    /// P5 (66685829d): `TriggerState` binds to the FIRST trigger timestamp and
    /// subsequent triggers never shift or extend the deadline.
    #[test]
    fn prop_p5_trigger_state_binds_once(
        times in prop::collection::vec(prop::option::of(1_000_000i64..2_000_000_000), 1..30),
        duration_secs in 300u32..86_400,
    ) {
        let scope_model = LearningScope {
            triggers: vec![LearningTrigger::ProcessStart(
                "C:\\Setup\\install.exe".to_owned(),
            )],
            post_trigger_secs: Some(duration_secs),
            ..LearningScope::default()
        };
        let compiled = CompiledScope::compile(&scope_model).unwrap();
        let mut state = TriggerState::default();
        let first_some = times.iter().copied().flatten().next();
        for t in &times {
            state.fire(*t);
        }
        if let Some(t0) = first_some {
            let end = t0.saturating_add(i64::from(duration_secs));
            prop_assert!(state.open(&compiled, Some(t0)));
            prop_assert!(!state.open(&compiled, Some(end)));
        }
    }

    /// P6 (f558862aa): `CompiledScope::root_descendants` is invariant to the
    /// ordering of process filters and returns `Some(true)` iff any matching
    /// filter sets `descendants: true`.
    #[test]
    fn prop_p6_root_descendants_permutation_invariant(
        flags in prop::collection::vec(any::<bool>(), 1..8),
    ) {
        let make = |fs: &[bool]| {
            let scope = LearningScope {
                processes: fs
                    .iter()
                    .map(|&d| ProcessScope {
                        path: "C:\\Tools\\installer.exe".to_owned(),
                        descendants: d,
                    })
                    .collect(),
                ..LearningScope::default()
            };
            CompiledScope::compile(&scope).unwrap()
        };
        let mut rev = flags.clone();
        rev.reverse();
        let s1 = make(&flags);
        let s2 = make(&rev);
        let vars = PathVariables::new();
        let expected = Some(flags.iter().any(|&d| d));
        prop_assert_eq!(s1.root_descendants("C:\\Tools\\installer.exe", &vars), expected);
        prop_assert_eq!(s2.root_descendants("C:\\Tools\\installer.exe", &vars), expected);
    }

    /// P7/P8/P9 (8d5769185, 33156b541, 2870be323):
    /// - `PathFact::acl_proven()` holds iff `user_writable == Some(false) && volume == Some(Fixed)`.
    /// - Non-fixed volumes return `Tri::Unknown` (`PathAclUnsafe`) on allow rules.
    /// - `Engine` decision cache never serves a stale result when `media_mount` changes.
    #[test]
    fn prop_p7_p8_p9_volume_acl_and_media_mount_cache_soundness(
        vol_idx in 0usize..5,
        writable in prop::option::of(any::<bool>()),
        removable in prop::option::of(any::<bool>()),
    ) {
        let vol = match vol_idx {
            0 => None,
            1 => Some(VolumeKind::Fixed),
            2 => Some(VolumeKind::Removable),
            3 => Some(VolumeKind::Optical),
            _ => Some(VolumeKind::Network),
        };
        let vm = VolumeMap::new();
        let mut pf = PathFact::new("C:\\App\\tool.exe", &vm);
        pf.user_writable = writable;
        pf.volume = vol;
        let expected_proven = writable == Some(false) && vol == Some(VolumeKind::Fixed);
        prop_assert_eq!(pf.acl_proven(), expected_proven);

        let crit = Criterion {
            field: Field::PathFull,
            operator: Operator::Equals,
            values: vec!["C:\\App\\tool.exe".to_owned()],
            case_sensitive: None,
            anchored: None,
            match_ads: None,
            include_sub_ous: None,
            safety_critical: false,
            signer: None,
            target: None,
            value_name: None,
            arg_index: None,
            set: None,
            evaluate: None,
        };
        let compiled = CompiledCriterion::compile(&crit).unwrap();
        let facts = ObjectFacts::new().with_path(pf);
        let vars = PathVariables::new();
        let ctx = EvaluationContext::new();
        let ectx = EvalContext {
            action: ActionKind::Allow,
            variables: &vars,
            context: &ctx,
        };
        let res = compiled.eval(&facts, &ectx);
        if expected_proven {
            prop_assert_eq!(res.result, Tri::Match);
        } else {
            prop_assert_eq!(res.result, Tri::Unknown);
            prop_assert!(res.notes.contains(Note::PathAclUnsafe));
        }

        // Media mount change must invalidate cache key.
        let doc = make_doc("deny_wins", json!({}), vec![json!({
            "id": SET_A, "name": "DenyRem", "kind": "blocklist",
            "rules": [{
                "id": RULE_1, "name": "DenyUSB", "object_types": ["executable"],
                "match": {"criterion": {
                    "field": "path.full", "operator": "starts_with",
                    "values": ["%REMOVABLE%\\"]
                }},
                "action": {"type": "deny"}
            }]
        })]);
        let validated = doc.validate().unwrap();
        let validated_ref = validated.clone();
        let fresh_eval = Evaluator::new(&validated_ref).unwrap();
        let state = DeviceState::of(&validated.document().policy);
        let engine = Engine::new(validated, EngineConfig::default()).unwrap();
        let clock = SystemClock::new();
        let make_pf = |rem: Option<bool>| {
            let mut p = PathFact::new("E:\\run.exe", &vm)
                .with_user_writable(false)
                .with_volume(VolumeKind::Fixed);
            p.media_mount = Some(MediaMount {
                root: Some(palisade_core::path::normalize("E:\\").to_string()),
                removable: rem,
                hot: Some(false),
            });
            p
        };
        let f1 = ObjectFacts::new().with_path(make_pf(Some(false)));
        let f2 = ObjectFacts::new().with_path(make_pf(removable));
        let fid = FileIdentity::File {
            volume_serial: 1,
            file_id: 42,
            change_stamp: 100,
            size: 50,
        };
        let _ = engine.evaluate(
            &Request {
                subject: Subject {
                    object_type: ObjectType::Executable,
                    facts: &f1,
                    variables: &vars,
                    context: &ctx,
                },
                computed: FactSet::ALL,
                state: &state,
                trace_id: TraceId([1; 16]),
                file: Some(fid),
                session: None,
                expires_before: None,
            },
            &clock,
        );
        let out2 = engine.evaluate(
            &Request {
                subject: Subject {
                    object_type: ObjectType::Executable,
                    facts: &f2,
                    variables: &vars,
                    context: &ctx,
                },
                computed: FactSet::ALL,
                state: &state,
                trace_id: TraceId([2; 16]),
                file: Some(fid),
                session: None,
                expires_before: None,
            },
            &clock,
        );
        let fresh = fresh_eval.evaluate_in(
            &Subject {
                object_type: ObjectType::Executable,
                facts: &f2,
                variables: &vars,
                context: &ctx,
            },
            &state,
            TraceId([2; 16]),
        );
        let got = match out2 {
            palisade_policy::engine::Outcome::Decided(Some(d)) => {
                Some((d.outcome(), d.matched_rule().map(|r| r.rule_id)))
            }
            _ => None,
        };
        let exp = fresh.map(|d| (d.outcome(), d.matched_rule().map(|r| r.rule_id)));
        prop_assert_eq!(got, exp);
    }

    /// P11 (1a043602d / 41c65aee2): Overflowing >64-bit integer literals in YAML
    /// and JSON DSL must round to the exact same `f64` bits as `serde_json`.
    #[test]
    fn prop_p11_overflowing_int_literals_agree_with_serde_json(
        hi in 1u64..1000,
        lo in any::<u64>(),
        neg in any::<bool>(),
    ) {
        let big = (u128::from(hi) << 64) | u128::from(lo);
        let lit = if neg { format!("-{big}") } else { format!("{big}") };
        let json_src = format!("{{\"val\": {lit}}}");
        let yaml_src = format!("val: {lit}\n");
        let sj: serde_json::Value = serde_json::from_str(&json_src).unwrap();
        let limits = dsl::Limits::default();
        let dj = dsl::to_json_value(&json_src, &limits).unwrap();
        let dy = dsl::to_json_value(&yaml_src, &limits).unwrap();
        prop_assert_eq!(dj["val"].as_f64().map(f64::to_bits), sj["val"].as_f64().map(f64::to_bits));
        prop_assert_eq!(dy["val"].as_f64().map(f64::to_bits), sj["val"].as_f64().map(f64::to_bits));
    }

    /// P13 (58b21786c): `FileUploadSettings::exclude_paths` rejects blank or
    /// relative paths and accepts rooted Windows/UNC paths.
    #[test]
    fn prop_p13_file_upload_exclude_paths_validation(
        seg in "[A-Za-z0-9_]{1,12}",
        rooted in any::<bool>(),
    ) {
        let p = if rooted {
            format!("C:\\Secrets\\{seg}")
        } else {
            format!("relative\\{seg}")
        };
        let mut doc = make_doc("deny_wins", json!({}), vec![]);
        doc.policy.settings.file_upload = Some(FileUploadSettings {
            allowed: true,
            exclude_paths: vec![p],
            require_user_notice: true,
        });
        let res = doc.validate();
        prop_assert_eq!(res.is_ok(), rooted);
    }
}
