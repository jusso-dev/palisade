//! Calibrate file-level scoring against real independent Windows labels, without inventing starts.
use super::*;
use crate::apps::{FileFacts, FileKind};
use crate::recommend::{Config, draft};
use palisade_policy::model::{Field, Match, Rule};
use palisade_policy::ops::{CompiledCriterion, EvalContext, Tri};
use serde_json::Value;

// Diagnose the chosen rule without changing either the rule or the independent snapshot.
fn failing_criterion(probe: &FactsSnapshot, rules: &[Rule], facts: &FileFacts) -> (Field, String) {
    let [rule] = rules else {
        panic!("expected one rule for {}", probe.event_id)
    };
    assert_eq!(
        rule.match_,
        draft::publisher_tree(
            facts.publisher.as_ref().unwrap(),
            facts.product_name.as_ref().unwrap(),
            Some(facts.file_version.as_ref().unwrap()),
        )
    );
    let policy = draft::validate(rules).unwrap();
    assert!(draft::allows(
        &Evaluator::new(&policy).unwrap(),
        facts,
        None
    ));
    let inputs = probe.inputs().unwrap();
    let ctx = EvalContext {
        action: rule.action.kind(),
        variables: &inputs.variables,
        context: &inputs.context,
    };
    let Match::All(parts) = &rule.match_ else {
        unreachable!()
    };
    let mut failures = Vec::new();
    for part in parts {
        let Match::Criterion(c) = part else {
            unreachable!()
        };
        match CompiledCriterion::compile(c)
            .unwrap()
            .eval(&inputs.facts, &ctx)
            .result
        {
            Tri::NoMatch => failures.push((c.field, c.values[0].clone())),
            Tri::Match => (),
            Tri::Unknown => panic!("missing or untrusted {:?} for {}", c.field, probe.event_id),
        }
    }
    let [failure] = failures.try_into().expect("exactly one failing criterion");
    failure
}

#[test]
#[ignore = "requires pinned Server 2022 observations; see docs/testing.md"]
fn archived_file_investigations_match_native_labels() {
    let archive = std::fs::read(std::env::var_os("PAL_RECOMMEND_INVENTORY").unwrap()).unwrap();
    assert_eq!(
        Sha256Hex::from_bytes(Sha256::digest(&archive).into()).to_string(),
        "d2b2d38fc9db478bb158a7576bc8b3990a0cb3e48b5dca9b4d5b302819eeb6b1"
    );
    let mut evidence = Evidence::default();
    let mut probes = BTreeMap::new();
    let mut signed = BTreeSet::new();
    for line in std::str::from_utf8(&archive).unwrap().lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        if row["type"] != "file" {
            continue;
        }
        let reference = &row["facts"];
        let content = IdentityContent::from_record(reference["fileid"].clone()).unwrap();
        if FileFacts::from_content(&content).kind != Some(FileKind::Exe) {
            continue;
        }
        let hash = serde_json::from_value(reference["sha256"].clone()).unwrap();
        assert_eq!(content.sha256(), Some(hash));
        evidence.add_identity(hash, &content);
        let native = Native {
            sha256: hash,
            path: String::new(), // The public archive omits paths.
            status: reference["signature_status"].as_str().unwrap().into(),
            catalog: reference["signature_kind"] == "Catalog",
            publisher: serde_json::from_value(reference["verified_signer"].clone()).unwrap(),
            version: serde_json::from_value(reference["file_version"].clone()).unwrap(),
            product: serde_json::from_value(reference["product_name"].clone()).unwrap(),
            tbs: None,
        };
        if native.status == "Valid" {
            signed.insert(hash);
        }
        assert!(
            probes
                .insert(hash, native.snapshot(hash.to_string()))
                .is_none()
        );
    }
    assert_eq!((probes.len(), signed.len()), (55, 51));
    for (preference, expected) in [
        (Preference::default(), (55, 51, 0)),
        (Preference::UpdateTolerant, (52, 48, 38)),
    ] {
        let config = Config {
            preference,
            ..Config::default()
        };
        let mut next = ids();
        let mut covered = 0;
        let mut covered_signed = 0;
        let mut product_signed = 0;
        let mut misses = BTreeMap::new();
        for (&hash, probe) in &probes {
            let result = recommend_for_item(
                &evidence,
                &[],
                None,
                InvestigationTarget::File { sha256: hash },
                &config,
                ts(),
                &mut next,
            );
            let mut rules = Vec::new();
            for recommendation in result.recommendations {
                assert_eq!(recommendation.evidence.executions, 0);
                assert_eq!(recommendation.evidence.files, [hash]);
                if preference == Preference::default() {
                    assert_eq!(recommendation.chosen.identity, Identity::Hash);
                }
                rules.extend(recommendation.chosen.rules);
            }
            let matched = !allowed(std::slice::from_ref(probe), &rules).is_empty();
            if !matched {
                let failure = failing_criterion(probe, &rules, &evidence.files[&hash]);
                println!(
                    "unmatched native reference {hash}: {:?} {:?}",
                    failure.0, failure.1
                );
                misses.insert(hash.to_string(), failure);
            }
            covered += usize::from(matched);
            if signed.contains(&hash) {
                covered_signed += usize::from(matched);
                rules.retain(publisher_product);
                product_signed +=
                    usize::from(!allowed(std::slice::from_ref(probe), &rules).is_empty());
            }
        }
        assert_eq!((covered, covered_signed, product_signed), expected);
        if preference == Preference::UpdateTolerant {
            let sources: Value = serde_json::from_str(include_str!(
                "../../../../../tests/fixtures/recommend/windows-2022-sources.json"
            ))
            .unwrap();
            assert_eq!(
                misses,
                [
                    (
                        "4ddac0767cb3cf7196d5c3c5fad7fb0a83413453d59ff49a71168311455e1df2",
                        Field::MetaFileVersion,
                        "160.0.1.575"
                    ),
                    (
                        "bbd69b6a26fe46cbc91d3fda18da7fcc09e7cd71b0a066648d1e27e70108031b",
                        Field::MetaFileVersion,
                        "10.0.20348.5622"
                    ),
                    (
                        "9e74aca0b905fcc765f9539eb7913556ae4d99bf4d08252c716fa25f18aa107a",
                        Field::SignerPublisher,
                        sources["embedded_signer"].as_str().unwrap()
                    ),
                ]
                .map(|(hash, field, value)| (hash.into(), (field, value.into())))
                .into()
            );
        }
        println!(
            "native inventory only {preference:?}: covered={covered}/55 signed={covered_signed}/51 publisher_product_signed={product_signed}/{covered_signed}"
        );
    }
}
