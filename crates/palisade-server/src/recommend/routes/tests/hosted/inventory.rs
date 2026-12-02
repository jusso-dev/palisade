//! Calibrate file-level scoring against real independent Windows labels, without inventing starts.
use super::*;
use crate::apps::{FileFacts, FileKind};
use crate::recommend::Config;
use serde_json::Value;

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
                rules.extend(recommendation.chosen.rules);
            }
            let probe = std::slice::from_ref(probe);
            let matched = !allowed(probe, &rules).is_empty();
            if !matched {
                println!("unmatched native reference {hash}");
            }
            covered += usize::from(matched);
            if signed.contains(&hash) {
                covered_signed += usize::from(matched);
                rules.retain(publisher_product);
                product_signed += usize::from(!allowed(probe, &rules).is_empty());
            }
        }
        assert_eq!((covered, covered_signed, product_signed), expected);
        println!(
            "native inventory only {preference:?}: covered={covered}/55 signed={covered_signed}/51 publisher_product_signed={product_signed}/{covered_signed}"
        );
    }
}
