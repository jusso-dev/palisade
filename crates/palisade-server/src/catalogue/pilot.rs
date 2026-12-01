//! Score a frozen, device-level inventory against independent labels (#78).
use super::{Catalogue, text_ok};
use crate::apps::FileFacts;
use palisade_proto::comms::repo::IdentityContent;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// One distinct installed application, as observed on one device.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    device: String,
    application: String,
    files: Vec<serde_json::Value>,
}

/// Independent reference for an observation. Null marks a known nonmatch.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Label {
    device: String,
    application: String,
    entry: Option<String>,
    source: String,
}

#[derive(Serialize)]
struct Judgement {
    device: String,
    application: String,
    matched_entry: String,
    label: Option<Label>,
}

#[derive(Serialize)]
pub(crate) struct Report {
    catalogue_version: String,
    observations: usize,
    matched: usize,
    ambiguous: usize,
    unlabelled_in_sample: usize,
    false_in_sample: usize,
    pub(crate) passed: bool,
    sample: Vec<Judgement>,
}

pub(crate) fn evaluate(
    catalogue: &Catalogue,
    observations: Vec<Observation>,
    labels: Vec<Label>,
) -> Result<Report, String> {
    let mut reference = BTreeMap::new();
    for label in labels {
        if !text_ok(&label.source) {
            return Err("each pilot label needs an independent source".into());
        }
        let key = (label.device.clone(), label.application.clone());
        if reference.insert(key, label).is_some() {
            return Err("duplicate pilot label".into());
        }
    }
    let total = observations.len();
    let mut seen = BTreeSet::new();
    let mut matched = Vec::new();
    let mut ambiguous = 0;
    for obs in observations {
        let key = (obs.device, obs.application);
        if !text_ok(&key.0) || !text_ok(&key.1) || !seen.insert(key.clone()) {
            return Err("missing or duplicate device/application observation".into());
        }
        let mut hits = BTreeSet::new();
        for record in obs.files {
            let id = IdentityContent::from_record(record)
                .map_err(|e| format!("{} / {}: invalid fileid.v1: {e}", key.0, key.1))?;
            if id.sha256().is_none() {
                return Err(format!("{} / {}: missing file SHA-256", key.0, key.1));
            }
            let facts = FileFacts::from_content(&id);
            hits.extend(
                catalogue
                    .entries
                    .iter()
                    .filter(|e| e.matches(&facts))
                    .map(|e| e.id.as_str()),
            );
        }
        let label = reference.remove(&key);
        if hits.len() > 1 {
            ambiguous += 1;
        } else if let Some(entry) = hits.first() {
            // Ranking uses only the stable observation ID, independent of either label.
            let rank = Sha256::digest(format!("palisade-pilot-v1\0{}\0{}", key.0, key.1)).to_vec();
            matched.push((
                rank,
                Judgement {
                    device: key.0,
                    application: key.1,
                    matched_entry: (*entry).to_owned(),
                    label,
                },
            ));
        }
    }
    if !reference.is_empty() {
        return Err("a pilot label names an absent observation".into());
    }
    let count = matched.len();
    matched.sort_by(|a, b| {
        (&a.0, &a.1.device, &a.1.application).cmp(&(&b.0, &b.1.device, &b.1.application))
    });
    let sample: Vec<_> = matched.into_iter().take(200).map(|(_, row)| row).collect();
    let missing = sample.iter().filter(|r| r.label.is_none()).count();
    let wrong = sample
        .iter()
        .filter(|r| {
            r.label
                .as_ref()
                .is_some_and(|l| l.entry.as_deref() != Some(r.matched_entry.as_str()))
        })
        .count();
    Ok(Report {
        catalogue_version: catalogue.version.clone(),
        observations: total,
        matched: count,
        ambiguous,
        unlabelled_in_sample: missing,
        false_in_sample: wrong,
        passed: sample.len() == 200
            && missing == 0
            && wrong == 0
            && (count as u128) * 10 >= (total as u128) * 7,
        sample,
    })
}

pub(crate) fn run(
    source: &std::path::Path,
    inventory: &std::path::Path,
    labels: &std::path::Path,
) -> Result<bool, String> {
    fn json<T: serde::de::DeserializeOwned>(path: &std::path::Path) -> Result<T, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_reader(std::io::BufReader::new(file))
            .map_err(|e| format!("{}: {e}", path.display()))
    }
    let catalogue = super::source::load(source)?;
    let report = evaluate(&catalogue, json(inventory)?, json(labels)?)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(report.passed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::fixture::{Rec, sha};
    use serde_json::json;

    #[test]
    fn coverage_uses_all_installations_and_precision_requires_200_sourced_matches() {
        let catalogue = Catalogue::from_json(include_str!(
            "../../../../docs/examples/catalogue/catalogue.json"
        ))
        .unwrap();
        let identity = Rec::pe(sha(1), "exe").signed("Example Org", "Example Editor");
        let observations = |misses: usize| {
            (0..200 + misses)
                .map(|n| Observation {
                    device: format!("device-{n}"),
                    application: "registration".into(),
                    files: if n < 200 {
                        vec![json!(identity.map())]
                    } else {
                        vec![]
                    },
                })
                .collect::<Vec<_>>()
        };
        let labels: Vec<_> = (0..200)
            .map(|n| Label {
                device: format!("device-{n}"),
                application: "registration".into(),
                entry: Some("org.example.editor".into()),
                source: "test-only independent register".into(),
            })
            .collect();
        let ok = evaluate(&catalogue, observations(85), labels.clone()).unwrap();
        assert_eq!(
            (ok.matched, ok.observations, ok.sample.len()),
            (200, 285, 200)
        );
        assert!(ok.passed);
        assert!(
            !evaluate(&catalogue, observations(86), labels.clone())
                .unwrap()
                .passed
        );
        let mut wrong = labels;
        wrong.pop();
        wrong[0].entry = None;
        let report = evaluate(&catalogue, observations(0), wrong).unwrap();
        assert_eq!(
            (report.unlabelled_in_sample, report.false_in_sample),
            (1, 1)
        );
        assert!(!report.passed);
        let mut dup = observations(0);
        dup[0].device.clone_from(&"device-1".to_owned());
        assert!(evaluate(&catalogue, dup, vec![]).is_err());
    }
}
