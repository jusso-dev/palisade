//! Offline, version-specific vulnerability mappings accepted with a catalogue.
use super::{Entry, Evidence, Sha256Hex, Version};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One CVE affecting an inclusive range of numeric Windows product versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    /// Exact CPE dictionary identifier listed on the entry.
    pub cpe: String,
    /// Canonical CVE identifier.
    pub cve: String,
    /// CVSS base score multiplied by ten, from 0 to 100.
    pub cvss_tenths: u8,
    /// First affected product version.
    pub first: String,
    /// Last affected product version, inclusive. Equal bounds describe one version.
    pub last: String,
}

impl Advisory {
    pub(super) fn valid(&self, dictionary: &[String]) -> bool {
        let Some((year, serial)) = self
            .cve
            .strip_prefix("CVE-")
            .and_then(|s| s.split_once('-'))
        else {
            return false;
        };
        let versions = Version::parse_strict(&self.first).zip(Version::parse_strict(&self.last));
        self.cpe.starts_with("cpe:2.3:")
            && dictionary.contains(&self.cpe)
            && year.len() == 4
            && year.bytes().all(|b| b.is_ascii_digit())
            && (4..=super::MAX_TEXT).contains(&serial.len())
            && serial.bytes().all(|b| b.is_ascii_digit())
            && self.cvss_tenths <= 100
            && versions.is_some_and(|(first, last)| first <= last)
    }

    fn affects(&self, version: Version) -> bool {
        Version::parse_strict(&self.first)
            .zip(Version::parse_strict(&self.last))
            .is_some_and(|(first, last)| (first..=last).contains(&version))
    }
}

/// The highest-scoring advisory for a product version and the matched files reporting it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRisk {
    /// Observed product version.
    pub version: String,
    /// Highest-scoring CVE, with ties broken by ascending identifier.
    pub cve: String,
    /// CVSS base score multiplied by ten.
    pub cvss_tenths: u8,
    /// Matching files at this version used by the rule hygiene report.
    pub files: Vec<Sha256Hex>,
}

pub(super) fn assess(entry: &Entry, files: &[Sha256Hex], evidence: &Evidence) -> Vec<VersionRisk> {
    if entry.advisories.is_empty() {
        return Vec::new();
    }
    let mut by_version = BTreeMap::<Version, Vec<Sha256Hex>>::new();
    for hash in files {
        if let Some(version) = evidence
            .files
            .get(hash)
            .and_then(|f| f.product_version.as_deref())
            .and_then(Version::parse_strict)
        {
            by_version.entry(version).or_default().push(*hash);
        }
    }
    by_version
        .into_iter()
        .filter_map(|(version, files)| {
            let top = entry
                .advisories
                .iter()
                .filter(|a| a.affects(version))
                .min_by_key(|a| (std::cmp::Reverse(a.cvss_tenths), &a.cve))?;
            let [a, b, c, d] = version.0;
            Some(VersionRisk {
                version: format!("{a}.{b}.{c}.{d}"),
                files,
                cve: top.cve.clone(),
                cvss_tenths: top.cvss_tenths,
            })
        })
        .collect()
}
