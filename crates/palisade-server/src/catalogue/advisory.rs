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

// CPE 2.3 formatted names bind eleven fields. A quoted colon belongs to its field.
pub(super) fn cpe_name(id: &str) -> bool {
    let Some((part, attributes)) = id.strip_prefix("cpe:2.3:").and_then(|s| s.split_once(':'))
    else {
        return false;
    };
    if !matches!(part, "a" | "o" | "h" | "*" | "-") || id.len() > super::MAX_TEXT {
        return false;
    }
    let mut fields = 1;
    let mut occupied = false;
    let mut bytes = attributes.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b':' if occupied => {
                fields += 1;
                occupied = false;
            }
            b'\\' if bytes.next().is_some_and(|b| b.is_ascii_punctuation()) => occupied = true,
            b if b.is_ascii_alphanumeric() || b"-._*?".contains(&b) => occupied = true,
            _ => return false,
        }
    }
    fields == 10 && occupied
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
        cpe_name(&self.cpe)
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

/// A tenant-maintained offline CPE dictionary and the advisories it maps to an entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryDictionary {
    /// Where the administrator obtained the mappings.
    pub source: String,
    /// CPE 2.3 identifiers for this application.
    pub cpe: Vec<String>,
    /// Inclusive affected versions in the observed Windows product version format.
    pub advisories: Vec<Advisory>,
}

impl AdvisoryDictionary {
    pub(super) fn valid(&self) -> bool {
        super::text_ok(&self.source)
            && !self.cpe.is_empty()
            && self.cpe.len() <= super::MAX_LIST
            && self.advisories.len() <= super::MAX_LIST
            && self.cpe.iter().all(|id| cpe_name(id))
            && self.advisories.iter().all(|a| a.valid(&self.cpe))
    }

    pub(super) fn apply(&self, entry: &mut Entry) {
        for id in &self.cpe {
            if !entry.cpe.contains(id) {
                entry.cpe.push(id.clone());
            }
        }
        for advisory in &self.advisories {
            if !entry.advisories.contains(advisory) {
                entry.advisories.push(advisory.clone());
            }
        }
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
