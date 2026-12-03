//! Protected-binary and protected-vendor lists checked by masquerade assessment.

#![forbid(unsafe_code)]

use serde::Serialize;

use super::record::TrustedSigner;
use crate::fsctx::{PathVariable, fold_case};

/// Version of [`ProtectedList::defaults`].
pub const DEFAULT_LIST_VERSION: u32 = 1;

/// Who must have signed a protected binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ExpectedSigner {
    /// Trusted signer whose chain ends at a well-known OS root.
    OsVendor,
    /// Trusted signer whose chain reaches the trust anchor with this label.
    Anchor(String),
    /// Trusted signer with this publisher name (case-insensitive).
    Publisher(String),
}

impl ExpectedSigner {
    /// Whether `trust` holds what [`Self::matches`] needs to distinguish this signer.
    #[must_use]
    pub fn checkable(&self, trust: &crate::authenticode::TrustConfig) -> bool {
        match self {
            Self::OsVendor => !trust.well_known_roots().is_empty(),
            Self::Anchor(label) => trust.anchors().iter().any(|a| &a.label == label),
            Self::Publisher(_) => true,
        }
    }

    /// Whether `signer` matches this expected signer.
    #[must_use]
    pub fn matches(&self, signer: &TrustedSigner) -> bool {
        match self {
            Self::OsVendor => signer.well_known_root_id.is_some(),
            Self::Anchor(label) => signer.anchored_to.as_deref() == Some(label.as_str()),
            Self::Publisher(name) => signer
                .publisher_name
                .as_deref()
                .is_some_and(|p| fold_case(p.trim()) == fold_case(name.trim())),
        }
    }
}

/// Expected folder for a protected binary: a path variable and sub-components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExpectedDir {
    /// Known folder, serialised as its token (`%SYSTEM32%`).
    #[serde(serialize_with = "serialize_variable")]
    pub variable: PathVariable,
    /// Subfolders below it in order (empty for the folder itself).
    pub below: Vec<String>,
}

fn serialize_variable<S: serde::Serializer>(v: &PathVariable, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.token())
}

impl ExpectedDir {
    fn new(variable: PathVariable, below: &[&str]) -> Self {
        Self {
            variable,
            below: below.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

/// One protected binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedBinary {
    /// `OriginalFilename` values (case-insensitive, `.mui` suffix dropped).
    pub original_names: Vec<String>,
    /// Expected on-disk names; any other name is a rename.
    pub file_names: Vec<String>,
    /// Expected installation folders (empty skips location checks).
    pub expected_dirs: Vec<ExpectedDir>,
    /// Expected signer.
    pub signer: ExpectedSigner,
}

/// A vendor whose version-resource name must be backed by its signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedVendor {
    /// Vendor names in `CompanyName` and `ProductName`.
    pub names: Vec<String>,
    /// Expected signer.
    pub signer: ExpectedSigner,
}

/// The protected-binary and protected-vendor lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedList {
    /// List version from the policy bundle.
    pub version: u32,
    /// Protected binaries.
    pub binaries: Vec<ProtectedBinary>,
    /// Protected vendors.
    pub vendors: Vec<ProtectedVendor>,
}

impl Default for ProtectedList {
    fn default() -> Self {
        Self::defaults()
    }
}

impl ProtectedList {
    /// An empty list: nothing is protected.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            version: 0,
            binaries: Vec::new(),
            vendors: Vec::new(),
        }
    }

    /// Built-in OS interpreter and proxy-execution list (version [`DEFAULT_LIST_VERSION`]).
    #[must_use]
    pub fn defaults() -> Self {
        use PathVariable::{ProgramFiles, System32, WinDir};
        let os = |name: &str, dirs: Vec<ExpectedDir>| {
            let names = vec![name.to_owned()];
            ProtectedBinary {
                original_names: names.clone(),
                file_names: names,
                expected_dirs: dirs,
                signer: ExpectedSigner::OsVendor,
            }
        };
        let mut binaries = vec![
            os(
                "powershell.exe",
                vec![ExpectedDir::new(System32, &["WindowsPowerShell", "v1.0"])],
            ),
            os(
                "powershell_ise.exe",
                vec![ExpectedDir::new(System32, &["WindowsPowerShell", "v1.0"])],
            ),
        ];
        for name in [
            "cmd.exe",
            "cscript.exe",
            "wscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "cmstp.exe",
            "odbcconf.exe",
            "forfiles.exe",
        ] {
            binaries.push(os(name, vec![ExpectedDir::new(System32, &[])]));
        }
        binaries.push(os("wmic.exe", vec![ExpectedDir::new(System32, &["wbem"])]));
        binaries.push(os("hh.exe", vec![ExpectedDir::new(WinDir, &[])]));
        for name in [
            "msbuild.exe",
            "installutil.exe",
            "regasm.exe",
            "regsvcs.exe",
        ] {
            binaries.push(os(name, Vec::new()));
        }
        binaries.push(ProtectedBinary {
            original_names: vec!["pwsh.dll".to_owned(), "pwsh.exe".to_owned()],
            file_names: vec!["pwsh.exe".to_owned()],
            expected_dirs: vec![ExpectedDir::new(ProgramFiles, &["PowerShell", "7"])],
            signer: ExpectedSigner::OsVendor,
        });
        Self {
            version: DEFAULT_LIST_VERSION,
            binaries,
            vendors: Vec::new(),
        }
    }

    /// Protected binaries matching `original` (case-insensitive, `.mui` stripped).
    pub fn binaries_named<'a>(
        &'a self,
        original: &str,
    ) -> impl Iterator<Item = &'a ProtectedBinary> + 'a {
        let key = original_name_key(original);
        self.binaries
            .iter()
            .filter(move |b| b.original_names.iter().any(|n| original_name_key(n) == key))
    }
}

pub(crate) fn original_name_key(name: &str) -> String {
    let folded = fold_case(name.trim());
    folded
        .strip_suffix(".MUI")
        .map(str::to_owned)
        .unwrap_or(folded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_cover_the_blocklist_interpreters() {
        let list = ProtectedList::defaults();
        for name in [
            "PowerShell.EXE",
            "pwsh.dll",
            "Cmd.Exe",
            "cscript.exe",
            "wscript.exe",
            "MSHTA.EXE",
            "RUNDLL32.EXE",
            "REGSVR32.EXE",
            "MSBuild.exe",
            "InstallUtil.exe",
            "CertUtil.exe",
            "bitsadmin.exe",
            "wmic.exe",
            "powershell.exe.mui",
        ] {
            assert_eq!(list.binaries_named(name).count(), 1, "{name}");
        }
        assert_eq!(list.binaries_named("notepad.exe").count(), 0);
        assert!(list.vendors.is_empty());
        assert!(
            list.binaries
                .iter()
                .all(|b| b.signer == ExpectedSigner::OsVendor)
        );
    }
}
