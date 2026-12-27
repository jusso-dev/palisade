//! Pure installed-package model, path ownership lookup, and app execution alias resolution.

#![forbid(unsafe_code)]

use super::identity::{PackageVersion, family_name, full_name, publisher_id};
use super::manifest::Application;
use crate::fsctx::NormalizedPath;
use crate::fsctx::reparse::AppExecLink;

/// Signature origin reported by the OS package manager for an installed package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InstalledSignatureKind {
    /// Unsigned development registration.
    None,
    /// Developer-signed package.
    Developer,
    /// Enterprise line-of-business signed package.
    Enterprise,
    /// Store-signed package.
    Store,
    /// System/OS package.
    System,
    /// Unreported or unrecognized signature kind.
    Unknown,
}

/// Record of one installed MSIX/APPX package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    /// Package full name reported by the OS.
    pub full_name: String,
    /// Package family name.
    pub family_name: String,
    /// `Identity@Name`.
    pub name: String,
    /// `Identity@Publisher`.
    pub publisher: String,
    /// 13-character publisher ID.
    pub publisher_id: String,
    /// Package version.
    pub version: PackageVersion,
    /// Lowercased architecture (`neutral` when omitted).
    pub arch: String,
    /// Resource ID (empty when absent).
    pub resource_id: String,
    /// Final install directory path, or `None` if unavailable.
    pub install_location: Option<NormalizedPath>,
    /// OS-reported package signature origin.
    pub signature_kind: InstalledSignatureKind,
    /// Whether this is a framework package.
    pub is_framework: bool,
    /// Whether this is a bundle.
    pub is_bundle: bool,
    /// Whether this is a stub package, when known.
    pub is_stub: Option<bool>,
    /// Whether this is a resource package.
    pub is_resource_package: bool,
    /// User SIDs the package is installed for, if enumerated.
    pub users: Vec<String>,
    /// Applications parsed from the installed manifest.
    pub applications: Vec<Application>,
}

impl InstalledPackage {
    /// Builds an [`InstalledPackage`] with derived publisher ID, family name, and full name.
    #[must_use]
    pub fn from_identity(
        name: &str,
        publisher: &str,
        version: PackageVersion,
        arch: &str,
        resource_id: &str,
    ) -> Self {
        let pid = publisher_id(publisher);
        Self {
            full_name: full_name(name, version, arch, resource_id, &pid),
            family_name: family_name(name, &pid),
            name: name.to_owned(),
            publisher: publisher.to_owned(),
            publisher_id: pid,
            version,
            arch: if arch.is_empty() {
                "neutral".to_owned()
            } else {
                arch.to_ascii_lowercase()
            },
            resource_id: resource_id.to_owned(),
            install_location: None,
            signature_kind: InstalledSignatureKind::Unknown,
            is_framework: false,
            is_bundle: false,
            is_stub: None,
            is_resource_package: false,
            users: Vec::new(),
            applications: Vec::new(),
        }
    }

    /// Checks that `publisher_id`, `family_name`, and `full_name` match the identity fields.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        let pid = publisher_id(&self.publisher);
        pid == self.publisher_id
            && family_name(&self.name, &pid) == self.family_name
            && full_name(
                &self.name,
                self.version,
                &self.arch,
                &self.resource_id,
                &pid,
            ) == self.full_name
    }

    /// Reports whether final path `path` lies inside this package's install location.
    #[must_use]
    pub fn contains(&self, path: &NormalizedPath) -> bool {
        self.install_location
            .as_ref()
            .is_some_and(|root| path.is_within_dir(root))
    }

    /// Looks up an application by `Id` (ASCII case-insensitive).
    #[must_use]
    pub fn application(&self, app_id: &str) -> Option<&Application> {
        self.applications.iter().find(|a| {
            a.id.as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(app_id))
        })
    }
}

/// Snapshot of installed packages from one enumeration pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstalledPackages {
    /// Enumerated packages.
    pub packages: Vec<InstalledPackage>,
    /// True if enumeration was truncated or skipped unreadable packages.
    pub incomplete: bool,
}

/// Result of looking up which installed package owns an executable path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerLookup<'a> {
    /// Unique owning package.
    Owned(&'a InstalledPackage),
    /// No listed consistent package owns the path.
    NotOwned {
        /// Whether the underlying package enumeration was incomplete.
        incomplete: bool,
    },
    /// Multiple consistent packages contain the path.
    Ambiguous(Vec<&'a InstalledPackage>),
}

impl InstalledPackages {
    /// Finds the consistent installed package whose install folder contains `final_path`.
    #[must_use]
    pub fn owner_of(&self, final_path: &NormalizedPath) -> OwnerLookup<'_> {
        let hits: Vec<&InstalledPackage> = self
            .packages
            .iter()
            .filter(|p| p.is_consistent() && p.contains(final_path))
            .collect();
        match hits.as_slice() {
            [] => OwnerLookup::NotOwned {
                incomplete: self.incomplete,
            },
            [one] => OwnerLookup::Owned(one),
            _ => OwnerLookup::Ambiguous(hits),
        }
    }

    /// Iterates consistent installed packages matching `family` (ASCII case-insensitive).
    pub fn by_family<'a>(&'a self, family: &'a str) -> impl Iterator<Item = &'a InstalledPackage> {
        self.packages
            .iter()
            .filter(move |p| p.is_consistent() && p.family_name.eq_ignore_ascii_case(family))
    }
}

/// Error returned when an app execution alias fails validation against installed packages.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AliasError {
    /// AUMID is malformed or disagrees with the alias's package family name.
    BadAppUserModelId,
    /// No consistent installed package matches the alias's family name.
    NotInstalled {
        /// Whether the package enumeration was incomplete.
        incomplete: bool,
    },
    /// Matching package(s) do not declare the alias's application ID.
    NoSuchApplication,
    /// Alias target path cannot be normalized.
    BadTarget,
    /// Alias target path does not match the application's executable inside its install folder.
    TargetMismatch,
    /// Multiple installed packages match the alias.
    Ambiguous,
}

crate::impl_display_error!(AliasError => {
    Self::BadAppUserModelId => "the app user model ID does not match the alias";
    Self::NotInstalled { incomplete: false } => "no installed package has the alias's family name";
    Self::NotInstalled { incomplete: true } => "no listed package has the alias's family name (the list is incomplete)";
    Self::NoSuchApplication => "the package has no such application";
    Self::BadTarget => "the alias's target is not a valid path";
    Self::TargetMismatch => "the alias's target is not the application's executable";
    Self::Ambiguous => "more than one installed package matches the alias";
});

/// Verified resolution of an app execution alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAlias<'a> {
    /// Owning installed package.
    pub package: &'a InstalledPackage,
    /// Matched manifest application.
    pub application: &'a Application,
    /// Normalized executable path inside `package.install_location`.
    pub executable: NormalizedPath,
}

/// Validates and resolves `alias` against `installed`, failing closed on any discrepancy.
pub fn resolve_alias<'a>(
    alias: &AppExecLink,
    installed: &'a InstalledPackages,
) -> Result<ResolvedAlias<'a>, AliasError> {
    let (aumid_family, app_id) = alias
        .app_user_model_id
        .split_once('!')
        .ok_or(AliasError::BadAppUserModelId)?;
    if app_id.is_empty()
        || app_id.contains('!')
        || !aumid_family.eq_ignore_ascii_case(&alias.package_family_name)
    {
        return Err(AliasError::BadAppUserModelId);
    }
    let target =
        crate::fsctx::normalize_win32(&alias.target_path).map_err(|_| AliasError::BadTarget)?;
    let family: Vec<&'a InstalledPackage> = installed
        .packages
        .iter()
        .filter(|p| {
            p.is_consistent()
                && p.family_name
                    .eq_ignore_ascii_case(&alias.package_family_name)
        })
        .collect();
    if family.is_empty() {
        return Err(AliasError::NotInstalled {
            incomplete: installed.incomplete,
        });
    }
    let mut with_app = false;
    let mut found: Vec<ResolvedAlias<'a>> = Vec::new();
    for package in family {
        let Some(application) = package.application(app_id) else {
            continue;
        };
        with_app = true;
        let Some(root) = &package.install_location else {
            continue;
        };
        let Some(executable) = application
            .executable
            .as_deref()
            .and_then(|e| join(root, e))
        else {
            continue;
        };
        if same_path(&target, &executable) && target.is_within_dir(root) {
            found.push(ResolvedAlias {
                package,
                application,
                executable,
            });
        }
    }
    match found.len() {
        0 if with_app => Err(AliasError::TargetMismatch),
        0 => Err(AliasError::NoSuchApplication),
        1 => found.pop().ok_or(AliasError::Ambiguous),
        _ => Err(AliasError::Ambiguous),
    }
}

fn join(root: &NormalizedPath, rel: &str) -> Option<NormalizedPath> {
    let parts: Vec<&str> = rel.split(['\\', '/']).collect();
    if rel.is_empty()
        || rel.contains(':')
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return None;
    }
    let mut text = root.to_win32_string();
    for p in parts {
        if !text.ends_with('\\') {
            text.push('\\');
        }
        text.push_str(p);
    }
    let joined = crate::fsctx::normalize_win32(&text).ok()?;
    joined.starts_with(root).then_some(joined)
}

fn same_path(a: &NormalizedPath, b: &NormalizedPath) -> bool {
    a.components().len() == b.components().len() && a.starts_with(b) && b.starts_with(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsctx::normalize_win32;

    const PUBLISHER: &str = "CN=Palisade Test Package Signer, O=Palisade Tests";
    const TOOL_DIR: &str = r"C:\Program Files\WindowsApps\Palisade.Tool_1.0.0.0_x64__abc";
    const OTHER_DIR: &str = r"C:\Program Files\WindowsApps\Palisade.Other_2.0.0.0_x64__abc";

    fn app(id: &str, exe: Option<&str>) -> Application {
        Application {
            id: Some(id.into()),
            executable: exe.map(str::to_owned),
            entry_point: None,
        }
    }

    fn pkg(name: &str, version: PackageVersion, folder: &str) -> InstalledPackage {
        let mut p = InstalledPackage::from_identity(name, PUBLISHER, version, "x64", "");
        p.install_location = Some(normalize_win32(folder).unwrap());
        p.applications = vec![app("App", Some(r"bin\tool.exe"))];
        p
    }

    fn installed() -> InstalledPackages {
        InstalledPackages {
            packages: vec![
                pkg("Palisade.Tool", PackageVersion(1, 0, 0, 0), TOOL_DIR),
                pkg("Palisade.Other", PackageVersion(2, 0, 0, 0), OTHER_DIR),
            ],
            incomplete: false,
        }
    }

    fn alias(family: &str, aumid: &str, target: &str) -> AppExecLink {
        AppExecLink {
            version: 3,
            package_family_name: family.into(),
            app_user_model_id: aumid.into(),
            target_path: target.into(),
            extra: Vec::new(),
        }
    }

    fn bump_version(p: &InstalledPackage) -> InstalledPackage {
        let mut v2 = p.clone();
        v2.version = PackageVersion(1, 0, 0, 1);
        v2.full_name = full_name(
            &v2.name,
            v2.version,
            &v2.arch,
            &v2.resource_id,
            &v2.publisher_id,
        );
        v2
    }

    #[test]
    fn identity_consistency_and_ownership() {
        use OwnerLookup::*;
        let norm = |s: &str| normalize_win32(s).unwrap();
        let ver = PackageVersion;
        let p =
            InstalledPackage::from_identity("Palisade.Tool", PUBLISHER, ver(1, 2, 3, 4), "X64", "");
        assert_eq!((p.arch.as_str(), p.is_consistent()), ("x64", true));
        assert_eq!(p.family_name, format!("Palisade.Tool_{}", p.publisher_id));
        assert!(p.full_name.starts_with("Palisade.Tool_1.2.3.4_x64__"));
        let n = InstalledPackage::from_identity("A", PUBLISHER, ver(1, 0, 0, 0), "", "");
        assert_eq!((n.arch.as_str(), n.is_consistent()), ("neutral", true));
        let (mut f1, mut f2) = (p.clone(), p);
        f1.family_name = "Palisade.Tool_8wekyb3d8bbwe".into();
        f2.publisher = "CN=Someone Else".into();
        assert!(!f1.is_consistent() && !f2.is_consistent());

        let all = installed();
        let exe = norm(&format!(r"{TOOL_DIR}\bin\tool.exe"));
        let exe_ads = norm(&format!(r"{TOOL_DIR}\bin\tool.exe:ads"));
        let dir_ads = norm(&format!(r"{TOOL_DIR}:payload.exe"));
        let lower = norm(&format!(r"{TOOL_DIR}\BIN\TOOL.EXE").to_lowercase());
        let sib = norm(&format!(r"{TOOL_DIR}d\tool.exe"));
        assert!(matches!(all.owner_of(&exe), Owned(p) if p.name == "Palisade.Tool"));
        assert!(matches!(all.owner_of(&exe_ads), Owned(p) if p.name == "Palisade.Tool"));
        assert_eq!(all.owner_of(&dir_ads), NotOwned { incomplete: false });
        assert!(!all.packages[0].contains(&dir_ads));
        assert!(matches!(all.owner_of(&lower), Owned(_)));
        assert_eq!(all.owner_of(&sib), NotOwned { incomplete: false });
        let partial = InstalledPackages {
            incomplete: true,
            ..all.clone()
        };
        assert_eq!(partial.owner_of(&sib), NotOwned { incomplete: true });

        let mut twice = all.clone();
        twice.packages.push(bump_version(&twice.packages[0]));
        assert!(matches!(twice.owner_of(&exe), Ambiguous(v) if v.len() == 2));

        let mut forged = all.clone();
        forged.packages[0].family_name = "Forged_abc".into();
        assert_eq!(forged.owner_of(&exe), NotOwned { incomplete: false });

        let mut nowhere = all;
        nowhere.packages[0].install_location = None;
        assert_eq!(nowhere.owner_of(&exe), NotOwned { incomplete: false });
    }

    #[test]
    fn alias_resolution_and_path_traversal() {
        use AliasError::*;
        let all = installed();
        let fam = all.packages[0].family_name.clone();
        let target = format!(r"{TOOL_DIR}\bin\tool.exe");
        let aumid = format!("{fam}!App");
        let good = alias(&fam, &aumid, &target);
        let r = resolve_alias(&good, &all).unwrap();
        assert_eq!(
            (r.package.name.as_str(), r.application.id.as_deref()),
            ("Palisade.Tool", Some("App"))
        );
        assert_eq!(r.executable.match_key().unwrap(), target.to_uppercase());
        let loud = alias(
            &fam.to_uppercase(),
            &format!("{}!app", fam.to_uppercase()),
            &target,
        );
        assert!(resolve_alias(&loud, &all).is_ok());

        let other_exe = format!(r"{OTHER_DIR}\bin\tool.exe");
        for (f, id, t, want) in [
            (fam.as_str(), "no-bang", target.as_str(), BadAppUserModelId),
            (&fam, &format!("{fam}!"), &target, BadAppUserModelId),
            (&fam, &format!("{fam}!App!x"), &target, BadAppUserModelId),
            (&fam, "Other_abc!App", &target, BadAppUserModelId),
            (
                "Missing_abc",
                "Missing_abc!App",
                &target,
                NotInstalled { incomplete: false },
            ),
            (&fam, &format!("{fam}!Nope"), &target, NoSuchApplication),
            (&fam, &aumid, r"C:\Users\Public\tool.exe", TargetMismatch),
            (&fam, &aumid, &other_exe, TargetMismatch),
            (&fam, &aumid, r"relative\tool.exe", BadTarget),
        ] {
            assert_eq!(
                resolve_alias(&alias(f, id, t), &all),
                Err(want.clone()),
                "{id}"
            );
            assert!(!want.to_string().is_empty());
        }
        let partial = InstalledPackages {
            incomplete: true,
            ..all.clone()
        };
        let miss = alias("Missing_abc", "Missing_abc!App", &target);
        assert_eq!(
            resolve_alias(&miss, &partial),
            Err(NotInstalled { incomplete: true })
        );
        assert!(
            NotInstalled { incomplete: true }
                .to_string()
                .contains("incomplete")
        );

        let mut twice = all.clone();
        twice.packages.push(bump_version(&twice.packages[0]));
        assert_eq!(resolve_alias(&good, &twice), Err(Ambiguous));

        let mut nowhere = all.clone();
        nowhere.packages[0].install_location = None;
        assert_eq!(resolve_alias(&good, &nowhere), Err(TargetMismatch));

        let root = normalize_win32(r"C:\Apps\P").unwrap();
        assert!(join(&root, r"bin\a.exe").is_some() && join(&root, "bin/a.exe").is_some());
        for bad in [
            "",
            r"..\a.exe",
            r"bin\..\..\a.exe",
            r"C:\a.exe",
            r"\a.exe",
            r"bin\\a.exe",
            r".\a.exe",
        ] {
            assert_eq!(join(&root, bad), None, "{bad}");
        }
        let evil = alias(&fam, &aumid, r"C:\Program Files\WindowsApps\evil.exe");
        for exe in [Some(r"..\evil.exe"), None] {
            let mut m = all.clone();
            m.packages[0].applications = vec![app("App", exe)];
            assert_eq!(resolve_alias(&evil, &m), Err(TargetMismatch));
        }
    }
}
