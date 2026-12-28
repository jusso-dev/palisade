//! Parsers for `AppxManifest.xml` and `AppxMetadata/AppxBundleManifest.xml`.

#![forbid(unsafe_code)]

use super::identity::PackageVersion;
use super::xml::{self, Element, XmlError};

/// XML namespace URIs used by app package and bundle manifests.
pub mod ns {
    pub use super::super::os_ids::{
        APPX_2010, APPX_2013, BUNDLE_2013, BUNDLE_2016, DESKTOP, FOUNDATION, RESCAP, UAP, UAP3,
    };

    /// Valid namespaces for a package manifest `<Package>` root.
    pub const PACKAGE: [&str; 2] = [FOUNDATION, APPX_2010];
    /// Valid namespaces for a bundle manifest `<Bundle>` root.
    pub const BUNDLE: [&str; 1] = [BUNDLE_2013];
    /// Namespaces accepted for children of `<Bundle>`.
    pub const BUNDLE_ANY: [&str; 2] = [BUNDLE_2013, BUNDLE_2016];
}

/// Maximum byte length of a single manifest element or attribute value.
pub const MAX_VALUE: usize = 4096;
/// Maximum items collected for any repeated manifest section.
pub const MAX_ITEMS: usize = 1024;

/// Error returned when a package or bundle manifest cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ManifestError {
    /// Underlying XML parsing failure.
    Xml(XmlError),
    /// Root element is not a recognized package or bundle manifest.
    NotManifest,
    /// Manifest does not contain exactly one `<Identity>` element.
    Identity,
    /// Required `<Identity>` attribute is missing or invalid.
    Attribute(&'static str),
    /// Repeated section exceeds [`MAX_ITEMS`].
    TooMany(&'static str),
    /// Singleton manifest section appears more than once.
    Duplicate(&'static str),
    /// Non-identity element or attribute value is missing, malformed, or exceeds [`MAX_VALUE`].
    Value(&'static str),
}

crate::impl_display_error!(ManifestError => {
    Self::Xml(e) => "{e}";
    Self::NotManifest => "not a package manifest";
    Self::Identity => "the manifest must have exactly one Identity";
    Self::Attribute(a) => "Identity@{a} is missing or invalid";
    Self::TooMany(what) => "more than {MAX_ITEMS} {what}";
    Self::Duplicate(what) => "{what} appears more than once";
    Self::Value(what) => "{what} is missing, malformed or too long";
});

/// Parsed `<Identity>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// `Name` attribute.
    pub name: String,
    /// `Publisher` DN string as written.
    pub publisher: String,
    /// Parsed `Version` attribute.
    pub version: PackageVersion,
    /// Lowercased `ProcessorArchitecture` (empty when neutral or bundle).
    pub arch: String,
    /// `ResourceId` (empty when absent, `"~"` for bundles).
    pub resource_id: String,
}

/// Parsed `<Application>` element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Application {
    /// Application `Id`.
    pub id: Option<String>,
    /// Package-relative `Executable` path.
    pub executable: Option<String>,
    /// `EntryPoint` attribute.
    pub entry_point: Option<String>,
}

/// Parsed capability element under `<Capabilities>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// Element namespace URI.
    pub ns: String,
    /// Element local name (`Capability`, `DeviceCapability`, etc.).
    pub element: String,
    /// Capability `Name` attribute.
    pub name: String,
}

impl Capability {
    /// Whether this capability belongs to the `rescap` restricted namespace.
    #[must_use]
    pub fn is_restricted(&self) -> bool {
        self.ns == ns::RESCAP
    }
}

/// Parsed `<Extension>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// Element namespace URI.
    pub ns: String,
    /// Extension `Category` attribute.
    pub category: String,
    /// Optional `Executable` attribute.
    pub executable: Option<String>,
    /// Declared `ExecutionAlias` file names.
    pub aliases: Vec<String>,
    /// Owning application `Id`, if declared under `<Application>`.
    pub application: Option<String>,
}

/// Parsed dependency element under `<Dependencies>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    /// Element local name (`TargetDeviceFamily`, `PackageDependency`, etc.).
    pub kind: String,
    /// Dependency `Name`.
    pub name: String,
    /// Optional `Publisher` attribute.
    pub publisher: Option<String>,
    /// Optional `MinVersion` attribute.
    pub min_version: Option<String>,
    /// Optional `MaxVersionTested` attribute.
    pub max_version_tested: Option<String>,
}

/// Parsed `AppxManifest.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageManifest {
    /// Package identity.
    pub identity: Identity,
    /// `Properties/DisplayName`.
    pub display_name: Option<String>,
    /// `Properties/PublisherDisplayName`.
    pub publisher_display_name: Option<String>,
    /// Whether `Properties/Framework` is true (`true` or `1`).
    pub is_framework: bool,
    /// Whether `Properties/ResourcePackage` is true (`true` or `1`).
    pub is_resource_package: bool,
    /// Declared applications.
    pub applications: Vec<Application>,
    /// Declared capabilities.
    pub capabilities: Vec<Capability>,
    /// Declared extensions.
    pub extensions: Vec<Extension>,
    /// Declared dependencies.
    pub dependencies: Vec<Dependency>,
}

impl PackageManifest {
    /// Whether the package requests the restricted `runFullTrust` capability.
    #[must_use]
    pub fn runs_full_trust(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c.is_restricted() && c.name == "runFullTrust")
    }
}

/// One member `<Package>` entry in a bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleMember {
    /// `Type` (`application` or `resource`, defaulting to `resource`).
    pub kind: String,
    /// Required member `Version`.
    pub version: Option<PackageVersion>,
    /// Lowercased `Architecture` (defaulting to `neutral`).
    pub arch: String,
    /// `ResourceId` attribute.
    pub resource_id: String,
    /// Member `FileName` inside the bundle.
    pub file_name: String,
    /// Declared member data `Offset`.
    pub offset: Option<u64>,
    /// Declared member `Size`.
    pub size: Option<u64>,
}

/// Parsed `AppxMetadata/AppxBundleManifest.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    /// Bundle identity.
    pub identity: Identity,
    /// Listed payload packages.
    pub members: Vec<BundleMember>,
}

fn value(e: &Element, name: &'static str) -> Result<Option<String>, ManifestError> {
    match e.attr(name) {
        Some(v) if v.len() > MAX_VALUE => Err(ManifestError::Attribute(name)),
        Some(v) => Ok(Some(v.to_owned())),
        None => Ok(None),
    }
}

fn valid_name(n: &str) -> bool {
    (3..=50).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn identity(e: &Element, bundle: bool) -> Result<Identity, ManifestError> {
    let name = value(e, "Name")?
        .filter(|n| valid_name(n))
        .ok_or(ManifestError::Attribute("Name"))?;
    let publisher = value(e, "Publisher")?
        .filter(|p| !p.is_empty())
        .ok_or(ManifestError::Attribute("Publisher"))?;
    let version = value(e, "Version")?
        .as_deref()
        .and_then(PackageVersion::parse)
        .ok_or(ManifestError::Attribute("Version"))?;
    let arch = if bundle {
        String::new()
    } else {
        let lower = value(e, "ProcessorArchitecture")?
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "" | "x86" | "x64" | "arm" | "arm64" | "x86a64" | "neutral"
        ) {
            return Err(ManifestError::Attribute("ProcessorArchitecture"));
        }
        if lower == "neutral" {
            String::new()
        } else {
            lower
        }
    };
    let resource_id = if bundle {
        "~".to_owned()
    } else {
        let rid = value(e, "ResourceId")?.unwrap_or_default();
        if rid.len() > 30
            || !rid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(ManifestError::Attribute("ResourceId"));
        }
        rid
    };
    Ok(Identity {
        name,
        publisher,
        version,
        arch,
        resource_id,
    })
}

fn the_identity(root: &Element, nss: &[&str], bundle: bool) -> Result<Identity, ManifestError> {
    let mut ids = root.children_named(nss, "Identity");
    let first = ids.next().ok_or(ManifestError::Identity)?;
    if ids.next().is_some() {
        return Err(ManifestError::Identity);
    }
    identity(first, bundle)
}

fn section<'a>(
    parent: &'a Element,
    nss: &[&str],
    name: &'static str,
) -> Result<Option<&'a Element>, ManifestError> {
    let mut it = parent
        .children
        .iter()
        .filter(|c| c.name == name && nss.contains(&&*c.ns));
    let first = it.next();
    if it.next().is_some() {
        return Err(ManifestError::Duplicate(name));
    }
    Ok(first)
}

fn push<T>(list: &mut Vec<T>, item: T, what: &'static str) -> Result<(), ManifestError> {
    if list.len() >= MAX_ITEMS {
        return Err(ManifestError::TooMany(what));
    }
    list.push(item);
    Ok(())
}

/// Parses `AppxManifest.xml`.
pub fn parse_package_manifest(data: &[u8]) -> Result<PackageManifest, ManifestError> {
    let root = xml::parse(data).map_err(ManifestError::Xml)?;
    if root.name != "Package" || !ns::PACKAGE.contains(&&*root.ns) {
        return Err(ManifestError::NotManifest);
    }
    let foundation = [&*root.ns];
    let identity = the_identity(&root, &foundation, false)?;
    let props = section(&root, &foundation, "Properties")?;
    let text = |name: &'static str| -> Result<Option<String>, ManifestError> {
        let Some(p) = props else { return Ok(None) };
        let Some(t) = section(p, &foundation, name)?.map(|e| e.text.trim().to_owned()) else {
            return Ok(None);
        };
        if t.len() > MAX_VALUE {
            return Err(ManifestError::Value(name));
        }
        Ok(Some(t).filter(|t| !t.is_empty()))
    };
    let flag = |name: &'static str| -> Result<bool, ManifestError> {
        Ok(text(name)?.is_some_and(|t| t == "true" || t == "1"))
    };
    let mut out = PackageManifest {
        identity,
        display_name: text("DisplayName")?,
        publisher_display_name: text("PublisherDisplayName")?,
        is_framework: flag("Framework")?,
        is_resource_package: flag("ResourcePackage")?,
        applications: Vec::new(),
        capabilities: Vec::new(),
        extensions: Vec::new(),
        dependencies: Vec::new(),
    };
    if let Some(apps) = section(&root, &foundation, "Applications")? {
        for app in apps.children_named(&foundation, "Application") {
            let a = Application {
                id: value(app, "Id")?,
                executable: value(app, "Executable")?,
                entry_point: value(app, "EntryPoint")?,
            };
            let app_id = a.id.clone();
            push(&mut out.applications, a, "applications")?;
            collect_extensions(app, &root.ns, app_id.as_deref(), &mut out.extensions)?;
        }
    }
    collect_extensions(&root, &root.ns, None, &mut out.extensions)?;
    if let Some(caps) = section(&root, &foundation, "Capabilities")? {
        for c in &caps.children {
            if let Some(name) = value(c, "Name")? {
                push(
                    &mut out.capabilities,
                    Capability {
                        ns: c.ns.to_string(),
                        element: c.name.clone(),
                        name,
                    },
                    "capabilities",
                )?;
            }
        }
    }
    if let Some(deps) = section(&root, &foundation, "Dependencies")? {
        for d in &deps.children {
            let Some(name) = value(d, "Name")? else {
                continue;
            };
            let dep = Dependency {
                kind: d.name.clone(),
                name,
                publisher: value(d, "Publisher")?,
                min_version: value(d, "MinVersion")?,
                max_version_tested: value(d, "MaxVersionTested")?,
            };
            push(&mut out.dependencies, dep, "dependencies")?;
        }
    }
    Ok(out)
}

fn collect_extensions(
    parent: &Element,
    foundation: &str,
    app: Option<&str>,
    out: &mut Vec<Extension>,
) -> Result<(), ManifestError> {
    for exts in parent
        .children
        .iter()
        .filter(|c| c.name == "Extensions" && &*c.ns == foundation)
    {
        for e in exts.children.iter().filter(|c| c.name == "Extension") {
            let Some(category) = value(e, "Category")? else {
                continue;
            };
            let mut aliases = Vec::new();
            for d in e.descendants() {
                if d.name == "ExecutionAlias"
                    && let Some(a) = value(d, "Alias")?
                {
                    push(&mut aliases, a, "aliases")?;
                }
            }
            let ext = Extension {
                ns: e.ns.to_string(),
                category,
                executable: value(e, "Executable")?,
                aliases,
                application: app.map(str::to_owned),
            };
            push(out, ext, "extensions")?;
        }
    }
    Ok(())
}

fn valid_bundle_file_name(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') {
        return false;
    }
    let norm = name.replace('\\', "/");
    !norm.starts_with('/')
        && !norm
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Parses `AppxMetadata/AppxBundleManifest.xml`.
pub fn parse_bundle_manifest(data: &[u8]) -> Result<BundleManifest, ManifestError> {
    let root = xml::parse(data).map_err(ManifestError::Xml)?;
    if root.name != "Bundle" || !ns::BUNDLE.contains(&&*root.ns) {
        return Err(ManifestError::NotManifest);
    }
    let identity = the_identity(&root, &ns::BUNDLE_ANY, true)?;
    let mut members = Vec::new();
    if let Some(packages) = section(&root, &ns::BUNDLE_ANY, "Packages")? {
        for p in packages.children_named(&ns::BUNDLE_ANY, "Package") {
            let file_name = value(p, "FileName")?
                .filter(|n| valid_bundle_file_name(n))
                .ok_or(ManifestError::Value("Package@FileName"))?;
            let version = value(p, "Version")?
                .as_deref()
                .and_then(PackageVersion::parse)
                .ok_or(ManifestError::Value("Package@Version"))?;
            let num = |n: &'static str| -> Result<Option<u64>, ManifestError> {
                value(p, n)?
                    .map(|v| {
                        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(ManifestError::Attribute(n));
                        }
                        v.parse::<u64>().map_err(|_| ManifestError::Attribute(n))
                    })
                    .transpose()
            };
            let m = BundleMember {
                kind: value(p, "Type")?.unwrap_or_else(|| "resource".into()),
                version: Some(version),
                arch: value(p, "Architecture")?
                    .unwrap_or_else(|| "neutral".into())
                    .to_ascii_lowercase(),
                resource_id: value(p, "ResourceId")?.unwrap_or_default(),
                file_name,
                offset: num("Offset")?,
                size: num("Size")?,
            };
            push(&mut members, m, "bundle members")?;
        }
    }
    Ok(BundleManifest { identity, members })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_xml(member_attrs: &str) -> Vec<u8> {
        format!(
            r#"<Bundle xmlns="{ns}">
  <Identity Name="Example.Bundle" Publisher="CN=Example" Version="1.0.0.0"/>
  <Packages>
    <Package {member_attrs}/>
  </Packages>
</Bundle>"#,
            ns = ns::BUNDLE_2013
        )
        .into_bytes()
    }

    #[test]
    fn bundle_manifest_rejects_invalid_file_names_and_signed_numbers() {
        for bad_name in [
            "",
            "/app.msix",
            "\\app.msix",
            "../app.msix",
            "dir/../app.msix",
            "./app.msix",
            "dir//app.msix",
        ] {
            let xml = bundle_xml(&format!(
                r#"Type="application" Version="1.0.0.0" FileName="{bad_name}" Offset="64" Size="128""#
            ));
            assert_eq!(
                parse_bundle_manifest(&xml),
                Err(ManifestError::Value("Package@FileName")),
                "{bad_name:?}"
            );
        }

        let signed_offset = bundle_xml(
            r#"Type="application" Version="1.0.0.0" FileName="app.msix" Offset="+64" Size="128""#,
        );
        assert_eq!(
            parse_bundle_manifest(&signed_offset),
            Err(ManifestError::Attribute("Offset"))
        );

        let signed_size = bundle_xml(
            r#"Type="application" Version="1.0.0.0" FileName="app.msix" Offset="64" Size="+128""#,
        );
        assert_eq!(
            parse_bundle_manifest(&signed_size),
            Err(ManifestError::Attribute("Size"))
        );

        let valid = bundle_xml(
            r#"Type="application" Version="1.0.0.0" FileName="pkgs/app.msix" Offset="64" Size="128""#,
        );
        let parsed = parse_bundle_manifest(&valid).unwrap();
        assert_eq!(parsed.members.len(), 1);
        assert_eq!(parsed.members[0].file_name, "pkgs/app.msix");
        assert_eq!(parsed.members[0].offset, Some(64));
        assert_eq!(parsed.members[0].size, Some(128));
    }
}
