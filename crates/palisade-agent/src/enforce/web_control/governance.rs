//! Browser governance on the device (#184): recognising browser binaries
//! and their standard install folders, the browser inventory, and the
//! extension scan with profile sync and swap detection.
//!
//! Decisions come from `palisade_policy::web_control::browser`; this module
//! builds the facts they need and turns the results into actions and
//! events.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::web_control::browser::{
    BrowserBinary, BrowserDecision, BrowserFamily, BrowserInventoryItem, BrowserPolicy,
    ExtensionDecision, ExtensionPolicy, ExtensionSource, ExtensionVerdict, InstalledExtension,
};

/// The standard install folders, as normalised path prefixes with
/// `%VARIABLE%` placeholders the agent expands. A browser binary outside
/// all of them is a portable copy.
pub const STANDARD_INSTALL_ROOTS: &[&str] = &[
    r"%PROGRAMFILES%\",
    r"%PROGRAMFILES(X86)%\",
    // Per-user installs of browsers that install there by design.
    r"%LOCALAPPDATA%\Programs\",
];

/// Folders that never count as an install location, even under a root
/// above (for example a `Downloads` folder redirected under one).
pub const NEVER_INSTALL_FOLDERS: &[&str] = &[r"\Downloads\", r"\Temp\", r"\Desktop\"];

/// Whether `path` is under one of `roots` (already expanded) and not in a
/// never-install folder. Case-insensitive; `/` and `\` are the same.
#[must_use]
pub fn in_standard_location(path: &str, roots: &[String]) -> bool {
    let path = path.replace('/', "\\").to_lowercase();
    if NEVER_INSTALL_FOLDERS
        .iter()
        .any(|f| path.contains(&f.to_lowercase()))
    {
        return false;
    }
    roots.iter().any(|root| {
        let mut root = root.replace('/', "\\").to_lowercase();
        if !root.ends_with('\\') {
            root.push('\\');
        }
        path.starts_with(&root)
    })
}

/// Expands the `%VARIABLE%` placeholders of [`STANDARD_INSTALL_ROOTS`]
/// with `lookup`. Roots whose variable is unknown are left out.
#[must_use]
pub fn expand_roots(lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
    STANDARD_INSTALL_ROOTS
        .iter()
        .filter_map(|root| {
            let rest = root.strip_prefix('%')?;
            let (var, tail) = rest.split_once('%')?;
            let value = lookup(var)?;
            Some(format!("{}{tail}", value.trim_end_matches('\\')))
        })
        .collect()
}

/// What the agent does with a browser binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserAction {
    /// The policy decision.
    pub decision: BrowserDecision,
    /// Whether to stop the launch through the execution engine.
    pub block_execution: bool,
    /// Whether to report it (blocked, audited, or the legacy engine under
    /// `report`).
    pub report: bool,
}

/// Decides one browser launch.
#[must_use]
pub fn on_browser_launch(policy: &BrowserPolicy, binary: &BrowserBinary) -> BrowserAction {
    use palisade_policy::web_control::browser::{BrowserReason, LegacyEngine};
    let decision = policy.decide(binary);
    let legacy_report = decision.reason == BrowserReason::LegacyEngine
        && policy.legacy_engine != LegacyEngine::Allow;
    BrowserAction {
        decision,
        block_execution: !decision.allowed,
        report: !decision.would_allow || legacy_report,
    }
}

/// Builds the browser inventory reported to the server.
#[must_use]
pub fn inventory(
    policy: &BrowserPolicy,
    binaries: &[BrowserBinary],
    extensions: &[(String, InstalledExtension)],
) -> Vec<BrowserInventoryItem> {
    binaries
        .iter()
        .map(|b| {
            let exts: BTreeMap<String, Option<String>> = extensions
                .iter()
                .filter(|(path, e)| path == &b.path && e.family == b.family)
                .map(|(_, e)| (e.id.clone(), e.version.clone()))
                .collect();
            BrowserInventoryItem {
                family: b.family,
                product: b.product.clone(),
                version: b.version.clone(),
                publisher: b.publisher.clone(),
                path: b.path.clone(),
                standard_location: b.in_standard_location,
                approved: policy.decide(b).would_allow,
                extensions: exts,
            }
        })
        .collect()
}

/// One profile's extensions as last seen, to detect arrivals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileBaseline {
    /// The profile's identity: a stable ID from its preferences, so a
    /// swapped-in profile folder is noticed.
    pub profile_id: Option<String>,
    /// Extension IDs seen at the last scan.
    pub extensions: BTreeSet<String>,
}

/// What the scan found for one extension, and what to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionFinding {
    /// The extension, with its source set to how it arrived.
    pub extension: InstalledExtension,
    /// The decision.
    pub decision: ExtensionDecision,
    /// Whether to remove or disable it at the next browser start.
    pub remove: bool,
    /// The event type to raise, if any.
    pub event: Option<&'static str>,
}

/// Scans one profile at browser start. Extensions not in `baseline`
/// arrived since the last scan: through profile sync if the browser said
/// so (`synced`), through a profile swap if the profile's identity
/// changed, otherwise locally. Returns the findings and the new baseline.
#[must_use]
pub fn scan_profile(
    policy: &ExtensionPolicy,
    baseline: &ProfileBaseline,
    current_profile_id: Option<&str>,
    installed: &[InstalledExtension],
    synced: &BTreeSet<String>,
) -> (Vec<ExtensionFinding>, ProfileBaseline) {
    let swapped = baseline.profile_id.is_some()
        && current_profile_id.is_some()
        && baseline.profile_id.as_deref() != current_profile_id;
    let mut findings = Vec::with_capacity(installed.len());
    for ext in installed {
        let new = swapped || !baseline.extensions.contains(&ext.id);
        let mut ext = ext.clone();
        if new && ext.source == ExtensionSource::Local {
            ext.source = if swapped {
                ExtensionSource::ProfileSwap
            } else if synced.contains(&ext.id) {
                ExtensionSource::ProfileSync
            } else {
                ExtensionSource::Local
            };
        }
        let decision = policy.decide(&ext);
        let remove = matches!(
            decision.verdict,
            ExtensionVerdict::Blocked | ExtensionVerdict::Tampered
        );
        // Allowed extensions are reported once, when they first appear.
        let event = match decision.verdict {
            ExtensionVerdict::Allowed if !new => None,
            ExtensionVerdict::Allowed
                if policy.mode == palisade_policy::web_control::WebMode::Off =>
            {
                None
            }
            v => Some(v.event_type()),
        };
        findings.push(ExtensionFinding {
            extension: ext,
            decision,
            remove,
            event,
        });
    }
    let next = ProfileBaseline {
        profile_id: current_profile_id
            .map(str::to_owned)
            .or_else(|| baseline.profile_id.clone()),
        extensions: findings
            .iter()
            .filter(|f| !f.remove)
            .map(|f| f.extension.id.clone())
            .collect(),
    };
    (findings, next)
}

/// The family of a browser binary from its original file name, using the
/// administrator's approved list; `None` if it is not a listed browser.
#[must_use]
pub fn family_of(policy: &BrowserPolicy, original_filename: &str) -> Option<BrowserFamily> {
    policy
        .approved
        .iter()
        .find(|a| a.original_filename.eq_ignore_ascii_case(original_filename))
        .map(|a| a.family)
}

#[cfg(test)]
mod tests {
    use palisade_policy::web_control::WebMode;
    use palisade_policy::web_control::browser::{
        AllowedExtension, ApprovedBrowser, BrowserReason, ExtensionDefault, LegacyEngine,
    };

    use super::*;

    fn roots() -> Vec<String> {
        expand_roots(|v| match v {
            "PROGRAMFILES" => Some(r"C:\Program Files".into()),
            "PROGRAMFILES(X86)" => Some(r"C:\Program Files (x86)\".into()),
            "LOCALAPPDATA" => Some(r"C:\Users\ada\AppData\Local".into()),
            _ => None,
        })
    }

    fn policy() -> BrowserPolicy {
        BrowserPolicy {
            mode: WebMode::Enforce,
            approved: vec![ApprovedBrowser {
                family: BrowserFamily::Chromium,
                publisher: "Example Browser Co".into(),
                product: "Example Browser".into(),
                original_filename: "browser.exe".into(),
                min_version: Some("120".into()),
            }],
            block_portable: true,
            block_retired: true,
            legacy_engine: LegacyEngine::Report,
            extensions: ExtensionPolicy::default(),
        }
    }

    fn binary(path: &str) -> BrowserBinary {
        BrowserBinary {
            path: path.into(),
            original_filename: Some("browser.exe".into()),
            product: Some("Example Browser".into()),
            version: Some("130.0".into()),
            publisher: Some("Example Browser Co".into()),
            in_standard_location: in_standard_location(path, &roots()),
            family: family_of(&policy(), "browser.exe"),
        }
    }

    #[test]
    fn standard_locations() {
        let r = roots();
        assert_eq!(r.len(), 3);
        assert!(in_standard_location(
            r"C:\Program Files\Example\browser.exe",
            &r
        ));
        assert!(in_standard_location(
            r"c:/program files (x86)/Example/browser.exe",
            &r
        ));
        assert!(in_standard_location(
            r"C:\Users\ada\AppData\Local\Programs\Example\browser.exe",
            &r
        ));
        assert!(!in_standard_location(
            r"C:\Users\ada\Downloads\browser.exe",
            &r
        ));
        assert!(!in_standard_location(
            r"C:\Program Files\Downloads\browser.exe",
            &r
        ));
        assert!(!in_standard_location(r"C:\Program FilesX\browser.exe", &r));
        assert!(!in_standard_location(r"D:\Apps\browser.exe", &r));
    }

    /// Acceptance: a portable browser copied to Downloads is blocked from
    /// executing (even renamed: it is recognised by its original file name
    /// and publisher).
    #[test]
    fn portable_browser_in_downloads_is_blocked() {
        let installed =
            on_browser_launch(&policy(), &binary(r"C:\Program Files\Example\browser.exe"));
        assert!(!installed.block_execution);
        assert!(!installed.report);
        let portable = on_browser_launch(&policy(), &binary(r"C:\Users\ada\Downloads\renamed.exe"));
        assert!(portable.block_execution);
        assert!(portable.report);
        assert_eq!(portable.decision.reason, BrowserReason::Portable);
    }

    #[test]
    fn legacy_engine_is_reported() {
        let legacy = BrowserBinary {
            family: Some(BrowserFamily::Legacy),
            ..binary(r"C:\Program Files\Legacy\legacy.exe")
        };
        let a = on_browser_launch(&policy(), &legacy);
        assert!(!a.block_execution);
        assert!(a.report);
    }

    #[test]
    fn inventory_lists_versions_and_extensions() {
        let b = binary(r"C:\Program Files\Example\browser.exe");
        let e = InstalledExtension {
            family: Some(BrowserFamily::Chromium),
            id: "ext1".into(),
            version: Some("1.2".into()),
            ..InstalledExtension::default()
        };
        let inv = inventory(&policy(), std::slice::from_ref(&b), &[(b.path.clone(), e)]);
        assert_eq!(inv.len(), 1);
        assert_eq!(inv[0].version.as_deref(), Some("130.0"));
        assert!(inv[0].approved);
        assert_eq!(inv[0].extensions.get("ext1"), Some(&Some("1.2".into())));
        let json = serde_json::to_value(&inv[0]).unwrap();
        assert_eq!(json["family"], "chromium");
    }

    fn ext_policy() -> ExtensionPolicy {
        ExtensionPolicy {
            mode: WebMode::Enforce,
            default: ExtensionDefault::Deny,
            allow: vec![AllowedExtension {
                family: BrowserFamily::Chromium,
                id: "good".into(),
                min_version: None,
                publisher: None,
                manifest_sha256: Some("11".repeat(32)),
                content_sha256: None,
                force_install: false,
            }],
            block: Vec::new(),
            block_tampered: true,
        }
    }

    fn ext(id: &str, manifest: &str) -> InstalledExtension {
        InstalledExtension {
            family: Some(BrowserFamily::Chromium),
            id: id.into(),
            version: Some("1.0".into()),
            publisher: None,
            manifest_sha256: Some(manifest.into()),
            content_sha256: None,
            source: ExtensionSource::Local,
        }
    }

    /// Acceptance: an unapproved extension (here arriving by profile sync)
    /// and a tampered approved one are removed on next browser start, with
    /// events.
    #[test]
    fn unapproved_and_tampered_extensions_are_removed() {
        let baseline = ProfileBaseline {
            profile_id: Some("p1".into()),
            extensions: BTreeSet::from(["good".to_owned()]),
        };
        let synced = BTreeSet::from(["synced-bad".to_owned()]);
        let installed = [ext("good", &"11".repeat(32)), ext("synced-bad", "00")];
        let (findings, next) =
            scan_profile(&ext_policy(), &baseline, Some("p1"), &installed, &synced);
        assert!(!findings[0].remove);
        assert_eq!(findings[0].event, None);
        assert!(findings[1].remove);
        assert_eq!(findings[1].extension.source, ExtensionSource::ProfileSync);
        assert_eq!(findings[1].event, Some("browser.extension.blocked"));
        assert_eq!(next.extensions, BTreeSet::from(["good".to_owned()]));

        let tampered = [ext("good", &"22".repeat(32))];
        let (findings, _) = scan_profile(
            &ext_policy(),
            &baseline,
            Some("p1"),
            &tampered,
            &BTreeSet::new(),
        );
        assert!(findings[0].remove);
        assert_eq!(findings[0].event, Some("browser.extension.tampered"));
    }

    #[test]
    fn profile_swap_marks_everything_new() {
        let baseline = ProfileBaseline {
            profile_id: Some("p1".into()),
            extensions: BTreeSet::from(["good".to_owned(), "other".to_owned()]),
        };
        let installed = [ext("good", &"11".repeat(32)), ext("other", "00")];
        let (findings, next) = scan_profile(
            &ext_policy(),
            &baseline,
            Some("p2"),
            &installed,
            &BTreeSet::new(),
        );
        assert!(
            findings
                .iter()
                .all(|f| f.extension.source == ExtensionSource::ProfileSwap)
        );
        assert_eq!(findings[0].event, Some("browser.extension.allowed"));
        assert!(findings[1].remove);
        assert_eq!(next.profile_id.as_deref(), Some("p2"));
    }

    #[test]
    fn audit_mode_keeps_extensions() {
        let audit = ExtensionPolicy {
            mode: WebMode::Audit,
            ..ext_policy()
        };
        let (findings, _) = scan_profile(
            &audit,
            &ProfileBaseline::default(),
            None,
            &[ext("bad", "00")],
            &BTreeSet::new(),
        );
        assert!(!findings[0].remove);
        assert_eq!(findings[0].event, Some("browser.extension.audited"));
    }
}
