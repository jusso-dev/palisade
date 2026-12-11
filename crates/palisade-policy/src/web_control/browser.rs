//! Browser governance policy (#184): extension control, approved browsers
//! and minimum versions, portable and retired copies, and the legacy OS
//! browser engine.
//!
//! These are pure decisions over facts the agent collects (installed
//! extensions with their manifest and content hashes, running or launching
//! browser binaries with their version resources and signer). The agent
//! applies them through browser policy keys and the execution engine.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::WebMode;

/// The browser families Palisade manages. The OS-level identifiers of each
/// (policy key roots, install paths, file names) live in the agent's data
/// file, not here.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BrowserFamily {
    /// Browsers built on the open-source engine that uses `Manifest V3`
    /// extensions with `declarativeNetRequest`.
    Chromium,
    /// Browsers built on the Gecko engine (WebExtensions).
    Gecko,
    /// The legacy OS browser engine, kept for compatibility.
    Legacy,
}

/// What happens to an extension no entry allows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionDefault {
    /// Unlisted extensions are blocked.
    #[default]
    Deny,
    /// Unlisted extensions are allowed.
    Allow,
}

/// One allowed extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowedExtension {
    /// The browser family.
    pub family: BrowserFamily,
    /// The extension ID, as the browser reports it.
    pub id: String,
    /// The lowest allowed version, dotted numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// The publisher (store developer) name, if it must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The SHA-256 of the store package's `manifest.json`, lower-case hex.
    /// When set, an installed copy with another manifest is tampered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    /// The SHA-256 of the store package's content listing (see
    /// [`content_digest`]), lower-case hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    /// Install it by force (the browser's force-install list).
    #[serde(default)]
    pub force_install: bool,
}

/// Extension control.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionPolicy {
    /// Off, audit or enforce.
    #[serde(default)]
    pub mode: WebMode,
    /// Unlisted extensions.
    #[serde(default)]
    pub default: ExtensionDefault,
    /// The allowed extensions.
    #[serde(default)]
    pub allow: Vec<AllowedExtension>,
    /// Extension IDs that are always blocked, whatever `allow` says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block: Vec<String>,
    /// Block extensions whose files differ from the store package.
    #[serde(default = "yes")]
    pub block_tampered: bool,
}

const fn yes() -> bool {
    true
}

/// How the agent found an extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionSource {
    /// Installed in the profile on this device.
    #[default]
    Local,
    /// Arrived with profile sync.
    ProfileSync,
    /// Present in a profile folder that was swapped in or copied.
    ProfileSwap,
    /// Installed by browser policy.
    Policy,
}

/// An installed extension, as the agent found it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledExtension {
    /// The browser family.
    pub family: Option<BrowserFamily>,
    /// The extension ID.
    pub id: String,
    /// The version from its manifest.
    pub version: Option<String>,
    /// The publisher, if the store metadata gave one.
    pub publisher: Option<String>,
    /// The SHA-256 of `manifest.json` on disk.
    pub manifest_sha256: Option<String>,
    /// The content digest of its files on disk ([`content_digest`]).
    pub content_sha256: Option<String>,
    /// How it arrived.
    pub source: ExtensionSource,
}

/// What happens to an extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExtensionVerdict {
    /// It may run.
    Allowed,
    /// It would be blocked; audit mode lets it run.
    Audited,
    /// It is blocked (removed or disabled on next browser start).
    Blocked,
    /// Its files differ from the store package; it is blocked (or audited).
    Tampered,
}

impl ExtensionVerdict {
    /// The registered event type name.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::Allowed => "browser.extension.allowed",
            Self::Audited => "browser.extension.audited",
            Self::Blocked => "browser.extension.blocked",
            Self::Tampered => "browser.extension.tampered",
        }
    }
}

/// Why an extension got its verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExtensionReason {
    /// Extension control is off.
    Off,
    /// An `allow` entry matched.
    Listed,
    /// On the `block` list.
    BlockListed,
    /// No entry, and the default is deny.
    Unlisted,
    /// An entry matched the ID, but the version is below its minimum.
    VersionTooLow,
    /// An entry matched the ID, but the publisher differs.
    PublisherMismatch,
    /// The manifest or content hash differs from the store package's.
    HashMismatch,
    /// The entry pins hashes, but the agent could not compute them.
    HashUnknown,
    /// No entry, and the default is allow.
    DefaultAllow,
}

/// The decision for one extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtensionDecision {
    /// What happens.
    pub verdict: ExtensionVerdict,
    /// Why.
    pub reason: ExtensionReason,
}

impl ExtensionPolicy {
    /// Decides one installed extension.
    #[must_use]
    pub fn decide(&self, ext: &InstalledExtension) -> ExtensionDecision {
        let decision = |verdict, reason| ExtensionDecision { verdict, reason };
        if self.mode == WebMode::Off {
            return decision(ExtensionVerdict::Allowed, ExtensionReason::Off);
        }
        let blocked = |reason| {
            if self.mode == WebMode::Enforce {
                decision(ExtensionVerdict::Blocked, reason)
            } else {
                decision(ExtensionVerdict::Audited, reason)
            }
        };
        if self.block.iter().any(|b| b == &ext.id) {
            return blocked(ExtensionReason::BlockListed);
        }
        let entries: Vec<&AllowedExtension> = self
            .allow
            .iter()
            .filter(|a| a.id == ext.id && ext.family.is_none_or(|f| f == a.family))
            .collect();
        if entries.is_empty() {
            return match self.default {
                ExtensionDefault::Deny => blocked(ExtensionReason::Unlisted),
                ExtensionDefault::Allow => {
                    decision(ExtensionVerdict::Allowed, ExtensionReason::DefaultAllow)
                }
            };
        }
        // The first entry the extension satisfies allows it; otherwise the
        // most telling reason it did not.
        let mut failure = ExtensionReason::Unlisted;
        for entry in entries {
            if let Some(min) = &entry.min_version {
                let ok = ext
                    .version
                    .as_deref()
                    .is_some_and(|v| compare_versions(v, min).is_some_and(|o| o.is_ge()));
                if !ok {
                    failure = ExtensionReason::VersionTooLow;
                    continue;
                }
            }
            if let Some(publisher) = &entry.publisher
                && !ext
                    .publisher
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(publisher))
            {
                failure = ExtensionReason::PublisherMismatch;
                continue;
            }
            match hashes_match(entry, ext) {
                Some(true) => {}
                Some(false) => {
                    if !self.block_tampered {
                        return decision(ExtensionVerdict::Allowed, ExtensionReason::Listed);
                    }
                    let verdict = if self.mode == WebMode::Enforce {
                        ExtensionVerdict::Tampered
                    } else {
                        ExtensionVerdict::Audited
                    };
                    return decision(verdict, ExtensionReason::HashMismatch);
                }
                None => {
                    if self.block_tampered {
                        failure = ExtensionReason::HashUnknown;
                        continue;
                    }
                }
            }
            return decision(ExtensionVerdict::Allowed, ExtensionReason::Listed);
        }
        blocked(failure)
    }
}

/// `Some(true)` if every hash the entry pins matches, `Some(false)` if one
/// differs, `None` if one is pinned but unknown on disk.
fn hashes_match(entry: &AllowedExtension, ext: &InstalledExtension) -> Option<bool> {
    let pairs = [
        (&entry.manifest_sha256, &ext.manifest_sha256),
        (&entry.content_sha256, &ext.content_sha256),
    ];
    let mut unknown = false;
    for (want, have) in pairs {
        let Some(want) = want else { continue };
        match have {
            Some(have) if have.eq_ignore_ascii_case(want) => {}
            Some(_) => return Some(false),
            None => unknown = true,
        }
    }
    (!unknown).then_some(true)
}

/// The content digest of an extension's files: SHA-256 over the sorted
/// lines `<sha256 of file> <relative path with />\n`. Files the browser
/// adds after installation (its own signature metadata folder) are left
/// out by the caller. Paths compare case-sensitively, as on the store
/// package.
#[must_use]
pub fn content_digest<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8; 32])>) -> String {
    use sha2::{Digest as _, Sha256};
    let mut lines: Vec<String> = files
        .into_iter()
        .map(|(path, hash)| format!("{} {}\n", hex(hash), path.replace('\\', "/")))
        .collect();
    lines.sort();
    let mut hasher = Sha256::new();
    for line in &lines {
        hasher.update(line.as_bytes());
    }
    hex(&hasher.finalize().into())
}

fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Compares dotted numeric versions; missing parts count as 0. `None` if
/// either has a part that is not a number.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let parse = |v: &str| -> Option<Vec<u64>> {
        v.trim().split('.').map(|p| p.parse::<u64>().ok()).collect()
    };
    let (a, b) = (parse(a)?, parse(b)?);
    let len = a.len().max(b.len());
    for i in 0..len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
    }
    Some(std::cmp::Ordering::Equal)
}

/// One approved browser: publisher and product, with a minimum version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovedBrowser {
    /// The family.
    pub family: BrowserFamily,
    /// The signing publisher, as in the certificate subject's organisation.
    pub publisher: String,
    /// The product name from the version resource.
    pub product: String,
    /// The original file name from the version resource, such as
    /// `browser.exe`. Used to recognise renamed copies.
    pub original_filename: String,
    /// The lowest allowed version. Older copies are retired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
}

/// How the legacy OS browser engine is treated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LegacyEngine {
    /// Not watched.
    #[default]
    Allow,
    /// Its invocations are reported.
    Report,
    /// Its invocations are blocked and reported.
    Block,
}

/// Browser version governance.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserPolicy {
    /// Off, audit or enforce.
    #[serde(default)]
    pub mode: WebMode,
    /// The approved browsers. Empty means any publisher may supply one.
    #[serde(default)]
    pub approved: Vec<ApprovedBrowser>,
    /// Block approved browsers running outside their standard install
    /// folders (portable copies).
    #[serde(default = "yes")]
    pub block_portable: bool,
    /// Block browsers below their minimum version.
    #[serde(default = "yes")]
    pub block_retired: bool,
    /// The legacy OS browser engine.
    #[serde(default)]
    pub legacy_engine: LegacyEngine,
    /// Extension control.
    #[serde(default)]
    pub extensions: ExtensionPolicy,
}

/// A browser binary about to run, or found by the inventory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrowserBinary {
    /// The full path.
    pub path: String,
    /// The original file name from the version resource.
    pub original_filename: Option<String>,
    /// The product name from the version resource.
    pub product: Option<String>,
    /// The file version.
    pub version: Option<String>,
    /// The verified signing publisher.
    pub publisher: Option<String>,
    /// Whether the path is under one of the family's standard install
    /// folders (the agent decides from its data file).
    pub in_standard_location: bool,
    /// The family, if the agent recognised the binary.
    pub family: Option<BrowserFamily>,
}

/// Why a browser binary got its verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BrowserReason {
    /// Browser governance is off.
    Off,
    /// Not a browser this policy knows.
    NotABrowser,
    /// An approved browser in a standard location at or above its minimum.
    Approved,
    /// A recognised browser from no approved publisher and product.
    Unapproved,
    /// Below the approved minimum version.
    Retired,
    /// Outside the standard install folders.
    Portable,
    /// The legacy OS browser engine.
    LegacyEngine,
}

/// The decision for one browser binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserDecision {
    /// Whether it may run (in audit mode, always `true`).
    pub allowed: bool,
    /// What enforce mode would do.
    pub would_allow: bool,
    /// Why.
    pub reason: BrowserReason,
}

impl BrowserPolicy {
    /// The approved entry the binary claims to be, by original file name.
    fn claimed(&self, bin: &BrowserBinary) -> Option<&ApprovedBrowser> {
        let name = bin.original_filename.as_deref()?;
        self.approved
            .iter()
            .find(|a| a.original_filename.eq_ignore_ascii_case(name))
    }

    /// Decides one browser binary.
    #[must_use]
    pub fn decide(&self, bin: &BrowserBinary) -> BrowserDecision {
        let enforce = self.mode == WebMode::Enforce;
        let result = |would_allow: bool, reason| BrowserDecision {
            allowed: would_allow || !enforce,
            would_allow,
            reason,
        };
        if self.mode == WebMode::Off {
            return result(true, BrowserReason::Off);
        }
        if bin.family == Some(BrowserFamily::Legacy) {
            return match self.legacy_engine {
                LegacyEngine::Block => result(false, BrowserReason::LegacyEngine),
                LegacyEngine::Allow | LegacyEngine::Report => {
                    result(true, BrowserReason::LegacyEngine)
                }
            };
        }
        let Some(claimed) = self.claimed(bin) else {
            return if bin.family.is_some() && !self.approved.is_empty() {
                result(false, BrowserReason::Unapproved)
            } else {
                result(true, BrowserReason::NotABrowser)
            };
        };
        let genuine = bin
            .publisher
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(&claimed.publisher))
            && bin
                .product
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&claimed.product));
        if !genuine {
            return result(false, BrowserReason::Unapproved);
        }
        if self.block_retired
            && let Some(min) = &claimed.min_version
        {
            let ok = bin
                .version
                .as_deref()
                .and_then(|v| compare_versions(v, min))
                .is_some_and(std::cmp::Ordering::is_ge);
            if !ok {
                return result(false, BrowserReason::Retired);
            }
        }
        if self.block_portable && !bin.in_standard_location {
            return result(false, BrowserReason::Portable);
        }
        result(true, BrowserReason::Approved)
    }
}

/// One row of the browser inventory reported to the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserInventoryItem {
    /// The family.
    pub family: Option<BrowserFamily>,
    /// The product name.
    pub product: Option<String>,
    /// The version.
    pub version: Option<String>,
    /// The publisher.
    pub publisher: Option<String>,
    /// The path.
    pub path: String,
    /// Whether it is in a standard location.
    pub standard_location: bool,
    /// Whether policy approves it.
    pub approved: bool,
    /// The extensions installed for it, by ID, with their versions.
    pub extensions: BTreeMap<String, Option<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext_policy(mode: WebMode) -> ExtensionPolicy {
        ExtensionPolicy {
            mode,
            default: ExtensionDefault::Deny,
            allow: vec![AllowedExtension {
                family: BrowserFamily::Chromium,
                id: "abcdefghijklmnopabcdefghijklmnop".into(),
                min_version: Some("2.0".into()),
                publisher: Some("Example Pty Ltd".into()),
                manifest_sha256: Some("aa".repeat(32)),
                content_sha256: None,
                force_install: false,
            }],
            block: vec!["blockedblockedblockedblockedbloc".into()],
            block_tampered: true,
        }
    }

    fn installed() -> InstalledExtension {
        InstalledExtension {
            family: Some(BrowserFamily::Chromium),
            id: "abcdefghijklmnopabcdefghijklmnop".into(),
            version: Some("2.1.0".into()),
            publisher: Some("example pty ltd".into()),
            manifest_sha256: Some("AA".repeat(32)),
            content_sha256: None,
            source: ExtensionSource::Local,
        }
    }

    #[test]
    fn listed_extension_is_allowed() {
        let d = ext_policy(WebMode::Enforce).decide(&installed());
        assert_eq!(d.verdict, ExtensionVerdict::Allowed);
        assert_eq!(d.reason, ExtensionReason::Listed);
    }

    #[test]
    fn unapproved_extension_is_blocked_or_audited() {
        let other = InstalledExtension {
            id: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
            source: ExtensionSource::ProfileSync,
            ..installed()
        };
        let d = ext_policy(WebMode::Enforce).decide(&other);
        assert_eq!(d.verdict, ExtensionVerdict::Blocked);
        assert_eq!(d.reason, ExtensionReason::Unlisted);
        assert_eq!(d.verdict.event_type(), "browser.extension.blocked");
        let d = ext_policy(WebMode::Audit).decide(&other);
        assert_eq!(d.verdict, ExtensionVerdict::Audited);
        assert_eq!(
            ext_policy(WebMode::Off).decide(&other).verdict,
            ExtensionVerdict::Allowed
        );
    }

    #[test]
    fn tampered_extension_is_blocked() {
        let tampered = InstalledExtension {
            manifest_sha256: Some("bb".repeat(32)),
            ..installed()
        };
        let d = ext_policy(WebMode::Enforce).decide(&tampered);
        assert_eq!(d.verdict, ExtensionVerdict::Tampered);
        assert_eq!(d.verdict.event_type(), "browser.extension.tampered");
        let unknown = InstalledExtension {
            manifest_sha256: None,
            ..installed()
        };
        assert_eq!(
            ext_policy(WebMode::Enforce).decide(&unknown).reason,
            ExtensionReason::HashUnknown
        );
    }

    #[test]
    fn version_publisher_and_blocklist() {
        let old = InstalledExtension {
            version: Some("1.9".into()),
            ..installed()
        };
        assert_eq!(
            ext_policy(WebMode::Enforce).decide(&old).reason,
            ExtensionReason::VersionTooLow
        );
        let wrong = InstalledExtension {
            publisher: Some("Someone else".into()),
            ..installed()
        };
        assert_eq!(
            ext_policy(WebMode::Enforce).decide(&wrong).reason,
            ExtensionReason::PublisherMismatch
        );
        let listed = InstalledExtension {
            id: "blockedblockedblockedblockedbloc".into(),
            ..installed()
        };
        assert_eq!(
            ext_policy(WebMode::Enforce).decide(&listed).reason,
            ExtensionReason::BlockListed
        );
    }

    #[test]
    fn content_digest_is_order_independent() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let one = content_digest([("x/a.js", &a), ("manifest.json", &b)]);
        let two = content_digest([("manifest.json", &b), ("x\\a.js", &a)]);
        assert_eq!(one, two);
        assert_eq!(one.len(), 64);
        assert_ne!(one, content_digest([("x/a.js", &b), ("manifest.json", &a)]));
    }

    fn browser_policy() -> BrowserPolicy {
        BrowserPolicy {
            mode: WebMode::Enforce,
            approved: vec![ApprovedBrowser {
                family: BrowserFamily::Chromium,
                publisher: "Example Browser Co".into(),
                product: "Example Browser".into(),
                original_filename: "browser.exe".into(),
                min_version: Some("120.0".into()),
            }],
            block_portable: true,
            block_retired: true,
            legacy_engine: LegacyEngine::Block,
            extensions: ExtensionPolicy::default(),
        }
    }

    fn binary() -> BrowserBinary {
        BrowserBinary {
            path: r"C:\Program Files\Example\browser.exe".into(),
            original_filename: Some("BROWSER.EXE".into()),
            product: Some("Example Browser".into()),
            version: Some("121.0.1".into()),
            publisher: Some("Example Browser Co".into()),
            in_standard_location: true,
            family: Some(BrowserFamily::Chromium),
        }
    }

    #[test]
    fn approved_browser_runs() {
        let d = browser_policy().decide(&binary());
        assert!(d.allowed);
        assert_eq!(d.reason, BrowserReason::Approved);
    }

    #[test]
    fn portable_browser_in_downloads_is_blocked() {
        let portable = BrowserBinary {
            path: r"C:\Users\ada\Downloads\b.exe".into(),
            in_standard_location: false,
            ..binary()
        };
        let d = browser_policy().decide(&portable);
        assert!(!d.allowed);
        assert_eq!(d.reason, BrowserReason::Portable);
    }

    #[test]
    fn retired_and_unapproved_browsers_are_blocked() {
        let old = BrowserBinary {
            version: Some("119.9".into()),
            ..binary()
        };
        assert_eq!(browser_policy().decide(&old).reason, BrowserReason::Retired);
        let fake = BrowserBinary {
            publisher: Some("Not Them".into()),
            ..binary()
        };
        assert_eq!(
            browser_policy().decide(&fake).reason,
            BrowserReason::Unapproved
        );
        let other = BrowserBinary {
            original_filename: Some("other.exe".into()),
            family: Some(BrowserFamily::Gecko),
            ..binary()
        };
        assert_eq!(
            browser_policy().decide(&other).reason,
            BrowserReason::Unapproved
        );
        let legacy = BrowserBinary {
            family: Some(BrowserFamily::Legacy),
            ..binary()
        };
        assert!(!browser_policy().decide(&legacy).allowed);
        let audit = BrowserPolicy {
            mode: WebMode::Audit,
            ..browser_policy()
        };
        let d = audit.decide(&old);
        assert!(d.allowed && !d.would_allow);
    }

    #[test]
    fn versions_compare_numerically() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("10.0", "9.9"), Some(Greater));
        assert_eq!(compare_versions("1.0.0", "1"), Some(Equal));
        assert_eq!(compare_versions("1.a", "1"), None);
    }

    #[test]
    fn extension_defaults_events_and_lenient_tamper_handling() {
        let p: ExtensionPolicy = serde_json::from_str(r#"{"mode":"enforce"}"#).unwrap();
        assert!(p.block_tampered);
        assert_eq!(
            ExtensionVerdict::Allowed.event_type(),
            "browser.extension.allowed"
        );
        assert_eq!(
            ExtensionVerdict::Audited.event_type(),
            "browser.extension.audited"
        );
        let open = ExtensionPolicy {
            default: ExtensionDefault::Allow,
            ..ext_policy(WebMode::Enforce)
        };
        let other = InstalledExtension {
            id: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
            ..installed()
        };
        assert_eq!(open.decide(&other).reason, ExtensionReason::DefaultAllow);
        // With `block_tampered` off, a changed or unknown hash still runs.
        let lenient = ExtensionPolicy {
            block_tampered: false,
            ..ext_policy(WebMode::Enforce)
        };
        for hash in [Some("bb".repeat(32)), None] {
            let ext = InstalledExtension {
                manifest_sha256: hash,
                ..installed()
            };
            assert_eq!(lenient.decide(&ext).reason, ExtensionReason::Listed);
        }
        // In audit mode a tampered extension is only audited.
        let tampered = InstalledExtension {
            manifest_sha256: Some("bb".repeat(32)),
            ..installed()
        };
        let d = ext_policy(WebMode::Audit).decide(&tampered);
        assert_eq!(d.verdict, ExtensionVerdict::Audited);
        assert_eq!(d.reason, ExtensionReason::HashMismatch);
    }

    #[test]
    fn browser_off_legacy_report_and_unknown_binaries() {
        let p: BrowserPolicy = serde_json::from_str(r#"{"mode":"enforce"}"#).unwrap();
        assert!(p.block_portable && p.block_retired);
        let off = BrowserPolicy {
            mode: WebMode::Off,
            ..browser_policy()
        };
        assert_eq!(off.decide(&binary()).reason, BrowserReason::Off);
        let report = BrowserPolicy {
            legacy_engine: LegacyEngine::Report,
            ..browser_policy()
        };
        let legacy = BrowserBinary {
            family: Some(BrowserFamily::Legacy),
            ..binary()
        };
        let d = report.decide(&legacy);
        assert!(d.allowed);
        assert_eq!(d.reason, BrowserReason::LegacyEngine);
        let tool = BrowserBinary {
            original_filename: Some("tool.exe".into()),
            family: None,
            ..binary()
        };
        assert_eq!(
            browser_policy().decide(&tool).reason,
            BrowserReason::NotABrowser
        );
        // Without `block_retired`, an old copy in place still runs.
        let lenient = BrowserPolicy {
            block_retired: false,
            ..browser_policy()
        };
        let old = BrowserBinary {
            version: Some("1.0".into()),
            ..binary()
        };
        assert_eq!(lenient.decide(&old).reason, BrowserReason::Approved);
    }
}
