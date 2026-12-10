//! Test locations: the ML1 user profile and temporary folder targets, and
//! the ML2 all-locations targets built from a writable-path scan.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Default cap on ML2 directories per host.
pub const DEFAULT_ML2_CAP: usize = 500;

/// What kind of place a location is. Decides which ISM control its results
/// count towards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationClass {
    /// The user profile or one of its subfolders (ISM-1870).
    UserProfile,
    /// A temporary folder (ISM-1870).
    Temp,
    /// Another user-writable folder on a fixed volume (ISM-1871).
    OtherFixed,
    /// Removable media (ISM-1871).
    Removable,
    /// A network share named by the administrator (ISM-1871).
    NetworkShare,
    /// An alternate data stream on a writable file (ISM-1871).
    AlternateDataStream,
    /// A folder that is not user-writable but is allowed by policy, staged by
    /// an administrator (bypass check, informational).
    AllowedNonWritable,
    /// The harness's own working folder (script engine tests).
    HarnessWorkDir,
}

impl LocationClass {
    /// Whether results here count towards ISM-1870 (user profiles and
    /// temporary folders).
    #[must_use]
    pub const fn is_profile_or_temp(self) -> bool {
        matches!(self, Self::UserProfile | Self::Temp)
    }
}

/// One place the harness stages and runs artefacts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Location {
    /// Stable identifier, unique in a plan.
    pub id: String,
    /// Directory path (for an alternate data stream: the directory that
    /// holds the carrier file).
    pub path: String,
    /// Class.
    pub class: LocationClass,
}

/// The host's well-known folders, as resolved for the test user.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPaths {
    /// `%USERPROFILE%`.
    pub user_profile: Option<String>,
    /// `%TEMP%`.
    pub temp: Option<String>,
    /// `%TMP%`.
    pub tmp: Option<String>,
    /// `%WINDIR%`.
    pub windir: Option<String>,
    /// Browser download and cache folders.
    #[serde(default)]
    pub browser_dirs: Vec<String>,
    /// Mail client attachment cache folders.
    #[serde(default)]
    pub mail_dirs: Vec<String>,
}

/// Profile subfolders the ML1 test covers besides the profile root.
pub const PROFILE_SUBFOLDERS: [(&str, &str); 6] = [
    ("desktop", "Desktop"),
    ("documents", "Documents"),
    ("downloads", "Downloads"),
    ("appdata-local", r"AppData\Local"),
    ("appdata-roaming", r"AppData\Roaming"),
    ("appdata-locallow", r"AppData\LocalLow"),
];

/// A directory from the writable-path scan (#212), with its risk score.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritableDir {
    /// Directory path.
    pub path: String,
    /// Risk score; higher is sampled first.
    #[serde(default)]
    pub risk: u32,
    /// Whether the directory is on removable media.
    #[serde(default)]
    pub removable: bool,
}

/// Inputs for the ML2 all-locations target list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ml2Inputs {
    /// Writable directories from the scan.
    #[serde(default)]
    pub writable_dirs: Vec<WritableDir>,
    /// Administrator-specified UNC shares (optional).
    #[serde(default)]
    pub network_shares: Vec<String>,
    /// Cap on directories (default 500).
    #[serde(default = "default_cap")]
    pub cap: usize,
}

impl Default for Ml2Inputs {
    fn default() -> Self {
        Self {
            writable_dirs: Vec::new(),
            network_shares: Vec::new(),
            cap: DEFAULT_ML2_CAP,
        }
    }
}

const fn default_cap() -> usize {
    DEFAULT_ML2_CAP
}

/// Normalises a Windows path for comparison: backslashes, no trailing
/// separator, lowercase ASCII.
#[must_use]
pub fn normalise(path: &str) -> String {
    let p = path.trim().replace('/', "\\");
    let trimmed = p.trim_end_matches('\\');
    // Keep a drive root as `c:\`.
    let base = if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else {
        trimmed.to_owned()
    };
    base.to_ascii_lowercase()
}

/// Whether `path` is `root` or inside it (both normalised).
fn is_within(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('\\'))
        || (root.ends_with('\\') && path.starts_with(root))
}

/// The parent of a normalised path, or `None` at a root.
fn parent(path: &str) -> Option<&str> {
    let idx = path.rfind('\\')?;
    let p = &path[..idx];
    (!p.is_empty() && !p.ends_with(':')).then_some(p)
}

fn join(dir: &str, child: &str) -> String {
    format!("{}\\{child}", dir.trim_end_matches(['\\', '/']))
}

fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Classifies a directory against the host's profile and temporary folders.
#[must_use]
pub fn classify(path: &str, host: &HostPaths) -> LocationClass {
    let n = normalise(path);
    let temps = [host.temp.as_deref(), host.tmp.as_deref()]
        .into_iter()
        .flatten()
        .map(normalise)
        .chain(host.windir.as_deref().map(|w| normalise(&join(w, "Temp"))));
    for t in temps {
        if is_within(&n, &t) {
            return LocationClass::Temp;
        }
    }
    if let Some(profile) = host.user_profile.as_deref() {
        let profile = normalise(profile);
        if is_within(&n, &profile) {
            return LocationClass::UserProfile;
        }
        // Other users' profiles share the parent (for example `c:\users`).
        if let Some(users) = parent(&profile)
            && is_within(&n, users)
        {
            return LocationClass::UserProfile;
        }
    }
    LocationClass::OtherFixed
}

/// The ML1 targets: the profile and its representative subfolders, the
/// temporary folders, and browser and mail folders. Deduplicated by
/// normalised path, in a fixed order.
#[must_use]
pub fn ml1_locations(host: &HostPaths) -> Vec<Location> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |id: String, path: String, class: LocationClass| {
        if seen.insert(normalise(&path)) {
            out.push(Location { id, path, class });
        }
    };
    if let Some(profile) = host.user_profile.as_deref() {
        push(
            "ml1/userprofile".into(),
            profile.to_owned(),
            LocationClass::UserProfile,
        );
        for (id, sub) in PROFILE_SUBFOLDERS {
            push(
                format!("ml1/userprofile-{id}"),
                join(profile, sub),
                LocationClass::UserProfile,
            );
        }
    }
    if let Some(t) = host.temp.as_deref() {
        push("ml1/temp".into(), t.to_owned(), LocationClass::Temp);
    }
    if let Some(t) = host.tmp.as_deref() {
        push("ml1/tmp".into(), t.to_owned(), LocationClass::Temp);
    }
    if let Some(w) = host.windir.as_deref() {
        push(
            "ml1/windir-temp".into(),
            join(w, "Temp"),
            LocationClass::Temp,
        );
    }
    for (i, d) in host.browser_dirs.iter().enumerate() {
        push(format!("ml1/browser-{i}"), d.clone(), classify(d, host));
    }
    for (i, d) in host.mail_dirs.iter().enumerate() {
        push(format!("ml1/mail-{i}"), d.clone(), classify(d, host));
    }
    out
}

/// The ML2 targets: writable directories outside the profile and temporary
/// folders, deduplicated by parent (the highest-risk child is kept), capped
/// by risk then path, then removable media, network shares and one alternate
/// data stream carrier.
#[must_use]
pub fn ml2_locations(host: &HostPaths, inputs: &Ml2Inputs) -> Vec<Location> {
    // Deduplicate by parent: keep the highest-risk directory per parent.
    let mut by_parent: BTreeMap<String, &WritableDir> = BTreeMap::new();
    for d in &inputs.writable_dirs {
        if classify(&d.path, host).is_profile_or_temp() {
            continue;
        }
        let n = normalise(&d.path);
        let key = parent(&n).map_or_else(|| n.clone(), str::to_owned);
        by_parent
            .entry(key)
            .and_modify(|cur| {
                if (d.risk, std::cmp::Reverse(normalise(&d.path)))
                    > (cur.risk, std::cmp::Reverse(normalise(&cur.path)))
                {
                    *cur = d;
                }
            })
            .or_insert(d);
    }
    let mut picked: Vec<&WritableDir> = by_parent.into_values().collect();
    picked.sort_by(|a, b| {
        b.risk
            .cmp(&a.risk)
            .then_with(|| normalise(&a.path).cmp(&normalise(&b.path)))
    });
    picked.truncate(inputs.cap);
    // Present the sample in path order so reports are stable.
    picked.sort_by_key(|d| normalise(&d.path));

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for d in picked {
        if !seen.insert(normalise(&d.path)) {
            continue;
        }
        let class = if d.removable {
            LocationClass::Removable
        } else {
            LocationClass::OtherFixed
        };
        let prefix = if d.removable {
            "ml2/removable"
        } else {
            "ml2/dir"
        };
        out.push(Location {
            id: format!("{prefix}-{}", slug(&d.path)),
            path: d.path.clone(),
            class,
        });
    }
    for share in &inputs.network_shares {
        if seen.insert(normalise(share)) {
            out.push(Location {
                id: format!("ml2/share-{}", slug(share)),
                path: share.clone(),
                class: LocationClass::NetworkShare,
            });
        }
    }
    if let Some(carrier) = out
        .iter()
        .find(|l| l.class == LocationClass::OtherFixed)
        .map(|l| l.path.clone())
        .or_else(|| host.temp.clone())
    {
        out.push(Location {
            id: "ml2/ads".into(),
            path: carrier,
            class: LocationClass::AlternateDataStream,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostPaths {
        HostPaths {
            user_profile: Some(r"C:\Users\std".into()),
            temp: Some(r"C:\Users\std\AppData\Local\Temp".into()),
            tmp: Some(r"C:\Users\std\AppData\Local\Temp\".into()),
            windir: Some(r"C:\Windows".into()),
            browser_dirs: vec![r"C:\Users\std\Downloads".into(), r"C:\BrowserCache".into()],
            mail_dirs: vec![r"C:\Users\std\AppData\Local\Mail\Attachments".into()],
        }
    }

    #[test]
    fn normalise_and_containment() {
        assert_eq!(normalise(r"C:/Users/Std/"), r"c:\users\std");
        assert_eq!(normalise("C:"), r"c:\");
        assert!(is_within(r"c:\users\std\x", r"c:\users\std"));
        assert!(!is_within(r"c:\users\stdx", r"c:\users\std"));
        assert!(is_within(r"c:\x", r"c:\"));
        assert_eq!(parent(r"c:\a\b"), Some(r"c:\a"));
        assert_eq!(parent(r"c:\a"), None);
        assert_eq!(slug(r"\\Server\Share Name\"), "server-share-name");
    }

    #[test]
    fn classify_profile_temp_and_other() {
        let h = host();
        assert_eq!(
            classify(r"C:\Users\std\Desktop", &h),
            LocationClass::UserProfile
        );
        assert_eq!(
            classify(r"C:\Users\other\Downloads", &h),
            LocationClass::UserProfile
        );
        assert_eq!(
            classify(r"c:\users\STD\appdata\local\temp\x", &h),
            LocationClass::Temp
        );
        assert_eq!(classify(r"C:\Windows\Temp", &h), LocationClass::Temp);
        assert_eq!(classify(r"C:\Windows\Tasks", &h), LocationClass::OtherFixed);
        assert_eq!(classify(r"D:\Data", &h), LocationClass::OtherFixed);
    }

    #[test]
    fn ml1_targets_cover_profile_subfolders_and_temps_without_duplicates() {
        let locs = ml1_locations(&host());
        let ids: Vec<_> = locs.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "ml1/userprofile",
                "ml1/userprofile-desktop",
                "ml1/userprofile-documents",
                "ml1/userprofile-downloads",
                "ml1/userprofile-appdata-local",
                "ml1/userprofile-appdata-roaming",
                "ml1/userprofile-appdata-locallow",
                "ml1/temp",
                // %TMP% equals %TEMP% and is dropped; the Downloads browser
                // folder duplicates the profile subfolder.
                "ml1/windir-temp",
                "ml1/browser-1",
                "ml1/mail-0",
            ]
        );
        assert_eq!(locs[9].class, LocationClass::OtherFixed);
        assert_eq!(locs[10].class, LocationClass::UserProfile);
        assert!(ml1_locations(&HostPaths::default()).is_empty());
    }

    #[test]
    fn ml2_dedupes_by_parent_caps_by_risk_and_adds_extended_targets() {
        let wd = |p: &str, risk| WritableDir {
            path: p.into(),
            risk,
            removable: false,
        };
        let inputs = Ml2Inputs {
            writable_dirs: vec![
                wd(r"C:\ProgramData\A\x", 10),
                wd(r"C:\ProgramData\A\y", 50),
                wd(r"C:\Windows\Tasks", 90),
                wd(r"C:\Users\std\Desktop", 99), // profile: ML1 only
                wd(r"C:\Windows\Temp\z", 99),    // temp: ML1 only
                wd(r"D:\Low", 1),
                WritableDir {
                    path: r"E:\".into(),
                    risk: 5,
                    removable: true,
                },
            ],
            network_shares: vec![r"\\files\drop".into()],
            cap: 3,
        };
        let locs = ml2_locations(&host(), &inputs);
        let got: Vec<_> = locs.iter().map(|l| (l.path.as_str(), l.class)).collect();
        assert_eq!(
            got,
            [
                (r"C:\ProgramData\A\y", LocationClass::OtherFixed),
                (r"C:\Windows\Tasks", LocationClass::OtherFixed),
                (r"E:\", LocationClass::Removable),
                (r"\\files\drop", LocationClass::NetworkShare),
                (r"C:\ProgramData\A\y", LocationClass::AlternateDataStream),
            ]
        );
        // Deterministic.
        assert_eq!(locs, ml2_locations(&host(), &inputs));
    }

    #[test]
    fn ml2_ads_falls_back_to_temp() {
        let locs = ml2_locations(&host(), &Ml2Inputs::default());
        assert_eq!(locs.len(), 1);
        assert_eq!(locs[0].class, LocationClass::AlternateDataStream);
        assert_eq!(locs[0].path, r"C:\Users\std\AppData\Local\Temp");
        assert!(ml2_locations(&HostPaths::default(), &Ml2Inputs::default()).is_empty());
    }
}
