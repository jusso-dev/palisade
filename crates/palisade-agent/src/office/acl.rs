//! Trusted Location write-permission check (#101, ISM-1487).
//!
//! Only privileged users responsible for checking macros may write to a
//! Trusted Location. For each location this walks the folder and its
//! ancestors with the same descriptor evaluator and cache as the writable
//! path scanner (#54, #5, #17). A folder that an unprivileged user can write
//! is flagged, and so is one where an ancestor folder is writable, because
//! that user could replace the folder. When `AllowSubfolders` is set, writable
//! subfolders are flagged too.

#![forbid(unsafe_code)]

use palisade_fileid::fsctx::acl::{EvaluationOptions, ObjectKind, Principal, WriteRights};
use palisade_fileid::fsctx::writable::{
    AncestorRead, AssessOptions, DirectorySource, EnumerateOptions, WritabilityCache,
    assess_ancestors, enumerate_user_writable_dirs,
};
use serde::{Deserialize, Serialize};

use super::inventory::TrustedLocation;

/// How far the subfolder scan of one location goes.
pub const SUBFOLDER_SCAN_BOUNDS: EnumerateOptions = EnumerateOptions {
    max_depth: 8,
    max_dirs: 2_000,
    prune_writable: true,
};

/// Write exposure of one Trusted Location.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationWritability {
    /// Only administrators can write the folder, its ancestors and subfolders.
    AdminOnly,
    /// Unprivileged users can write the folder or an ancestor.
    UserWritable,
    /// Unprivileged users can write a trusted subfolder.
    SubfolderUserWritable,
    /// The folder could not be resolved or read, or it or an ancestor is a
    /// junction, link or mount point whose destination was not assessed;
    /// treated as writable (fail closed).
    Unknown,
}

impl LocationWritability {
    /// Whether this location fails ISM-1487.
    #[must_use]
    pub const fn fails_ism_1487(self) -> bool {
        !matches!(self, Self::AdminOnly)
    }
}

/// The result for one Trusted Location.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedLocationFinding {
    /// The location.
    pub location: TrustedLocation,
    /// The expanded folder path checked, if expansion succeeded.
    pub resolved_path: Option<String>,
    /// The write exposure.
    pub writability: LocationWritability,
    /// The writable path: the folder, an ancestor or a subfolder.
    pub writable_path: Option<String>,
    /// Non-administrator principals (SID strings) with write rights.
    pub principals: Vec<String>,
    /// Names of the write rights held.
    pub rights: Vec<String>,
}

/// Checks Trusted Locations against a directory source.
pub struct TrustedLocationAclCheck<'a, S: DirectorySource> {
    source: &'a mut S,
    options: EvaluationOptions,
    cache: WritabilityCache,
}

impl<'a, S: DirectorySource> TrustedLocationAclCheck<'a, S> {
    /// A check reading `source`, treating `options.admins` as privileged.
    pub fn new(source: &'a mut S, options: EvaluationOptions) -> Self {
        Self {
            source,
            options,
            cache: WritabilityCache::new(palisade_fileid::fsctx::writable::DEFAULT_CACHE_ENTRIES),
        }
    }

    /// Checks one location. `expand` expands `%VAR%` in the configured path
    /// for the location's user; `None` means it cannot be resolved.
    ///
    /// # Errors
    /// Returns the source's fatal error.
    pub fn check(
        &mut self,
        location: &TrustedLocation,
        expand: &dyn Fn(&str) -> Option<String>,
    ) -> Result<TrustedLocationFinding, S::Error> {
        let Some(resolved) = expand(&location.path).and_then(|p| normalise_dir(&p)) else {
            return Ok(TrustedLocationFinding {
                location: location.clone(),
                resolved_path: None,
                writability: LocationWritability::Unknown,
                writable_path: None,
                principals: Vec::new(),
                rights: Vec::new(),
            });
        };
        let target = self.source.descriptor(&resolved)?;
        let mut ancestors = Vec::new();
        for dir in ancestor_dirs(&resolved) {
            let descriptor = self.source.descriptor(&dir)?;
            ancestors.push(AncestorRead {
                path: dir,
                descriptor,
            });
        }
        let target_missing = target.is_none();
        let w = assess_ancestors(
            target.as_ref(),
            ObjectKind::Directory,
            ancestors,
            &self.options,
            AssessOptions::default(),
            &mut self.cache,
        );
        let principals =
            |list: &[Principal]| -> Vec<String> { list.iter().map(ToString::to_string).collect() };
        if w.path_user_writable() {
            let writable_path = if w.file_user_writable {
                Some(resolved.clone())
            } else {
                w.first_user_writable_ancestor.clone()
            };
            let rights = std::iter::once(&w.target)
                .chain(&w.ancestors)
                .fold(WriteRights::NONE, |acc, o| acc.union(o.rights));
            return Ok(TrustedLocationFinding {
                location: location.clone(),
                resolved_path: Some(resolved),
                writability: if target_missing {
                    LocationWritability::Unknown
                } else {
                    LocationWritability::UserWritable
                },
                writable_path,
                principals: principals(&w.principals_with_write),
                rights: rights.names().into_iter().map(str::to_owned).collect(),
            });
        }
        // A descriptor read through a junction or link describes the link,
        // not its destination, and the lexical ancestors are not the
        // destination's ancestors. Without assessing the destination, the
        // folder cannot be called administrator-only.
        let mut reparse = None;
        for dir in std::iter::once(resolved.clone()).chain(ancestor_dirs(&resolved)) {
            if self.source.is_reparse_point(&dir)? != Some(false) {
                reparse = Some(dir);
                break;
            }
        }
        if let Some(dir) = reparse {
            return Ok(TrustedLocationFinding {
                location: location.clone(),
                resolved_path: Some(resolved),
                writability: LocationWritability::Unknown,
                writable_path: Some(dir),
                principals: Vec::new(),
                rights: Vec::new(),
            });
        }
        if location.allow_subfolders {
            let found = enumerate_user_writable_dirs(
                std::slice::from_ref(&resolved),
                self.source,
                &self.options,
                &SUBFOLDER_SCAN_BOUNDS,
                &mut self.cache,
            )?;
            if let Some(dir) = found.dirs.first() {
                return Ok(TrustedLocationFinding {
                    location: location.clone(),
                    resolved_path: Some(resolved),
                    writability: LocationWritability::SubfolderUserWritable,
                    writable_path: Some(dir.path.clone()),
                    principals: Vec::new(),
                    rights: dir.rights.names().into_iter().map(str::to_owned).collect(),
                });
            }
            if found.truncated || !found.incomplete.is_empty() {
                return Ok(TrustedLocationFinding {
                    location: location.clone(),
                    resolved_path: Some(resolved),
                    writability: LocationWritability::Unknown,
                    writable_path: None,
                    principals: Vec::new(),
                    rights: Vec::new(),
                });
            }
        }
        Ok(TrustedLocationFinding {
            location: location.clone(),
            resolved_path: Some(resolved),
            writability: LocationWritability::AdminOnly,
            writable_path: None,
            principals: Vec::new(),
            rights: Vec::new(),
        })
    }

    /// Checks every location.
    ///
    /// # Errors
    /// Returns the source's fatal error.
    pub fn check_all(
        &mut self,
        locations: &[TrustedLocation],
        expand: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Vec<TrustedLocationFinding>, S::Error> {
        locations.iter().map(|l| self.check(l, expand)).collect()
    }
}

/// Trims a single trailing `\` and rejects relative, drive-relative (`C:dir`,
/// `C:`), forward-slash, dot-segment (`.`/`..`), empty-segment (`\\`), or
/// device paths (`\\?\`, `\\.\`, `\\?/`, `\\./`, `\??\`).
fn normalise_dir(path: &str) -> Option<String> {
    let p = path.trim();
    if p.is_empty() || p.contains('%') || p.contains('\0') || p.contains('/') {
        return None;
    }
    if p.starts_with(r"\\?\") || p.starts_with(r"\\.\") || p.starts_with(r"\??\") {
        return None;
    }
    let b = p.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let unc = p.starts_with(r"\\");
    if !drive && !unc {
        return None;
    }
    if drive {
        let rest = &p[3..];
        if rest.is_empty() {
            return Some(p.to_owned());
        }
        let body = rest.strip_suffix('\\').unwrap_or(rest);
        if body.is_empty()
            || body
                .split('\\')
                .any(|seg| seg.is_empty() || matches!(seg, "." | ".."))
        {
            return None;
        }
        return Some(format!("{}{body}", &p[..3]));
    }
    let after_unc = &p[2..];
    let body = after_unc.strip_suffix('\\').unwrap_or(after_unc);
    let parts: Vec<&str> = body.split('\\').collect();
    if parts.len() < 2
        || matches!(parts[0], "?" | ".")
        || parts
            .iter()
            .any(|seg| seg.is_empty() || matches!(*seg, "." | ".."))
    {
        return None;
    }
    Some(format!(r"\\{body}"))
}

/// Parent folders of `path`, nearest first, down to the drive root or share.
fn ancestor_dirs(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let is_unc = path.starts_with(r"\\");
    // A UNC path's first two components (server and share) form its root.
    let min_parts = if is_unc { 4 } else { 1 };
    let parts: Vec<&str> = path.split('\\').collect();
    let mut n = parts.len();
    while n > min_parts {
        n -= 1;
        let joined = parts[..n].join("\\");
        if !is_unc && n == 1 {
            out.push(format!("{joined}\\"));
        } else {
            out.push(joined);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use palisade_fileid::fsctx::acl::{Ace, SecurityDescriptor, mask};
    use palisade_fileid::fsctx::sid::well_known;
    use palisade_fileid::fsctx::writable::{Listing, ReadDescriptor};
    use palisade_policy::scripts::office_macro::OfficeApp;

    use super::*;
    use crate::office::inventory::TrustedLocationScope;

    pub(crate) fn locked() -> SecurityDescriptor {
        SecurityDescriptor::new(
            Some(well_known::ADMINISTRATORS),
            Some(vec![
                Ace::allow(well_known::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
                Ace::allow(well_known::LOCAL_SYSTEM, mask::FILE_ALL_ACCESS),
                Ace::allow(well_known::USERS, 0x0012_00A9),
            ]),
        )
    }

    pub(crate) fn user_writable() -> SecurityDescriptor {
        SecurityDescriptor::new(
            Some(well_known::ADMINISTRATORS),
            Some(vec![
                Ace::allow(well_known::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
                // Modify.
                Ace::allow(well_known::AUTHENTICATED_USERS, 0x0013_01BF),
            ]),
        )
    }

    /// A fixed directory tree: path → descriptor (`None` is unreadable),
    /// plus the paths that are reparse points and those whose reparse state
    /// cannot be read.
    #[derive(Default)]
    pub(crate) struct FixtureTree(
        pub BTreeMap<String, Option<SecurityDescriptor>>,
        pub BTreeMap<String, Option<bool>>,
    );

    impl FixtureTree {
        pub(crate) fn with(mut self, path: &str, sd: Option<SecurityDescriptor>) -> Self {
            self.0.insert(path.to_owned(), sd);
            self
        }

        /// Marks `path` as a reparse point (`Some(true)`) or as one whose
        /// reparse state cannot be read (`None`).
        pub(crate) fn reparse(mut self, path: &str, state: Option<bool>) -> Self {
            self.1.insert(path.to_owned(), state);
            self
        }
    }

    impl DirectorySource for FixtureTree {
        type Error = ();
        fn is_reparse_point(&mut self, path: &str) -> Result<Option<bool>, ()> {
            Ok(self.1.get(path).copied().unwrap_or(Some(false)))
        }
        fn descriptor(&mut self, path: &str) -> Result<Option<ReadDescriptor>, ()> {
            Ok(self
                .0
                .get(path)
                .and_then(|sd| sd.as_ref())
                .and_then(|sd| ReadDescriptor::parse(&sd.to_self_relative()?)))
        }
        fn subdirectories(&mut self, path: &str) -> Result<Listing, ()> {
            let prefix = format!("{}\\", path.trim_end_matches('\\'));
            let dirs = self
                .0
                .keys()
                .filter(|p| {
                    p.strip_prefix(&prefix)
                        .is_some_and(|r| !r.is_empty() && !r.contains('\\'))
                })
                .cloned()
                .collect();
            Ok(Listing {
                dirs,
                complete: true,
            })
        }
    }

    pub(crate) fn base_tree() -> FixtureTree {
        FixtureTree::default()
            .with(r"C:\", Some(locked()))
            .with(r"C:\Templates", Some(locked()))
            .with(r"C:\Templates\Finance", Some(locked()))
            .with(r"C:\Users", Some(locked()))
            .with(r"C:\Users\alice", Some(user_writable()))
            .with(r"C:\Users\alice\Templates", Some(locked()))
            .with(r"C:\Shared", Some(user_writable()))
            .with(r"C:\Locked", Some(locked()))
            .with(r"C:\Locked\drop", Some(user_writable()))
    }

    pub(crate) fn location(path: &str, subfolders: bool) -> TrustedLocation {
        TrustedLocation {
            app: OfficeApp::WordProcessor,
            scope: TrustedLocationScope::User,
            key: "Location0".to_owned(),
            path: path.to_owned(),
            allow_subfolders: subfolders,
            network: path.starts_with(r"\\"),
        }
    }

    pub(crate) fn expand(p: &str) -> Option<String> {
        Some(p.replace("%APPDATA%", r"C:\Users\alice\AppData\Roaming"))
    }

    #[test]
    fn admin_only_location_passes() {
        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let f = check
            .check(&location(r"C:\Templates\", true), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::AdminOnly);
        assert_eq!(f.resolved_path.as_deref(), Some(r"C:\Templates"));
        assert!(!f.writability.fails_ism_1487());
    }

    #[test]
    fn user_writable_folder_is_flagged() {
        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let f = check
            .check(&location(r"C:\Shared", false), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::UserWritable);
        assert_eq!(f.writable_path.as_deref(), Some(r"C:\Shared"));
        assert!(f.principals.iter().any(|p| p == "S-1-5-11"));
        assert!(!f.rights.is_empty());
        assert!(f.writability.fails_ism_1487());
    }

    #[test]
    fn writable_ancestor_is_flagged() {
        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let f = check
            .check(&location(r"C:\Users\alice\Templates", false), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::UserWritable);
        assert_eq!(f.writable_path.as_deref(), Some(r"C:\Users\alice"));
    }

    #[test]
    fn writable_subfolder_counts_only_when_subfolders_are_trusted() {
        let mut tree = base_tree();
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let f = check.check(&location(r"C:\Locked", true), &expand).unwrap();
        assert_eq!(f.writability, LocationWritability::SubfolderUserWritable);
        assert_eq!(f.writable_path.as_deref(), Some(r"C:\Locked\drop"));
        let f = check
            .check(&location(r"C:\Locked", false), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::AdminOnly);
    }

    #[test]
    fn unresolvable_or_unreadable_locations_fail_closed() {
        let mut tree = base_tree().with(r"C:\Gone", None);
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let unresolved = check
            .check(&location(r"%UNKNOWN%\x", false), &|_| None)
            .unwrap();
        assert_eq!(unresolved.writability, LocationWritability::Unknown);
        let leftover = check
            .check(&location(r"%OTHER%\x", false), &expand)
            .unwrap();
        assert_eq!(leftover.writability, LocationWritability::Unknown);
        let unreadable = check.check(&location(r"C:\Gone", false), &expand).unwrap();
        assert_eq!(unreadable.writability, LocationWritability::Unknown);
        assert!(unreadable.writability.fails_ism_1487());
        let relative = check
            .check(&location(r"Templates", false), &expand)
            .unwrap();
        assert_eq!(relative.writability, LocationWritability::Unknown);
    }

    #[test]
    fn extra_admin_sids_are_respected() {
        let mut tree = base_tree();
        let options = EvaluationOptions {
            admins: palisade_fileid::fsctx::acl::AdminSids::default()
                .with(well_known::AUTHENTICATED_USERS),
            ..EvaluationOptions::default()
        };
        let mut check = TrustedLocationAclCheck::new(&mut tree, options);
        let f = check
            .check(&location(r"C:\Shared", false), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::AdminOnly);
    }

    /// An administrator-owned junction is not `AdminOnly`: its descriptor
    /// describes the link, not the (possibly user-writable) destination.
    #[test]
    fn junction_target_or_ancestor_is_unknown_not_admin_only() {
        let mut tree = base_tree()
            .with(r"C:\Junction", Some(locked()))
            .reparse(r"C:\Junction", Some(true))
            .with(r"C:\Linked", Some(locked()))
            .with(r"C:\Linked\Templates", Some(locked()))
            .reparse(r"C:\Linked", Some(true))
            .with(r"C:\Opaque", Some(locked()))
            .reparse(r"C:\Opaque", None);
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        for (path, at) in [
            (r"C:\Junction", r"C:\Junction"),
            (r"C:\Linked\Templates", r"C:\Linked"),
            (r"C:\Opaque", r"C:\Opaque"),
        ] {
            for subfolders in [false, true] {
                let f = check.check(&location(path, subfolders), &expand).unwrap();
                assert_eq!(f.writability, LocationWritability::Unknown, "{path}");
                assert_eq!(f.writable_path.as_deref(), Some(at), "{path}");
                assert!(f.writability.fails_ism_1487());
            }
        }
        // A plain folder beside them is still administrator-only.
        let f = check
            .check(&location(r"C:\Templates", false), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::AdminOnly);
    }

    /// A source that cannot report reparse points fails closed.
    #[test]
    fn sources_without_reparse_support_fail_closed() {
        struct NoReparse(FixtureTree);
        impl DirectorySource for NoReparse {
            type Error = ();
            fn descriptor(&mut self, path: &str) -> Result<Option<ReadDescriptor>, ()> {
                self.0.descriptor(path)
            }
            fn subdirectories(&mut self, path: &str) -> Result<Listing, ()> {
                self.0.subdirectories(path)
            }
        }
        let mut tree = NoReparse(base_tree());
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        let f = check
            .check(&location(r"C:\Templates", false), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::Unknown);
        assert!(tree.subdirectories(r"C:\Templates").unwrap().complete);
    }

    /// `C:Templates` is relative to drive C's current folder, not absolute.
    #[test]
    fn drive_relative_paths_are_rejected() {
        let mut tree = base_tree().with(r"C:Templates", Some(locked()));
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        for path in [r"C:Templates", "C:", r"C:Templates\Finance"] {
            let f = check.check(&location(path, false), &expand).unwrap();
            assert_eq!(f.writability, LocationWritability::Unknown, "{path}");
            assert_eq!(f.resolved_path, None, "{path}");
            assert_eq!(normalise_dir(path), None, "{path}");
        }
        assert_eq!(
            normalise_dir(r"C:\Templates\"),
            Some(r"C:\Templates".to_owned())
        );
        let f = check
            .check(&location(r"C:\Templates", false), &expand)
            .unwrap();
        assert_eq!(f.writability, LocationWritability::AdminOnly);
    }

    #[test]
    fn ancestors_walk_to_the_root() {
        assert_eq!(ancestor_dirs(r"C:\a\b"), [r"C:\a", r"C:\"]);
        assert_eq!(
            ancestor_dirs(r"\\srv\share\a\b"),
            [r"\\srv\share\a", r"\\srv\share"]
        );
        assert_eq!(normalise_dir(r"C:\"), Some(r"C:\".to_owned()));
        assert_eq!(normalise_dir(r"\\?\C:\x"), None);
    }

    #[test]
    fn non_canonical_forward_slash_dot_and_device_paths_fail_closed() {
        let mut tree = base_tree()
            .with(r"C:\Users/alice/Templates", Some(locked()))
            .with(r"C:\Linked", Some(locked()))
            .reparse(r"C:\Linked", Some(true))
            .with(r"C:\Linked/Templates", Some(locked()));
        let mut check = TrustedLocationAclCheck::new(&mut tree, EvaluationOptions::default());
        for bad in [
            r"C:\Users/alice/Templates",
            r"C:\Linked/Templates",
            r"C:/Templates",
            r"C:\Templates\.",
            r"C:\Templates\..\Shared",
            r"C:\Templates\\Finance",
            r"C:\\Templates",
            r"C:\Templates\\",
            r"\\?\C:\Templates",
            r"\\.\C:\Templates",
            r"\\?/C:\Templates",
            r"\\./C:\Templates",
            r"\??\C:\Templates",
            r"\\srv\share\a/b",
            r"\\srv\share\a\..\b",
            r"\\srv\share\.",
            r"\\srv\\share",
            r"\\srv",
        ] {
            assert_eq!(normalise_dir(bad), None, "{bad}");
            let f = check.check(&location(bad, false), &expand).unwrap();
            assert_eq!(f.writability, LocationWritability::Unknown, "{bad}");
            assert_eq!(f.resolved_path, None, "{bad}");
            assert!(f.writability.fails_ism_1487(), "{bad}");
        }
        assert_eq!(
            normalise_dir(r"\\srv\share\"),
            Some(r"\\srv\share".to_owned())
        );
    }
}
