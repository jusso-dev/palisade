//! Protected locations (controlled folder access, #180).
//!
//! [`ProtectedSet::resolve`] turns the configured locations into folder
//! patterns: each placeholder becomes the folder of every known user, plus
//! a wildcard fallback (`?:\Users\*\Documents`) for users who sign in later,
//! and [`config::CLOUD_SYNC_ROOTS`] becomes every cloud file-sync root the
//! OS has registered for those users. Folders a user has redirected away
//! from their profile are covered through the known-folder resolver
//! (Documents, Desktop, Downloads); Pictures, Music and Videos are taken
//! under the profile.
//!
//! [`ProtectedSet::check`] decides one file operation: reads are never
//! restricted; creating, writing, renaming (from or to) or deleting a
//! protected file is refused to every process that is not authorised.

#![forbid(unsafe_code)]

use palisade_core::path::{PathKind, normalize};
use palisade_core::platform::{Hive, Registry, RegistryValue, UserKnownFolders};

use super::{
    Actor, Mode, Verdict,
    config::{self, RansomwareProtection},
    extension, file_name,
    matcher::{AppMatch, path_under},
    os_ids,
};

/// One file operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileOp {
    /// The file was opened for reading.
    Read,
    /// A new file was created.
    Create,
    /// Data was written to the file.
    Write {
        /// Whether the file existed with data before (an overwrite), rather
        /// than being new or empty.
        overwrite: bool,
    },
    /// The file was renamed or moved to `to`.
    Rename {
        /// The new path.
        to: String,
    },
    /// The file was deleted.
    Delete,
}

impl FileOp {
    /// Whether the operation changes the file system.
    #[must_use]
    pub const fn modifies(&self) -> bool {
        !matches!(self, Self::Read)
    }

    /// Whether the operation changes or removes data that was already
    /// there, so a copy of the original is worth keeping first.
    #[must_use]
    pub const fn destroys_original(&self) -> bool {
        matches!(
            self,
            Self::Write { overwrite: true } | Self::Rename { .. } | Self::Delete
        )
    }

    /// Its name in events.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Write { .. } => "write",
            Self::Rename { .. } => "rename",
            Self::Delete => "delete",
        }
    }
}

/// A user whose folders are protected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserFolders {
    /// The user's SID.
    pub sid: String,
    /// Their known folders.
    pub folders: UserKnownFolders,
}

/// The resolved protected locations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectedSet {
    folders: Vec<String>,
    network_shares: bool,
    mapped_drives: Vec<char>,
}

/// Why a file operation was refused or logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The protected path.
    pub path: String,
    /// The operation.
    pub operation: &'static str,
}

impl ProtectedSet {
    /// Resolves the configured locations for `users`. `registry` supplies the
    /// cloud sync roots; `mapped_drives` are the drive letters mapped to
    /// network shares, protected when `network_shares` is on.
    #[must_use]
    pub fn resolve<R: Registry + ?Sized>(
        config: &RansomwareProtection,
        users: &[UserFolders],
        registry: &R,
        mapped_drives: &[char],
    ) -> Self {
        let mut folders = Vec::new();
        for location in &config.protected_locations {
            folders.extend(expand(location, users, registry));
        }
        let mut folders: Vec<String> = folders
            .into_iter()
            .map(|f| normalize(&f).as_str().to_owned())
            .filter(|f| !f.is_empty())
            .collect();
        folders.sort_by_key(|f| f.to_lowercase());
        folders.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        Self {
            folders,
            network_shares: config.network_shares,
            mapped_drives: mapped_drives.iter().map(char::to_ascii_uppercase).collect(),
        }
    }

    /// A set of exactly `folders`, for tests and fixed configurations.
    #[must_use]
    pub fn from_folders(folders: &[&str], network_shares: bool) -> Self {
        Self {
            folders: folders
                .iter()
                .map(|f| normalize(f).as_str().to_owned())
                .collect(),
            network_shares,
            mapped_drives: Vec::new(),
        }
    }

    /// The folder patterns.
    #[must_use]
    pub fn folders(&self) -> &[String] {
        &self.folders
    }

    /// Whether `path` is in a protected location (whatever its extension).
    #[must_use]
    pub fn in_location(&self, path: &str) -> bool {
        let norm = normalize(path);
        if self.network_shares {
            if norm.kind() == PathKind::Unc {
                return true;
            }
            if let Some(drive) = norm.as_str().chars().next()
                && norm.kind() == PathKind::Drive
                && self.mapped_drives.contains(&drive.to_ascii_uppercase())
            {
                return true;
            }
        }
        self.folders.iter().any(|f| path_under(f, norm.as_str()))
    }

    /// Whether `path` is a protected file: in a protected location, with a
    /// protected extension.
    #[must_use]
    pub fn is_protected(&self, config: &RansomwareProtection, path: &str) -> bool {
        config.is_protected_extension(extension(path).as_deref()) && self.in_location(path)
    }

    /// The verdict for `actor` doing `op` on `path`, and the protected path
    /// it concerns, if any.
    #[must_use]
    pub fn check(
        &self,
        config: &RansomwareProtection,
        actor: &Actor,
        path: &str,
        op: &FileOp,
    ) -> (Verdict, Option<Refusal>) {
        if config.mode == Mode::Off || !op.modifies() || is_authorised(config, actor) {
            return (Verdict::Allow, None);
        }
        let target = match op {
            FileOp::Rename { to } if !self.is_protected(config, path) => to.as_str(),
            _ => path,
        };
        if self.is_protected(config, target) {
            (
                Verdict::refused_in(config.mode),
                Some(Refusal {
                    path: target.to_owned(),
                    operation: op.name(),
                }),
            )
        } else {
            (Verdict::Allow, None)
        }
    }
}

/// Whether `actor` may modify protected files: the agent, a process a
/// `trusted_writer` rule allows, or an authorised app. A publisher match
/// does not authorise the images in `never_authorised_images`; a hash match
/// does.
#[must_use]
pub fn is_authorised(config: &RansomwareProtection, actor: &Actor) -> bool {
    if actor.is_agent || actor.trusted_writer {
        return true;
    }
    let image = actor.image_name();
    let blocked_host = config
        .never_authorised_images
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&image));
    config.authorised_apps.iter().any(|app| match app {
        AppMatch::Hash { .. } => app.matches(actor),
        AppMatch::Publisher { .. } => !blocked_host && app.matches(actor),
    })
}

/// Whether a registry write by `actor` to `key` is refused, in `restrict`,
/// or logged, in `detect`: the key is at or under a frozen key and the
/// actor is not authorised.
#[must_use]
pub fn check_registry(config: &RansomwareProtection, actor: &Actor, key: &str) -> Verdict {
    if config.mode == Mode::Off || is_authorised(config, actor) {
        return Verdict::Allow;
    }
    let key = key.trim_end_matches('\\');
    let frozen = config.freeze_registry_keys.iter().any(|f| {
        let f = f.trim_end_matches('\\');
        key.len() >= f.len()
            && key
                .get(..f.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(f))
            && (key.len() == f.len() || key.as_bytes().get(f.len()) == Some(&b'\\'))
    });
    if frozen {
        Verdict::refused_in(config.mode)
    } else {
        Verdict::Allow
    }
}

/// The folders a configured location stands for.
fn expand<R: Registry + ?Sized>(
    location: &str,
    users: &[UserFolders],
    registry: &R,
) -> Vec<String> {
    let under_profile = |sub: &str| -> Vec<String> {
        let mut out: Vec<String> = users
            .iter()
            .filter_map(|u| u.folders.user_profile.as_deref())
            .map(|p| format!("{p}\\{sub}"))
            .collect();
        out.push(format!("?:\\Users\\*\\{sub}"));
        out
    };
    let known = |pick: fn(&UserKnownFolders) -> Option<&String>, sub: &str| -> Vec<String> {
        let mut out = under_profile(sub);
        out.extend(users.iter().filter_map(|u| pick(&u.folders).cloned()));
        out
    };
    match location {
        config::DOCUMENTS => known(|f| f.documents.as_ref(), "Documents"),
        config::DESKTOP => known(|f| f.desktop.as_ref(), "Desktop"),
        config::DOWNLOADS => known(|f| f.downloads.as_ref(), "Downloads"),
        config::PICTURES => under_profile("Pictures"),
        config::MUSIC => under_profile("Music"),
        config::VIDEOS => under_profile("Videos"),
        config::CLOUD_SYNC_ROOTS => cloud_sync_roots(registry, users),
        other => vec![other.to_owned()],
    }
}

/// Every cloud file-sync root registered for `users`, from the OS's
/// sync-root registrations. A provider registration or value that cannot be
/// read is skipped: protection must not fail because one provider wrote an
/// unexpected value.
#[must_use]
pub fn cloud_sync_roots<R: Registry + ?Sized>(registry: &R, users: &[UserFolders]) -> Vec<String> {
    let Ok(providers) = registry.subkeys(Hive::LocalMachine, os_ids::SYNC_ROOT_MANAGER) else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for provider in providers {
        let key = format!("{}\\{provider}\\UserSyncRoots", os_ids::SYNC_ROOT_MANAGER);
        for user in users {
            if let Ok(Some(RegistryValue::String(root) | RegistryValue::ExpandString(root))) =
                registry.value(Hive::LocalMachine, &key, &user.sid)
                && normalize(&root).kind() != PathKind::Relative
            {
                roots.push(root);
            }
        }
    }
    roots
}

/// Whether `name` looks like a file the OS or a shell writes by itself
/// (`desktop.ini`, thumbnails), which never counts as a ransom note.
#[must_use]
pub fn is_shell_file(path: &str) -> bool {
    let name = file_name(path).to_lowercase();
    matches!(
        name.as_str(),
        "desktop.ini" | "thumbs.db" | ".ds_store" | "folder.jpg" | "albumartsmall.jpg"
    ) || name.starts_with("~$")
}
