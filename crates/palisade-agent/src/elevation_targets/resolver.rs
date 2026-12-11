//! Resolves the facts the elevation target rules need (#152): registered
//! uninstall entries, COM class registrations and their hosting server,
//! and the signer and writability of a file.
//!
//! Everything reads through the platform traits (#29), so the logic is
//! tested on any OS. Registry paths come from `profile::os_ids`, the one
//! place that spells them. Every check fails closed: an unreadable
//! signature is unsigned, an unreadable descriptor is user-writable.

#![forbid(unsafe_code)]

use palisade_core::VerificationError;
use palisade_core::platform::{
    FileSystem, Hive, PlatformError, Registry, RegistryValue, SignatureVerifier,
};
use palisade_fileid::fsctx::acl::{
    Ancestor, EvaluationOptions, ObjectKind, SecurityDescriptor, assess_path,
};
use palisade_policy::elevation_targets::installers::canonical_guid;
use palisade_policy::elevation_targets::{
    ComServerFacts, ComServerKind, UninstallEntry, UninstallSource,
};

use crate::profile::os_ids::{UNINSTALL_32, UNINSTALL_64, USER_UNINSTALL_SUFFIX};

use super::staging::{MAX_STAGED_BYTES, hash_file};

/// The class registrations' root under a hive (`HKLM\SOFTWARE\Classes`).
const CLASSES: &str = r"SOFTWARE\Classes";

/// The most uninstall entries read from one key: far above any real one.
pub const MAX_UNINSTALL_ENTRIES: usize = 10_000;

/// A string from a registry value: `REG_SZ` and `REG_EXPAND_SZ`
/// (unexpanded), trimmed, empty as `None`.
fn string(value: Option<RegistryValue>) -> Option<String> {
    match value? {
        RegistryValue::String(s) | RegistryValue::ExpandString(s) => {
            let t = s.trim_end_matches('\0').trim();
            (!t.is_empty()).then(|| t.to_owned())
        }
        _ => None,
    }
}

fn dword(value: Option<RegistryValue>) -> Option<u32> {
    match value? {
        RegistryValue::Dword(d) => Some(d),
        _ => None,
    }
}

/// Reads the uninstall entries the OS apps list shows: the 64- and 32-bit
/// machine keys, and the user's own key when `user_sid` is given. Entries
/// without a display name, or marked `SystemComponent`, are skipped.
pub fn uninstall_entries<R: Registry>(
    registry: &R,
    user_sid: Option<&str>,
) -> Result<Vec<UninstallEntry>, PlatformError> {
    let mut out = Vec::new();
    let mut keys = vec![
        (
            Hive::LocalMachine,
            UNINSTALL_64.to_owned(),
            UninstallSource::Machine64,
        ),
        (
            Hive::LocalMachine,
            UNINSTALL_32.to_owned(),
            UninstallSource::Machine32,
        ),
    ];
    if let Some(sid) = user_sid {
        keys.push((
            Hive::Users,
            format!(r"{sid}\{USER_UNINSTALL_SUFFIX}"),
            UninstallSource::User,
        ));
    }
    for (hive, root, source) in keys {
        if !registry.key_exists(hive, &root)? {
            continue;
        }
        for name in registry
            .subkeys(hive, &root)?
            .into_iter()
            .take(MAX_UNINSTALL_ENTRIES)
        {
            let path = format!(r"{root}\{name}");
            let get = |v: &str| registry.value(hive, &path, v);
            let Some(display_name) = string(get("DisplayName")?) else {
                continue;
            };
            if dword(get("SystemComponent")?) == Some(1) {
                continue;
            }
            out.push(UninstallEntry {
                source,
                key_name: name.clone(),
                display_name,
                publisher: string(get("Publisher")?),
                display_version: string(get("DisplayVersion")?),
                uninstall_string: string(get("UninstallString")?),
                quiet_uninstall_string: string(get("QuietUninstallString")?),
                modify_path: string(get("ModifyPath")?),
                windows_installer: dword(get("WindowsInstaller")?) == Some(1),
            });
        }
    }
    Ok(out)
}

/// Finds the entry a request names: by key name (or product code) first,
/// then by exact display name. Machine entries win over the user's own.
#[must_use]
pub fn find_uninstall_entry<'a>(
    entries: &'a [UninstallEntry],
    name: &str,
) -> Option<&'a UninstallEntry> {
    let name = name.trim();
    let code = canonical_guid(name);
    let by_key = |e: &&UninstallEntry| {
        e.key_name.eq_ignore_ascii_case(name)
            || code.is_some() && canonical_guid(&e.key_name) == code
    };
    let by_display = |e: &&UninstallEntry| e.display_name.eq_ignore_ascii_case(name);
    let machine_first = |pred: &dyn Fn(&&UninstallEntry) -> bool| {
        entries
            .iter()
            .filter(|e| e.source != UninstallSource::User)
            .find(|e| pred(e))
            .or_else(|| entries.iter().find(|e| pred(e)))
    };
    machine_first(&by_key).or_else(|| machine_first(&by_display))
}

/// The signer common name of a **valid** embedded or catalog signature,
/// `None` when unsigned, invalid, or unreadable.
pub fn verified_publisher<S: SignatureVerifier>(signatures: &S, path: &str) -> Option<String> {
    let valid = |r: &palisade_core::platform::SignatureResult| {
        (r.status == VerificationError::Ok)
            .then(|| r.chain.first().map(|c| c.subject.clone()))
            .flatten()
    };
    signatures
        .embedded(path)
        .ok()
        .and_then(|rs| rs.iter().find_map(valid))
        .or_else(|| {
            signatures
                .catalog(path)
                .ok()
                .flatten()
                .as_ref()
                .and_then(valid)
        })
}

/// The ancestor folders of a Windows path, parent first, up to the root
/// (`C:\a\b\c.exe` gives `C:\a\b`, `C:\a`, `C:\`).
#[must_use]
pub fn ancestor_dirs(path: &str) -> Vec<String> {
    let trimmed = path.trim_end_matches('\\');
    let mut out = Vec::new();
    let mut rest = trimmed;
    while let Some(i) = rest.rfind('\\') {
        rest = &rest[..i];
        if rest.len() == 2 && rest.ends_with(':') {
            out.push(format!(r"{rest}\"));
            break;
        }
        if rest.is_empty() {
            break;
        }
        out.push(rest.to_owned());
    }
    out
}

/// Whether a non-administrator can write `path` or a folder above it, as
/// the file-system descriptors say. Unreadable descriptors count as
/// writable, and so does a file system without descriptors.
pub fn path_user_writable<F: FileSystem>(fs: &F, path: &str) -> bool {
    let read = |p: &str| -> Option<SecurityDescriptor> {
        fs.security_descriptor(p)
            .ok()
            .flatten()
            .and_then(|b| SecurityDescriptor::from_self_relative(&b).ok())
    };
    let target = read(path);
    let ancestors: Vec<Ancestor> = ancestor_dirs(path)
        .into_iter()
        .map(|p| Ancestor {
            descriptor: read(&p),
            path: p,
        })
        .collect();
    assess_path(
        target.as_ref(),
        ObjectKind::File,
        &ancestors,
        &EvaluationOptions::default(),
    )
    .path_user_writable()
}

/// Expands `%SystemRoot%`, `%windir%`, `%ProgramFiles%` and
/// `%ProgramFiles(x86)%` in a registered server path, and strips quotes
/// and any arguments after an unquoted `.exe`. Other variables are left as
/// they are, which the writability check then fails closed on.
#[must_use]
pub fn expand_server_path(raw: &str, system_root: &str, program_files: &str) -> String {
    let raw = raw.trim();
    let path = match raw.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => {
            let lower = raw.to_ascii_lowercase();
            lower.find(".exe ").map_or(raw, |i| &raw[..i + 4])
        }
    };
    let mut out = path.to_owned();
    for (var, value) in [
        ("%systemroot%", system_root),
        ("%windir%", system_root),
        ("%programfiles(x86)%", &format!("{program_files} (x86)")),
        ("%programfiles%", program_files),
    ] {
        if let Some(i) = out.to_ascii_lowercase().find(var) {
            out.replace_range(i..i + var.len(), value);
        }
    }
    out
}

/// The OS folders server paths expand against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsFolders {
    /// `%SystemRoot%`, such as `C:\Windows`.
    pub system_root: String,
    /// `%ProgramFiles%`, such as `C:\Program Files`.
    pub program_files: String,
}

/// Why a COM class could not be resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComResolveError {
    /// The CLSID is not a GUID.
    BadClsid,
    /// The class is not registered.
    NotRegistered,
    /// It has neither `LocalServer32` nor `InprocServer32`.
    NoServer,
    /// A registry or file read failed.
    Platform(String),
}

impl From<PlatformError> for ComResolveError {
    fn from(e: PlatformError) -> Self {
        Self::Platform(e.to_string())
    }
}

/// Resolves a COM class for an elevation moniker: its AppID, display name,
/// hosting server, the server's hash, verified signer and writability, and
/// whether it is registered for elevation. Machine registrations
/// (`HKLM\SOFTWARE\Classes`) are read first; a class found only in the
/// user's hive is reported as per-user (never elevated).
pub fn resolve_com_class<R: Registry, F: FileSystem, S: SignatureVerifier>(
    registry: &R,
    fs: &F,
    signatures: &S,
    folders: &OsFolders,
    clsid: &str,
    user_sid: Option<&str>,
) -> Result<ComServerFacts, ComResolveError> {
    let clsid = canonical_guid(clsid).ok_or(ComResolveError::BadClsid)?;
    let machine = format!(r"{CLASSES}\CLSID\{clsid}");
    let (hive, key, per_user) = if registry.key_exists(Hive::LocalMachine, &machine)? {
        (Hive::LocalMachine, machine, false)
    } else if let Some(sid) = user_sid {
        let user = format!(r"{sid}_Classes\CLSID\{clsid}");
        if !registry.key_exists(Hive::Users, &user)? {
            return Err(ComResolveError::NotRegistered);
        }
        (Hive::Users, user, true)
    } else {
        return Err(ComResolveError::NotRegistered);
    };
    let get = |sub: &str, name: &str| -> Result<Option<String>, PlatformError> {
        let path = if sub.is_empty() {
            key.clone()
        } else {
            format!(r"{key}\{sub}")
        };
        Ok(string(registry.value(hive, &path, name)?))
    };
    let appid = get("", "AppID")?.and_then(|a| canonical_guid(&a));
    let display_name = get("", "LocalizedString")?
        .filter(|s| !s.starts_with('@'))
        .or(get("", "")?);
    let elevation_enabled =
        dword(registry.value(hive, &format!(r"{key}\Elevation"), "Enabled")?) == Some(1);
    let (kind, raw) = match get("LocalServer32", "")? {
        Some(path) => (ComServerKind::LocalServer, path),
        None => (
            ComServerKind::Surrogate,
            get("InprocServer32", "")?.ok_or(ComResolveError::NoServer)?,
        ),
    };
    let server_path = expand_server_path(&raw, &folders.system_root, &folders.program_files);
    let (server_sha256, _) = hash_file(fs, &server_path, MAX_STAGED_BYTES)
        .map_err(|e| ComResolveError::Platform(e.to_string()))?;
    Ok(ComServerFacts {
        clsid,
        appid,
        display_name,
        kind,
        server_publisher: verified_publisher(signatures, &server_path),
        server_user_writable: path_user_writable(fs, &server_path),
        server_path,
        server_sha256,
        elevation_enabled,
        registered_per_user: per_user,
    })
}
