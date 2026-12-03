//! Offline baseline import (#73): the inventory an offline scan of an
//! air-gapped machine produces.
//!
//! `pal scan` writes the inventory as JSON or as a signed and compressed
//! [archive] containing that same `palisade.offline-scan.v1` document:
//!
//! ```json
//! {
//!   "schema": "palisade.offline-scan.v1",
//!   "scanned_at": "2026-11-24T03:15:22Z",
//!   "device": { "name": "LAB-07", "os": "...", "os_build": "26100.2314" },
//!   "entries": [
//!     { "path": "C:\\Program Files\\Example\\app.exe",
//!       "sha256": "<64 hex>",
//!       "identity": { "schema": "fileid.v1", ... } }
//!   ]
//! }
//! ```
//!
//! `identity` is optional: the content part of the file's `fileid.v1`
//! record, as the file repository stores it (#64), and must name the same
//! SHA-256 as the entry. An entry without `path` or `sha256` is rejected
//! and the rest are read; unknown members refuse the file.
//!
//! An archive signature verifies the transferred bytes. File identities are
//! still reported observations, even when an operator pins the scan key. The
//! server never takes a signer from them (see `palisade_server::discovery`).
//! Every entry is [`Action::Observed`]: a scan sees files, not runs.

pub mod archive;

use serde::{Deserialize, Serialize};

use super::{
    Action, DiscoveryItem, DiscoverySource, ImportError, InstalledProgram, Limits, MAX_NAME_CHARS,
    MAX_PATH_CHARS, Outcome, bounded, check_size,
};
use crate::comms::repo::IdentityContent;
use crate::events::{Sha256Hex, Timestamp};

/// The `schema` of an offline scan.
pub const SCAN_SCHEMA: &str = "palisade.offline-scan.v1";

/// Maximum roles listed on a scanned device.
const MAX_DEVICE_ROLES: usize = 64;

/// A user-writable directory discovered by an offline scan (#54, #73).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanWritablePath {
    /// The directory path (remapped to target drive form when `--root` is used).
    pub path: String,
    /// `true` when the directory's ACL could not be read and writability was assumed fail-closed.
    #[serde(default)]
    pub unreadable: bool,
}

/// The scanned device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanDevice {
    /// Its name.
    pub name: String,
    /// The OS, as text.
    #[serde(default)]
    pub os: Option<String>,
    /// The OS build.
    #[serde(default)]
    pub os_build: Option<String>,
    /// Server or workstation roles recorded for the device.
    #[serde(default)]
    pub roles: Vec<String>,
    /// The CPU architecture, when recorded (for example `x64` or `arm64`).
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    // Optional here so that an entry without one is a rejected entry, not
    // a refused file.
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    identity: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanFile {
    schema: String,
    scanned_at: String,
    device: ScanDevice,
    #[serde(default)]
    partial: bool,
    entries: Vec<Entry>,
    #[serde(default)]
    programs: Vec<InstalledProgram>,
    #[serde(default)]
    writable_paths: Vec<ScanWritablePath>,
}

/// What a scan file says about the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// The device.
    pub device: ScanDevice,
    /// When it was scanned.
    pub scanned_at: Timestamp,
    /// The scanner could not inspect every requested file.
    pub partial: bool,
    /// Optional user-writable directories enumerated during the scan (#54).
    pub writable_paths: Vec<ScanWritablePath>,
    /// The entries read, software records, and the rejected ones.
    pub outcome: Outcome,
}

fn entry(e: Entry, device: &str, at: Timestamp) -> Result<DiscoveryItem, String> {
    let path = bounded(
        "path",
        e.path.as_deref().ok_or("path is missing")?,
        MAX_PATH_CHARS,
    )?
    .ok_or("path is empty")?;
    let sha256: Sha256Hex = e
        .sha256
        .as_deref()
        .ok_or("sha256 is missing")?
        .trim()
        .to_ascii_lowercase()
        .parse()
        .map_err(|_| "sha256 is not 64 hex digits".to_owned())?;
    let identity = match e.identity {
        Some(v) => {
            let c = IdentityContent::from_record(v)
                .map_err(|_| "identity is not a fileid.v1 record".to_owned())?;
            if c.sha256() != Some(sha256) {
                return Err("identity names another SHA-256".to_owned());
            }
            Some(c)
        }
        None => None,
    };
    let mut it = DiscoveryItem::new(DiscoverySource::OfflineScan, Action::Observed);
    it.time = Some(at);
    it.device_name = Some(device.to_owned());
    it.path = Some(path);
    it.sha256 = Some(sha256);
    it.identity = identity;
    Ok(it)
}

/// Imports an offline scan.
///
/// # Errors
///
/// [`ImportError`] when the upload is too large, is not this format, or
/// names no device or time.
pub fn import(data: &[u8], limits: Limits) -> Result<Scan, ImportError> {
    import_with_key(data, limits, None)
}

/// Imports either form, requiring a signed archive when a public-key pin is supplied.
///
/// # Errors
///
/// Refuses a mismatched pin, invalid signature, malformed input or oversized upload.
pub fn import_with_key(
    data: &[u8],
    limits: Limits,
    key_pin: Option<Sha256Hex>,
) -> Result<Scan, ImportError> {
    check_size(data, &limits)?;
    let clear;
    let data = if data.starts_with(archive::MAGIC) || key_pin.is_some() {
        clear = archive::open(data, &limits, key_pin)?;
        clear.as_slice()
    } else {
        data
    };
    let f: ScanFile = serde_json::from_slice(data)
        .map_err(|e| ImportError::Format(format!("not an offline scan: {e}")))?;
    if f.schema != SCAN_SCHEMA {
        return Err(ImportError::Format(format!(
            "scan schema {:?} is not {SCAN_SCHEMA}",
            f.schema
        )));
    }
    let scanned_at = Timestamp::parse_utc(f.scanned_at.trim())
        .map_err(|_| ImportError::Format("scanned_at is not RFC 3339 UTC".to_owned()))?;
    let name = bounded("device.name", &f.device.name, MAX_NAME_CHARS)
        .map_err(ImportError::Format)?
        .ok_or_else(|| ImportError::Format("device.name is empty".to_owned()))?;
    if f.device.roles.len() > MAX_DEVICE_ROLES {
        return Err(ImportError::Format(format!(
            "device.roles has more than {MAX_DEVICE_ROLES} entries"
        )));
    }
    let mut roles = Vec::with_capacity(f.device.roles.len());
    for role in &f.device.roles {
        if let Some(clean) =
            bounded("device.roles", role, MAX_NAME_CHARS).map_err(ImportError::Format)?
        {
            roles.push(clean);
        }
    }
    let arch = f
        .device
        .arch
        .as_deref()
        .map(|a| bounded("device.arch", a, MAX_NAME_CHARS))
        .transpose()
        .map_err(ImportError::Format)?
        .flatten();
    let mut out = Outcome::default();
    for (i, e) in f.entries.into_iter().enumerate() {
        let at = u64::try_from(i).unwrap_or(u64::MAX).saturating_add(1);
        match entry(e, &name, scanned_at) {
            Ok(it) => {
                if !out.keep(&limits, it) {
                    break;
                }
            }
            Err(e) => out.reject(&limits, at, e),
        }
    }
    for program in f.programs.into_iter().take(limits.max_items) {
        let Ok(Some(prog_name)) = bounded("program.name", &program.name, MAX_NAME_CHARS) else {
            continue;
        };
        let device_name = program
            .device_name
            .as_deref()
            .and_then(|d| {
                bounded("program.device_name", d, MAX_NAME_CHARS)
                    .ok()
                    .flatten()
            })
            .or_else(|| Some(name.clone()));
        let version = program
            .version
            .as_deref()
            .and_then(|v| bounded("program.version", v, MAX_NAME_CHARS).ok().flatten());
        let publisher = program.publisher.as_deref().and_then(|p| {
            bounded("program.publisher", p, MAX_NAME_CHARS)
                .ok()
                .flatten()
        });
        let install_location = program.install_location.as_deref().and_then(|l| {
            bounded("program.install_location", l, MAX_PATH_CHARS)
                .ok()
                .flatten()
        });
        out.programs.push(InstalledProgram {
            device_name,
            name: prog_name,
            version,
            publisher,
            install_location,
        });
    }
    let mut writable_paths = Vec::with_capacity(f.writable_paths.len().min(limits.max_items));
    for wp in f.writable_paths.into_iter().take(limits.max_items) {
        let path = bounded("writable_paths.path", &wp.path, MAX_PATH_CHARS)
            .map_err(ImportError::Format)?
            .ok_or_else(|| ImportError::Format("writable_paths.path is empty".to_owned()))?;
        writable_paths.push(ScanWritablePath {
            path,
            unreadable: wp.unreadable,
        });
    }
    Ok(Scan {
        device: ScanDevice {
            name,
            roles,
            arch,
            ..f.device
        },
        partial: f.partial,
        scanned_at,
        writable_paths,
        outcome: out,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn scan(entries: &str) -> String {
        format!(
            r#"{{"schema":"{SCAN_SCHEMA}","scanned_at":"2026-11-24T03:15:22Z","device":{{"name":"LAB-07","os_build":"26100"}},"entries":[{entries}]}}"#
        )
    }

    #[test]
    fn a_scan_imports_as_observed_items() {
        let s = scan(&format!(
            r#"{{"path":"C:\\a.exe","sha256":"{a}","identity":{{"schema":"fileid.v1","content_sha256":"{a}"}}}},
               {{"path":"C:\\b.exe","sha256":"{b}"}}"#,
            a = sha('a'),
            b = sha('B'),
        ));
        let r = import(s.as_bytes(), Limits::DEFAULT).unwrap();
        assert_eq!(r.device.name, "LAB-07");
        assert_eq!(r.device.os_build.as_deref(), Some("26100"));
        let o = &r.outcome;
        assert!(o.rejected.is_empty(), "{:?}", o.rejected);
        assert_eq!(o.items.len(), 2);
        assert_eq!(o.items[0].source, DiscoverySource::OfflineScan);
        assert_eq!(o.items[0].action, Action::Observed);
        assert!(o.items[0].identity.is_some());
        assert_eq!(o.items[1].sha256.unwrap().to_string(), "b".repeat(64));
        assert!(o.items.iter().all(|i| i.identity_partial));
    }

    #[test]
    fn bad_entries_are_rejected() {
        let s = scan(&format!(
            r#"{{"path":"","sha256":"{a}"}},
               {{"path":"C:\\a.exe","sha256":"x"}},
               {{"path":"C:\\a.exe","sha256":"{a}","identity":{{"schema":"other"}}}},
               {{"path":"C:\\a.exe","sha256":"{a}","identity":{{"schema":"fileid.v1","content_sha256":"{b}"}}}},
               {{"sha256":"{a}"}},
               {{"path":"C:\\c.exe"}},
               {{"path":"C:\\d.exe","sha256":"{a}"}}"#,
            a = sha('a'),
            b = sha('b'),
        ));
        let o = import(s.as_bytes(), Limits::DEFAULT).unwrap().outcome;
        let r: Vec<&str> = o.rejected.iter().map(|r| r.reason.as_str()).collect();
        assert_eq!(r.len(), 6, "{r:?}");
        assert!(r[0].contains("path"));
        assert!(r[1].contains("sha256"));
        assert!(r[2].contains("fileid.v1"));
        assert!(r[3].contains("another"));
        assert_eq!(r[4], "path is missing");
        assert_eq!(r[5], "sha256 is missing");
        assert_eq!(o.rejected[5].at, 6);
        // The entries after them are still read.
        assert_eq!(o.items.len(), 1);
        assert_eq!(o.items[0].path.as_deref(), Some("C:\\d.exe"));
    }

    #[test]
    fn bad_files_are_refused() {
        for (s, what) in [
            ("{}".to_owned(), "not an offline scan"),
            (scan("").replace(SCAN_SCHEMA, "x"), "schema"),
            (
                scan("").replace("2026-11-24T03:15:22Z", "now"),
                "scanned_at",
            ),
            (scan("").replace("LAB-07", " "), "device.name"),
            (
                scan("").replace("\"entries\"", "\"extra\":1,\"entries\""),
                "unknown field",
            ),
        ] {
            let e = import(s.as_bytes(), Limits::DEFAULT).unwrap_err();
            assert!(e.to_string().contains(what), "{e}");
        }
    }

    #[test]
    fn scan_reads_roles_programs_and_writable_paths() {
        let doc = format!(
            r#"{{
                "schema": "{SCAN_SCHEMA}",
                "scanned_at": "2026-11-24T03:15:22Z",
                "device": {{"name": "AIRGAP-02", "os": "Windows Server", "os_build": "26100", "roles": ["workstation", "build"]}},
                "entries": [{{"path": "C:\\Apps\\tool.exe", "sha256": "{a}"}}],
                "programs": [{{"name": "Example Suite", "version": "2.1.0", "publisher": "Example Org", "install_location": "C:\\Program Files\\Example"}}],
                "writable_paths": [{{"path": "C:\\Apps\\writable", "unreadable": false}}]
            }}"#,
            a = sha('a')
        );
        let parsed = import(doc.as_bytes(), Limits::DEFAULT).unwrap();
        assert_eq!(parsed.device.roles, ["workstation", "build"]);
        assert_eq!(parsed.outcome.programs.len(), 1);
        assert_eq!(parsed.outcome.programs[0].name, "Example Suite");
        assert_eq!(
            parsed.outcome.programs[0].device_name.as_deref(),
            Some("AIRGAP-02")
        );
        assert_eq!(parsed.writable_paths.len(), 1);
        assert_eq!(parsed.writable_paths[0].path, r"C:\Apps\writable");
        assert!(!parsed.writable_paths[0].unreadable);
    }
}
