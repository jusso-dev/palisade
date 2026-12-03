//! Offline baseline import (#73): the inventory an offline scan of an air-gapped machine produces.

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
    /// The CPU architecture, when recorded.
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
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
pub fn import(data: &[u8], limits: Limits) -> Result<Scan, ImportError> {
    import_with_key(data, limits, None)
}

/// Imports either form, requiring a signed archive when a public-key pin is supplied.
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
    let opt_bound =
        |field, s: Option<&str>, max| s.and_then(|v| bounded(field, v, max).ok().flatten());
    for program in f.programs.into_iter().take(limits.max_items) {
        let Ok(Some(prog_name)) = bounded("program.name", &program.name, MAX_NAME_CHARS) else {
            continue;
        };
        out.programs.push(InstalledProgram {
            device_name: opt_bound(
                "program.device_name",
                program.device_name.as_deref(),
                MAX_NAME_CHARS,
            )
            .or_else(|| Some(name.clone())),
            name: prog_name,
            version: opt_bound(
                "program.version",
                program.version.as_deref(),
                MAX_NAME_CHARS,
            ),
            publisher: opt_bound(
                "program.publisher",
                program.publisher.as_deref(),
                MAX_NAME_CHARS,
            ),
            install_location: opt_bound(
                "program.install_location",
                program.install_location.as_deref(),
                MAX_PATH_CHARS,
            ),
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
    fn imports_valid_and_rejects_bad_entries_and_files() {
        let s = scan(&format!(
            r#"{{"path":"C:\\a.exe","sha256":"{a}","identity":{{"schema":"fileid.v1","content_sha256":"{a}"}}}},{{"path":"C:\\b.exe","sha256":"{b}"}}"#,
            a = sha('a'),
            b = sha('B'),
        ));
        let r = import(s.as_bytes(), Limits::DEFAULT).unwrap();
        assert_eq!(
            (r.device.name.as_str(), r.device.os_build.as_deref()),
            ("LAB-07", Some("26100"))
        );
        assert!(
            r.outcome.rejected.is_empty()
                && r.outcome.items.len() == 2
                && r.outcome.items.iter().all(|i| i.identity_partial)
        );
        assert_eq!(
            (
                r.outcome.items[0].source,
                r.outcome.items[0].action,
                r.outcome.items[0].identity.is_some()
            ),
            (DiscoverySource::OfflineScan, Action::Observed, true)
        );
        assert_eq!(
            r.outcome.items[1].sha256.unwrap().to_string(),
            "b".repeat(64)
        );

        let bad_entries = scan(&format!(
            r#"{{"path":"","sha256":"{a}"}},{{"path":"C:\\a.exe","sha256":"x"}},
               {{"path":"C:\\a.exe","sha256":"{a}","identity":{{"schema":"other"}}}},
               {{"path":"C:\\a.exe","sha256":"{a}","identity":{{"schema":"fileid.v1","content_sha256":"{b}"}}}},
               {{"sha256":"{a}"}},{{"path":"C:\\c.exe"}},{{"path":"C:\\d.exe","sha256":"{a}"}}"#,
            a = sha('a'),
            b = sha('b'),
        ));
        let o = import(bad_entries.as_bytes(), Limits::DEFAULT)
            .unwrap()
            .outcome;
        assert_eq!(
            (
                o.rejected.len(),
                o.rejected[5].at,
                o.items.len(),
                o.items[0].path.as_deref()
            ),
            (6, 6, 1, Some("C:\\d.exe"))
        );
        for (i, needle) in [
            "path",
            "sha256",
            "fileid.v1",
            "another",
            "path is missing",
            "sha256 is missing",
        ]
        .iter()
        .enumerate()
        {
            assert!(o.rejected[i].reason.contains(needle), "{:?}", o.rejected[i]);
        }

        for (doc, what) in [
            ("{}".into(), "not an offline scan"),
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
            let e = import(doc.as_bytes(), Limits::DEFAULT).unwrap_err();
            assert!(e.to_string().contains(what), "{e}");
        }

        let full = format!(
            r#"{{"schema":"{SCAN_SCHEMA}","scanned_at":"2026-11-24T03:15:22Z","device":{{"name":"AIRGAP-02","os":"Windows Server","os_build":"26100","roles":["workstation","build"]}},
                "entries":[{{"path":"C:\\Apps\\tool.exe","sha256":"{}"}}],
                "programs":[{{"name":"Example Suite","version":"2.1.0","publisher":"Example Org","install_location":"C:\\Program Files\\Example"}}],
                "writable_paths":[{{"path":"C:\\Apps\\writable","unreadable":false}}]}}"#,
            sha('a')
        );
        let p = import(full.as_bytes(), Limits::DEFAULT).unwrap();
        assert_eq!(p.device.roles, ["workstation", "build"]);
        assert_eq!(
            (
                p.outcome.programs.len(),
                p.outcome.programs[0].name.as_str(),
                p.outcome.programs[0].device_name.as_deref()
            ),
            (1, "Example Suite", Some("AIRGAP-02"))
        );
        assert_eq!(
            (
                p.writable_paths.len(),
                p.writable_paths[0].path.as_str(),
                p.writable_paths[0].unreadable
            ),
            (1, r"C:\Apps\writable", false)
        );
    }
}
