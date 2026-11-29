//! CSV import (#73): endpoint telemetry exports, through a column profile.
//!
//! A [`Profile`] maps the export's column names to [`Field`]s. The
//! built-in profile, [`Profile::builtin`], is the documented column set:
//!
//! | Column | Field |
//! |---|---|
//! | `Timestamp` | when (RFC 3339 UTC with `Z`, 0 to 9 fraction digits) |
//! | `DeviceId` | the source's device ID |
//! | `DeviceName` | the device's name |
//! | `ActionType` | what happened (see below) |
//! | `FileName` | the file name |
//! | `FolderPath` | its folder (or its full path) |
//! | `SHA1` | the flat SHA-1: evidence only |
//! | `SHA256` | the flat SHA-256 |
//! | `IssuerName` | the signer's issuer name |
//! | `IssuerTBSHash` | the issuer certificate's TBS hash |
//! | `PublisherName` | the signer's publisher name |
//! | `PublisherTBSHash` | the leaf certificate's TBS hash |
//! | `AuthenticodeHash` | the Authenticode SHA-256 |
//! | `PolicyId` | the OS-native policy's ID |
//! | `PolicyName` | its name |
//!
//! Columns may come in any order, column names are matched ASCII
//! case-insensitively, and columns the profile does not name are ignored.
//! `Timestamp`, `ActionType` and at least one of `SHA256` and
//! `AuthenticodeHash` must be columns; the others are optional. A custom
//! profile ([`Profile::from_json`]) maps any column names, with the same
//! requirements.
//!
//! Values are strict: a timestamp, hash or action that does not parse
//! rejects the row with the column and the reason, and so does a row with
//! neither SHA-256 nor Authenticode SHA-256, or the wrong number of cells.
//! Empty cells are absent. `SHA1` is kept as evidence and never used as an
//! identity (ADR 0008, ADR 0017).
//!
//! `ActionType` is read case-insensitively. Values ending in `Audited` (the
//! OS code integrity audit events) are [`Action::Audited`], ending in
//! `Blocked` are [`Action::Blocked`], and `Allowed`, `ProcessCreated`,
//! `ImageLoaded` and values ending in `Allowed` are [`Action::Allowed`].
//! `Observed` is [`Action::Observed`]. Any other value rejects the row.
//!
//! The reader is RFC 4180: comma-separated, `"`-quoted cells with `""` for
//! a quote, CRLF or LF line ends, an optional UTF-8 byte order mark. A
//! line is at most [`MAX_LINE`] bytes and a row at most [`MAX_CELLS`]
//! cells.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{
    Action, DiscoveryItem, DiscoverySource, ImportError, Limits, MAX_NAME_CHARS, MAX_PATH_CHARS,
    Outcome, bounded, check_size, digest, join_path, tbs, text,
};
use crate::events::Timestamp;

/// The longest physical line, in bytes.
pub const MAX_LINE: usize = 256 * 1024;
/// The most cells in a row.
pub const MAX_CELLS: usize = 256;

/// A field an import column can fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// When.
    Timestamp,
    /// The source's device ID.
    DeviceId,
    /// The device's name.
    DeviceName,
    /// What happened.
    ActionType,
    /// The file name.
    FileName,
    /// The folder, or the full path.
    FolderPath,
    /// The flat SHA-1.
    Sha1,
    /// The flat SHA-256.
    Sha256,
    /// The issuer name.
    IssuerName,
    /// The issuer certificate's TBS hash.
    IssuerTbsHash,
    /// The publisher name.
    PublisherName,
    /// The leaf certificate's TBS hash.
    PublisherTbsHash,
    /// The Authenticode SHA-256.
    AuthenticodeHash,
    /// The policy ID.
    PolicyId,
    /// The policy name.
    PolicyName,
}

/// The built-in profile's columns.
const BUILTIN: &[(&str, Field)] = &[
    ("Timestamp", Field::Timestamp),
    ("DeviceId", Field::DeviceId),
    ("DeviceName", Field::DeviceName),
    ("ActionType", Field::ActionType),
    ("FileName", Field::FileName),
    ("FolderPath", Field::FolderPath),
    ("SHA1", Field::Sha1),
    ("SHA256", Field::Sha256),
    ("IssuerName", Field::IssuerName),
    ("IssuerTBSHash", Field::IssuerTbsHash),
    ("PublisherName", Field::PublisherName),
    ("PublisherTBSHash", Field::PublisherTbsHash),
    ("AuthenticodeHash", Field::AuthenticodeHash),
    ("PolicyId", Field::PolicyId),
    ("PolicyName", Field::PolicyName),
];

/// A column mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Lowercase column name to field.
    columns: BTreeMap<String, Field>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileJson {
    columns: BTreeMap<String, Field>,
}

impl Profile {
    /// The documented column set.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            columns: BUILTIN
                .iter()
                .map(|(c, f)| (c.to_ascii_lowercase(), *f))
                .collect(),
        }
    }

    /// A custom profile: `{"columns": {"<column name>": "<field>", ...}}`,
    /// with fields named in `snake_case` (`sha256`, `publisher_tbs_hash`).
    ///
    /// # Errors
    ///
    /// A message when it is not that, maps two columns to one field, or
    /// names a column twice ignoring case.
    pub fn from_json(text: &str) -> Result<Self, String> {
        if text.len() > 64 * 1024 {
            return Err("a profile is at most 64 KiB".to_owned());
        }
        let p: ProfileJson =
            serde_json::from_str(text).map_err(|e| format!("not a column profile: {e}"))?;
        let mut columns = BTreeMap::new();
        let mut fields = std::collections::BTreeSet::new();
        for (c, f) in p.columns {
            if !fields.insert(f) {
                return Err(format!("two columns map to {f:?}"));
            }
            if columns.insert(c.trim().to_ascii_lowercase(), f).is_some() {
                return Err(format!("column {c:?} is named twice"));
            }
        }
        Ok(Self { columns })
    }
}

/// Why a row could not be read.
#[derive(Debug, PartialEq, Eq)]
struct RowError {
    /// The line the row started on.
    line: u64,
    /// Why.
    reason: String,
    /// The whole row was consumed, so the next row starts at a known
    /// boundary and the read can go on.
    recoverable: bool,
}

/// Splits `data` into rows of cells.
struct Rows<'a> {
    data: &'a [u8],
    at: usize,
    line: u64,
}

impl Rows<'_> {
    /// The next row and the line it started on, or why it cannot be read.
    /// A row that is not UTF-8 is consumed whole, so the read can go on; a
    /// malformed row ends the file: its end is not known.
    fn next_row(&mut self) -> Option<Result<(u64, Vec<String>), RowError>> {
        if self.at >= self.data.len() {
            return None;
        }
        let start_line = self.line + 1;
        let fail = |reason: String| {
            Some(Err(RowError {
                line: start_line,
                reason,
                recoverable: false,
            }))
        };
        let mut cells = Vec::new();
        let mut cell: Vec<u8> = Vec::new();
        let mut quoted = false;
        let mut was_quoted = false;
        let line_start = self.at;
        loop {
            let Some(&b) = self.data.get(self.at) else {
                if quoted {
                    return fail("a quoted cell is not closed".to_owned());
                }
                break;
            };
            self.at += 1;
            if self.at - line_start > MAX_LINE {
                return fail(format!("a row is longer than {MAX_LINE} bytes"));
            }
            if quoted {
                if b == b'"' {
                    if self.data.get(self.at) == Some(&b'"') {
                        cell.push(b'"');
                        self.at += 1;
                    } else {
                        quoted = false;
                    }
                } else {
                    if b == b'\n' {
                        self.line += 1;
                    }
                    cell.push(b);
                }
                continue;
            }
            match b {
                b'"' if cell.is_empty() && !was_quoted => {
                    quoted = true;
                    was_quoted = true;
                }
                b'"' => return fail("a quote inside an unquoted cell".to_owned()),
                b',' => {
                    // This separator ends a cell and starts another: both
                    // must fit.
                    if cells.len() + 2 > MAX_CELLS {
                        return fail(format!("more than {MAX_CELLS} cells"));
                    }
                    cells.push(std::mem::take(&mut cell));
                    was_quoted = false;
                }
                b'\n' => break,
                b'\r' if self.data.get(self.at) == Some(&b'\n') => {}
                _ if was_quoted => {
                    return fail("text after a quoted cell".to_owned());
                }
                _ => cell.push(b),
            }
        }
        self.line += 1;
        cells.push(cell);
        let mut out = Vec::with_capacity(cells.len());
        for c in cells {
            match String::from_utf8(c) {
                Ok(s) => out.push(s),
                Err(_) => {
                    return Some(Err(RowError {
                        line: start_line,
                        reason: "not UTF-8".to_owned(),
                        recoverable: true,
                    }));
                }
            }
        }
        Some(Ok((start_line, out)))
    }
}

/// Reads an `ActionType` value.
fn action(raw: &str) -> Option<Action> {
    let l = raw.trim().to_ascii_lowercase();
    if l.ends_with("audited") {
        Some(Action::Audited)
    } else if l.ends_with("blocked") {
        Some(Action::Blocked)
    } else if l.ends_with("allowed") || l == "processcreated" || l == "imageloaded" {
        Some(Action::Allowed)
    } else if l == "observed" {
        Some(Action::Observed)
    } else {
        None
    }
}

fn row(columns: &[Option<Field>], cells: &[String]) -> Result<DiscoveryItem, String> {
    let mut by: BTreeMap<Field, &str> = BTreeMap::new();
    for (f, c) in columns.iter().zip(cells) {
        if let Some(f) = f {
            by.insert(*f, c);
        }
    }
    let get = |f: Field| by.get(&f).copied().unwrap_or("");
    let ts = text(get(Field::Timestamp)).ok_or("Timestamp is empty")?;
    let time =
        Timestamp::parse_utc(ts).map_err(|_| format!("Timestamp {ts:?} is not RFC 3339 UTC"))?;
    let act = text(get(Field::ActionType)).ok_or("ActionType is empty")?;
    let action = action(act).ok_or_else(|| format!("ActionType {act:?} is not known"))?;
    let mut it = DiscoveryItem::new(DiscoverySource::Csv, action);
    it.time = Some(time);
    it.device_id = bounded("DeviceId", get(Field::DeviceId), MAX_NAME_CHARS)?;
    it.device_name = bounded("DeviceName", get(Field::DeviceName), MAX_NAME_CHARS)?;
    let name = bounded("FileName", get(Field::FileName), MAX_NAME_CHARS)?;
    let folder = bounded("FolderPath", get(Field::FolderPath), MAX_PATH_CHARS)?;
    it.path = join_path(folder.as_deref(), name.as_deref());
    if it
        .path
        .as_ref()
        .is_some_and(|p| p.chars().count() > MAX_PATH_CHARS)
    {
        return Err("the path is too long".to_owned());
    }
    it.sha1 = digest("SHA1", get(Field::Sha1))?;
    it.sha256 = digest("SHA256", get(Field::Sha256))?;
    it.authenticode_sha256 = digest("AuthenticodeHash", get(Field::AuthenticodeHash))?;
    it.signer.publisher = bounded("PublisherName", get(Field::PublisherName), MAX_NAME_CHARS)?;
    it.signer.issuer = bounded("IssuerName", get(Field::IssuerName), MAX_NAME_CHARS)?;
    it.signer.publisher_tbs = tbs("PublisherTBSHash", get(Field::PublisherTbsHash))?;
    it.signer.issuer_tbs = tbs("IssuerTBSHash", get(Field::IssuerTbsHash))?;
    it.policy_id = bounded("PolicyId", get(Field::PolicyId), MAX_NAME_CHARS)?;
    it.policy_name = bounded("PolicyName", get(Field::PolicyName), MAX_NAME_CHARS)?;
    if it.key().is_none() {
        return Err(
            "neither SHA256 nor AuthenticodeHash is given (SHA1 alone identifies nothing)"
                .to_owned(),
        );
    }
    Ok(it)
}

/// Imports a CSV export through `profile`.
///
/// # Errors
///
/// [`ImportError`] when the upload is too large, has no header, or the
/// header lacks a required column.
pub fn import(data: &[u8], profile: &Profile, limits: Limits) -> Result<Outcome, ImportError> {
    check_size(data, &limits)?;
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let mut rows = Rows {
        data,
        at: 0,
        line: 0,
    };
    let header = match rows.next_row() {
        Some(Ok((_, h))) => h,
        Some(Err(e)) => {
            return Err(ImportError::Format(format!("the header row: {}", e.reason)));
        }
        None => return Err(ImportError::Format("the file is empty".to_owned())),
    };
    let columns: Vec<Option<Field>> = header
        .iter()
        .map(|h| profile.columns.get(&h.trim().to_ascii_lowercase()).copied())
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for f in columns.iter().flatten() {
        if !seen.insert(*f) {
            return Err(ImportError::Format(format!("two columns map to {f:?}")));
        }
    }
    for (f, name) in [
        (Field::Timestamp, "Timestamp"),
        (Field::ActionType, "ActionType"),
    ] {
        if !seen.contains(&f) {
            return Err(ImportError::Format(format!(
                "the header has no {name} column"
            )));
        }
    }
    if !seen.contains(&Field::Sha256) && !seen.contains(&Field::AuthenticodeHash) {
        return Err(ImportError::Format(
            "the header has neither a SHA256 nor an AuthenticodeHash column".to_owned(),
        ));
    }
    let mut out = Outcome::default();
    while let Some(r) = rows.next_row() {
        let (line, cells) = match r {
            Ok(r) => r,
            Err(e) => {
                out.reject(&limits, e.line, e.reason);
                if e.recoverable {
                    continue;
                }
                break;
            }
        };
        if cells.len() == 1 && cells.first().is_some_and(|c| c.trim().is_empty()) {
            continue;
        }
        if cells.len() != columns.len() {
            out.reject(
                &limits,
                line,
                format!("{} cells, the header has {}", cells.len(), columns.len()),
            );
            continue;
        }
        match row(&columns, &cells) {
            Ok(it) => {
                if !out.keep(&limits, it) {
                    break;
                }
            }
            Err(e) => out.reject(&limits, line, e),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;

    const HEADER: &str = "Timestamp,DeviceId,DeviceName,ActionType,FileName,FolderPath,SHA1,SHA256,IssuerName,IssuerTBSHash,PublisherName,PublisherTBSHash,AuthenticodeHash,PolicyId,PolicyName";

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn good_row() -> String {
        format!(
            "2026-11-24T03:15:22.1234567Z,dev-1,HOST-1,AppControlCodeIntegrityPolicyAudited,tool.exe,\"C:\\Program Files\\Example\",{},{},\"Example CA, Inc\",{},Example Publisher,{},{},{{1111}},Audit base",
            "a".repeat(40),
            sha('B'),
            sha('c'),
            sha('d'),
            sha('e'),
        )
    }

    fn import_builtin(csv: &str) -> Result<Outcome, ImportError> {
        import(csv.as_bytes(), &Profile::builtin(), Limits::DEFAULT)
    }

    #[test]
    fn the_documented_profile_imports() {
        let out = import_builtin(&format!("{HEADER}\r\n{}\r\n", good_row())).unwrap();
        assert!(out.rejected.is_empty(), "{:?}", out.rejected);
        let it = &out.items[0];
        assert_eq!(it.source, DiscoverySource::Csv);
        assert_eq!(it.action, Action::Audited);
        assert_eq!(it.time.unwrap().to_string(), "2026-11-24T03:15:22.123456Z");
        assert_eq!(it.device_id.as_deref(), Some("dev-1"));
        assert_eq!(it.device_name.as_deref(), Some("HOST-1"));
        assert_eq!(
            it.path.as_deref(),
            Some("C:\\Program Files\\Example\\tool.exe")
        );
        assert_eq!(it.sha1.unwrap().to_string(), "a".repeat(40));
        assert_eq!(it.sha256.unwrap().to_string(), "b".repeat(64));
        assert_eq!(it.authenticode_sha256.unwrap().to_string(), "e".repeat(64));
        assert_eq!(it.signer.issuer.as_deref(), Some("Example CA, Inc"));
        assert_eq!(it.signer.publisher_tbs.as_deref(), Some(&*"d".repeat(64)));
        assert_eq!(it.policy_id.as_deref(), Some("{1111}"));
        assert!(it.identity_partial);
    }

    #[test]
    fn column_order_and_case_do_not_matter_and_extra_columns_are_ignored() {
        let csv = format!(
            "extra,sha256,ACTIONTYPE,timestamp\nx,{},ProcessCreated,2026-11-24T03:15:22Z\n",
            sha('1')
        );
        let out = import_builtin(&csv).unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.items[0].action, Action::Allowed);
    }

    #[test]
    fn malformed_rows_are_rejected_with_reasons() {
        let h = "Timestamp,ActionType,SHA256,SHA1,PublisherTBSHash,FileName";
        let s = sha('a');
        let csv = [
            h.to_owned(),
            format!("yesterday,Blocked,{s},,,"),
            format!("2026-11-24T03:15:22Z,Exploded,{s},,,"),
            "2026-11-24T03:15:22Z,Blocked,xyz,,,".to_owned(),
            format!("2026-11-24T03:15:22Z,Blocked,,{},,", "a".repeat(40)),
            format!("2026-11-24T03:15:22Z,Blocked,{s},,abc,"),
            "2026-11-24T03:15:22Z,Blocked,".to_owned() + &s + ",,,a\u{1}b",
            format!("2026-11-24T03:15:22Z,Blocked,{s}"),
            format!("2026-11-24T03:15:22Z,Blocked,{s},,,ok.exe"),
            String::new(),
        ]
        .join("\n");
        let out = import_builtin(&csv).unwrap();
        assert_eq!(out.items.len(), 1);
        let reasons: Vec<(u64, &str)> = out
            .rejected
            .iter()
            .map(|r| (r.at, r.reason.as_str()))
            .collect();
        assert_eq!(reasons.len(), 7);
        assert!(reasons[0].1.contains("Timestamp") && reasons[0].0 == 2);
        assert!(reasons[1].1.contains("ActionType"));
        assert!(reasons[2].1.contains("SHA256"));
        assert!(reasons[3].1.contains("SHA1 alone"));
        assert!(reasons[4].1.contains("PublisherTBSHash"));
        assert!(reasons[5].1.contains("control"));
        assert!(reasons[6].1.contains("cells"));
    }

    #[test]
    fn headers_without_required_columns_are_refused() {
        for (csv, what) in [
            ("", "empty"),
            ("ActionType,SHA256\n", "Timestamp"),
            ("Timestamp,SHA256\n", "ActionType"),
            ("Timestamp,ActionType,SHA1\n", "neither"),
            ("Timestamp,ActionType,SHA256,sha256\n", "two columns"),
            ("\"Timestamp\n", "header"),
        ] {
            let e = import_builtin(csv).unwrap_err();
            assert!(e.to_string().contains(what), "{csv:?}: {e}");
        }
    }

    #[test]
    fn quoting_follows_rfc_4180() {
        let mut r = Rows {
            data: b"a,\"b,\"\"c\"\"\nd\",e\r\nf\n\"x\"y\n",
            at: 0,
            line: 0,
        };
        assert_eq!(
            r.next_row().unwrap().unwrap(),
            (1, vec!["a".into(), "b,\"c\"\nd".into(), "e".into()])
        );
        assert_eq!(r.next_row().unwrap().unwrap(), (3, vec!["f".into()]));
        assert!(r.next_row().unwrap().is_err());
        let mut r = Rows {
            data: b"a\"b\n",
            at: 0,
            line: 0,
        };
        assert!(r.next_row().unwrap().is_err());
        let mut r = Rows {
            data: b"\xff\n",
            at: 0,
            line: 0,
        };
        assert_eq!(
            r.next_row().unwrap(),
            Err(RowError {
                line: 1,
                reason: "not UTF-8".to_owned(),
                recoverable: true,
            })
        );
    }

    #[test]
    fn a_row_is_at_most_max_cells_wide() {
        let row = |commas: usize| {
            let data = ",".repeat(commas);
            let mut r = Rows {
                data: data.as_bytes(),
                at: 0,
                line: 0,
            };
            r.next_row().unwrap().map(|(_, c)| c.len())
        };
        assert_eq!(row(MAX_CELLS - 1), Ok(MAX_CELLS));
        assert!(row(MAX_CELLS).unwrap_err().reason.contains("more than"));
        assert!(row(MAX_CELLS + 1).is_err());
    }

    #[test]
    fn a_row_that_is_not_utf8_is_rejected_at_its_first_line_and_the_read_goes_on() {
        let s = sha('a');
        let mut csv = b"Timestamp,ActionType,SHA256\n".to_vec();
        csv.extend_from_slice(b"2026-11-24T03:15:22Z,Blocked,\xff\n");
        csv.extend_from_slice(format!("2026-11-24T03:15:22Z,Blocked,{s}\n").as_bytes());
        // A quoted cell over two lines, not UTF-8, starting on line 4.
        csv.extend_from_slice(b"2026-11-24T03:15:22Z,Blocked,\"\xff\n\"\n");
        csv.extend_from_slice(format!("2026-11-24T03:15:23Z,Allowed,{s}\n").as_bytes());
        let out = import(&csv, &Profile::builtin(), Limits::DEFAULT).unwrap();
        let rejected: Vec<(u64, &str)> = out
            .rejected
            .iter()
            .map(|r| (r.at, r.reason.as_str()))
            .collect();
        assert_eq!(rejected, [(2, "not UTF-8"), (4, "not UTF-8")]);
        assert_eq!(out.items.len(), 2);
        assert_eq!(out.items[1].action, Action::Allowed);
    }

    #[test]
    fn a_broken_row_ends_the_read_and_is_reported() {
        let csv = format!(
            "Timestamp,ActionType,SHA256\n2026-11-24T03:15:22Z,Blocked,\"{}\n",
            sha('a')
        );
        let out = import_builtin(&csv).unwrap();
        assert!(out.items.is_empty());
        assert_eq!(out.rejected_total, 1);
        assert_eq!(out.rejected[0].at, 2);
    }

    #[test]
    fn custom_profiles_map_any_names() {
        let p = Profile::from_json(
            r#"{"columns": {"When": "timestamp", "What": "action_type", "Hash": "sha256", "Host": "device_name"}}"#,
        )
        .unwrap();
        let csv = format!(
            "Host,When,What,Hash\r\nh,2026-11-24T03:15:22Z,Observed,{}\r\n",
            sha('f')
        );
        let out = import(csv.as_bytes(), &p, Limits::DEFAULT).unwrap();
        assert_eq!(out.items[0].action, Action::Observed);
        assert_eq!(out.items[0].device_name.as_deref(), Some("h"));
        assert!(Profile::from_json(r#"{"columns": {"a": "sha256", "b": "sha256"}}"#).is_err());
        assert!(Profile::from_json(r#"{"columns": {"a": "sha256", "A": "sha1"}}"#).is_err());
        assert!(Profile::from_json(r#"{"columns": {"a": "nope"}}"#).is_err());
        assert!(Profile::from_json(&"x".repeat(70_000)).is_err());
    }

    #[test]
    fn limits_hold() {
        let csv = format!("{HEADER}\n{}\n{}\n", good_row(), good_row());
        let out = import(
            csv.as_bytes(),
            &Profile::builtin(),
            Limits {
                max_items: 1,
                max_rejected_listed: 0,
                ..Limits::DEFAULT
            },
        )
        .unwrap();
        assert_eq!(out.items.len(), 1);
        assert!(out.truncated);
        assert_eq!(
            import(
                csv.as_bytes(),
                &Profile::builtin(),
                Limits {
                    max_bytes: 3,
                    ..Limits::DEFAULT
                }
            ),
            Err(ImportError::TooLarge(csv.len()))
        );
        let bad = "Timestamp,ActionType,SHA256\nx,y,z\nx,y,z\n";
        let out = import(
            bad.as_bytes(),
            &Profile::builtin(),
            Limits {
                max_rejected_listed: 1,
                ..Limits::DEFAULT
            },
        )
        .unwrap();
        assert_eq!((out.rejected.len(), out.rejected_total), (1, 2));
    }
}
