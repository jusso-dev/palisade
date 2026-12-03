//! osquery import (#73): results from `file`, `hash`, `authenticode`, `processes` and `programs` tables.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::{
    Action, DiscoveryItem, DiscoverySource, ImportError, InstalledProgram, Limits, MAX_NAME_CHARS,
    MAX_PATH_CHARS, Outcome, bounded, check_size, digest, join_path, text,
};
use crate::events::Timestamp;

/// The longest line of logger output, in bytes.
pub const MAX_LINE: usize = 4 * 1024 * 1024;
/// The most columns in a row.
pub const MAX_COLUMNS: usize = 256;

struct Row {
    at: u64,
    device: Option<String>,
    time: Option<Timestamp>,
    columns: BTreeMap<String, String>,
}

fn columns(v: &Value) -> Result<BTreeMap<String, String>, String> {
    let Value::Object(m) = v else {
        return Err("a row is not an object".to_owned());
    };
    if m.len() > MAX_COLUMNS {
        return Err(format!("more than {MAX_COLUMNS} columns"));
    }
    let mut out = BTreeMap::new();
    for (k, v) in m {
        let s = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Null => String::new(),
            Value::Bool(b) => b.to_string(),
            _ => return Err(format!("column {k:?} is not a value")),
        };
        out.insert(k.to_ascii_lowercase(), s);
    }
    Ok(out)
}

fn unix_time(m: &Map<String, Value>) -> Option<Timestamp> {
    let secs = match m.get("unixTime")? {
        Value::Number(n) => n.as_i64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    Timestamp::from_unix_micros(secs.checked_mul(1_000_000)?)
}

fn logger_line(line: &[u8], at: u64, out: &mut Outcome, limits: &Limits, acc: &mut Acc<'_>) {
    let v: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(e) => return out.reject(limits, at, format!("not JSON: {e}")),
    };
    let Value::Object(m) = &v else {
        return out.reject(limits, at, "not a result object");
    };
    let device = m
        .get("hostIdentifier")
        .and_then(Value::as_str)
        .and_then(text)
        .map(str::to_owned);
    let time = unix_time(m);
    let mut push = |cols: &Value, out: &mut Outcome| match columns(cols) {
        Ok(c) => acc.add(
            &Row {
                at,
                device: device.clone(),
                time,
                columns: c,
            },
            out,
            limits,
        ),
        Err(e) => out.reject(limits, at, e),
    };
    if let Some(cols) = m.get("columns") {
        if m.get("action").and_then(Value::as_str) == Some("removed") {
            out.skipped = out.skipped.saturating_add(1);
        } else {
            push(cols, out);
        }
    } else if let Some(Value::Array(snapshot)) = m.get("snapshot") {
        snapshot.iter().for_each(|r| push(r, out));
    } else if let Some(Value::Object(diff)) = m.get("diffResults") {
        if let Some(Value::Array(added)) = diff.get("added") {
            added.iter().for_each(|r| push(r, out));
        }
        if let Some(Value::Array(removed)) = diff.get("removed") {
            out.skipped = out
                .skipped
                .saturating_add(u64::try_from(removed.len()).unwrap_or(u64::MAX));
        }
    } else {
        out.reject(limits, at, "no columns, snapshot or diffResults");
    }
}

#[derive(Default)]
struct Facts {
    first_at: u64,
    item: Option<DiscoveryItem>,
}

struct Acc<'a> {
    device: Option<&'a str>,
    by: BTreeMap<(Option<String>, String), Facts>,
    loose: Vec<(u64, DiscoveryItem)>,
}

impl Acc<'_> {
    fn add(&mut self, r: &Row, out: &mut Outcome, limits: &Limits) {
        match read_row(r, self.device) {
            Ok(Read::Program(p)) => {
                if out.programs.len() < limits.max_items {
                    out.programs.push(p);
                } else {
                    out.truncated = true;
                }
            }
            Ok(Read::Item(it)) => match it.path.as_ref().map(|p| p.to_lowercase()) {
                Some(p) => {
                    let f = self.by.entry((it.device_name.clone(), p)).or_insert(Facts {
                        first_at: r.at,
                        item: None,
                    });
                    match f.item.as_mut() {
                        Some(into) => merge(into, *it),
                        None => f.item = Some(*it),
                    }
                }
                None => self.loose.push((r.at, *it)),
            },
            Err(e) => out.reject(limits, r.at, e),
        }
    }
}

fn merge(into: &mut DiscoveryItem, from: DiscoveryItem) {
    into.sha256 = into.sha256.or(from.sha256);
    into.sha1 = into.sha1.or(from.sha1);
    into.time = into.time.max(from.time);
    if into.signer.is_empty() {
        into.signer = from.signer;
    }
    if from.action == Action::Allowed {
        into.action = Action::Allowed;
    }
    into.process_path = into.process_path.take().or(from.process_path);
}

enum Read {
    Item(Box<DiscoveryItem>),
    Program(InstalledProgram),
}

fn read_row(r: &Row, device: Option<&str>) -> Result<Read, String> {
    let get = |k: &str| r.columns.get(k).map_or("", String::as_str);
    let device_name = match r.device.as_deref().or(device) {
        Some(d) => bounded("hostIdentifier", d, MAX_NAME_CHARS)?,
        None => None,
    };
    let path = match bounded("path", get("path"), MAX_PATH_CHARS)? {
        Some(p) => Some(p),
        None => join_path(
            bounded("directory", get("directory"), MAX_PATH_CHARS)?.as_deref(),
            bounded("filename", get("filename"), MAX_NAME_CHARS)?.as_deref(),
        ),
    };
    if path
        .as_ref()
        .is_some_and(|p| p.chars().count() > MAX_PATH_CHARS)
    {
        return Err(format!(
            "the path (directory and filename) is longer than {MAX_PATH_CHARS} characters"
        ));
    }
    let sha256 = digest("sha256", get("sha256"))?;
    if path.is_none()
        && sha256.is_none()
        && text(get("name")).is_some()
        && [
            "version",
            "publisher",
            "install_location",
            "identifying_number",
        ]
        .iter()
        .any(|k| text(get(k)).is_some())
    {
        return Ok(Read::Program(InstalledProgram {
            device_name,
            name: bounded("name", get("name"), MAX_NAME_CHARS)?.unwrap_or_default(),
            version: bounded("version", get("version"), MAX_NAME_CHARS)?,
            publisher: bounded("publisher", get("publisher"), MAX_NAME_CHARS)?,
            install_location: bounded("install_location", get("install_location"), MAX_PATH_CHARS)?,
        }));
    }
    let ran = text(get("pid")).is_some() || text(get("cmdline")).is_some();
    let mut it = DiscoveryItem::new(
        DiscoverySource::Osquery,
        if ran {
            Action::Allowed
        } else {
            Action::Observed
        },
    );
    it.time = r.time;
    it.device_name = device_name;
    it.path = path;
    it.sha256 = sha256;
    it.sha1 = digest("sha1", get("sha1"))?;
    if get("result").trim().eq_ignore_ascii_case("trusted") {
        it.signer.publisher = bounded("subject_name", get("subject_name"), MAX_NAME_CHARS)?;
        it.signer.issuer = bounded("issuer_name", get("issuer_name"), MAX_NAME_CHARS)?;
    }
    if it.path.is_none() && it.sha256.is_none() {
        return Err("the row names no file (no path or sha256)".to_owned());
    }
    Ok(Read::Item(Box::new(it)))
}

/// Imports osquery results.
pub fn import(data: &[u8], device: Option<&str>, limits: Limits) -> Result<Outcome, ImportError> {
    check_size(data, &limits)?;
    let mut out = Outcome::default();
    let mut acc = Acc {
        device,
        by: BTreeMap::new(),
        loose: Vec::new(),
    };
    let trimmed = data.trim_ascii_start();
    if trimmed.starts_with(b"[") {
        let Value::Array(list) = serde_json::from_slice(trimmed)
            .map_err(|e| ImportError::Format(format!("not an osquery JSON export: {e}")))?
        else {
            return Err(ImportError::Format("not an osquery JSON export".to_owned()));
        };
        for (i, r) in list.iter().enumerate() {
            let at = u64::try_from(i).unwrap_or(u64::MAX).saturating_add(1);
            match columns(r) {
                Ok(c) => acc.add(
                    &Row {
                        at,
                        device: None,
                        time: None,
                        columns: c,
                    },
                    &mut out,
                    &limits,
                ),
                Err(e) => out.reject(&limits, at, e),
            }
        }
    } else {
        for (i, line) in data.split(|b| *b == b'\n').enumerate() {
            let at = u64::try_from(i).unwrap_or(u64::MAX).saturating_add(1);
            let line = line.trim_ascii();
            if line.is_empty() {
                continue;
            }
            if line.len() > MAX_LINE {
                out.reject(
                    &limits,
                    at,
                    format!("a line is longer than {MAX_LINE} bytes"),
                );
            } else {
                logger_line(line, at, &mut out, &limits, &mut acc);
            }
        }
    }
    let mut items: Vec<(u64, DiscoveryItem)> = acc
        .by
        .into_values()
        .filter_map(|f| Some((f.first_at, f.item?)))
        .chain(acc.loose)
        .collect();
    items.sort_by_key(|(at, _)| *at);
    for (at, it) in items {
        if it.key().is_none() {
            out.reject(
                &limits,
                at,
                "no sha256 for this file (sha1 alone identifies nothing)",
            );
        } else if !out.keep(&limits, it) {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn osqueryi_and_logger_merge_import() {
        let json = format!(
            r#"[{{"path":"C:\\Tools\\tool.exe","sha256":"{}","sha1":"{}","subject_name":"Example Publisher","issuer_name":"Example CA","result":"trusted"}},
                {{"path":"C:\\Tools\\other.exe","sha256":"{}","result":"untrusted","subject_name":"Fake"}}]"#,
            sha('A'),
            "1".repeat(40),
            sha('b'),
        );
        let out = import(json.as_bytes(), Some("HOST-9"), Limits::DEFAULT).unwrap();
        assert!(out.rejected.is_empty() && out.items.len() == 2);
        let it = &out.items[0];
        assert_eq!(
            (
                it.source,
                it.action,
                it.device_name.as_deref(),
                it.signer.publisher.as_deref()
            ),
            (
                DiscoverySource::Osquery,
                Action::Observed,
                Some("HOST-9"),
                Some("Example Publisher")
            )
        );
        assert_eq!(it.sha256.unwrap().to_string(), "a".repeat(64));
        assert!(it.time.is_none() && out.items[1].signer.is_empty());

        let lines = [
            format!(r#"{{"name":"hashes","hostIdentifier":"host-1","unixTime":1764000000,"action":"added","columns":{{"path":"C:\\a.exe","sha256":"{}"}}}}"#, sha('c')),
            r#"{"name":"sigs","hostIdentifier":"host-1","unixTime":"1764000001","snapshot":[{"path":"c:\\A.EXE","result":"trusted","subject_name":"P","issuer_name":"I"}]}"#.into(),
            r#"{"name":"procs","hostIdentifier":"host-1","unixTime":1764000002,"diffResults":{"added":[{"pid":"42","path":"C:\\a.exe","cmdline":"a.exe /x"}],"removed":[{"pid":"1"}]}}"#.into(),
            r#"{"name":"gone","hostIdentifier":"host-1","action":"removed","columns":{"path":"C:\\b.exe"}}"#.into(),
            r#"{"name":"apps","hostIdentifier":"host-1","snapshot":[{"name":"Example App","version":"1.0","publisher":"Example"}]}"#.into(),
        ];
        let out = import(lines.join("\n").as_bytes(), None, Limits::DEFAULT).unwrap();
        assert!(out.rejected.is_empty() && out.items.len() == 1);
        let it = &out.items[0];
        assert_eq!(
            (
                it.action,
                it.device_name.as_deref(),
                it.signer.publisher.as_deref()
            ),
            (Action::Allowed, Some("host-1"), Some("P"))
        );
        assert_eq!(
            (
                it.time.unwrap().unix_micros(),
                out.skipped,
                out.programs.len(),
                out.programs[0].name.as_str()
            ),
            (1_764_000_002_000_000, 2, 1, "Example App")
        );
    }

    #[test]
    fn rejects_bad_rows_caps_paths_merges_in_order_and_enforces_limits() {
        let lines = [
            "not json",
            "[1]",
            r#"{"hostIdentifier":"h"}"#,
            r#"{"columns":{"path":{"nested":1}}}"#,
            r#"{"columns":{"path":"C:\\x.exe","sha1":"1111111111111111111111111111111111111111"}}"#,
            r#"{"columns":{"sha256":"zz"}}"#,
            r#"{"columns":{"pid":"3"}}"#,
        ];
        let out = import(lines.join("\n").as_bytes(), None, Limits::DEFAULT).unwrap();
        assert!(out.items.is_empty() && out.rejected.len() == 7);
        for (i, needle) in [
            "not JSON",
            "not a result",
            "no columns",
            "not a value",
            "sha256",
            "names no file",
            "sha1 alone",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                out.rejected[i].reason.contains(needle),
                "{:?}",
                out.rejected[i]
            );
        }

        let row = |n| {
            format!(
                r#"[{{"directory":"C:\\{}","filename":"a.exe","sha256":"{}"}}]"#,
                "d".repeat(n),
                sha('a')
            )
        };
        let fits = MAX_PATH_CHARS - 9;
        let ok = import(row(fits).as_bytes(), None, Limits::DEFAULT).unwrap();
        assert!(
            ok.rejected.is_empty()
                && ok.items[0].path.as_ref().unwrap().chars().count() == MAX_PATH_CHARS
        );
        let too_long = import(row(fits + 1).as_bytes(), None, Limits::DEFAULT).unwrap();
        assert!(too_long.items.is_empty() && too_long.rejected[0].reason.contains("path"));

        let ordered = [
            r#"{"hostIdentifier":"h","columns":{"path":"C:\\b.exe","pid":"1"}}"#.into(),
            format!(
                r#"{{"hostIdentifier":"h","columns":{{"path":"C:\\a.exe","sha256":"{}"}}}}"#,
                sha('a')
            ),
            format!(
                r#"{{"hostIdentifier":"h","columns":{{"path":"c:\\B.EXE","sha256":"{}"}}}}"#,
                sha('b')
            ),
        ];
        let out = import(ordered.join("\n").as_bytes(), None, Limits::DEFAULT).unwrap();
        let got: Vec<_> = out
            .items
            .iter()
            .map(|i| (i.sha256.unwrap().to_string(), i.action))
            .collect();
        assert_eq!(
            got,
            [(sha('b'), Action::Allowed), (sha('a'), Action::Observed)]
        );

        assert!(import(b"[1,", None, Limits::DEFAULT).is_err());
        let wide: String = (0..=MAX_COLUMNS)
            .map(|i| format!("\"c{i}\":\"x\""))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            import(format!("[{{{wide}}}]").as_bytes(), None, Limits::DEFAULT)
                .unwrap()
                .rejected[0]
                .reason
                .contains("columns")
        );
        let rows: Vec<_> = ['1', '2', '3']
            .iter()
            .map(|c| format!(r#"{{"path":"C:\\{c}.exe","sha256":"{}"}}"#, sha(*c)))
            .collect();
        let cap = import(
            format!("[{}]", rows.join(",")).as_bytes(),
            None,
            Limits {
                max_items: 2,
                ..Limits::DEFAULT
            },
        )
        .unwrap();
        assert!(cap.items.len() == 2 && cap.truncated);
        assert_eq!(
            import(
                b"[]",
                None,
                Limits {
                    max_bytes: 1,
                    ..Limits::DEFAULT
                }
            ),
            Err(ImportError::TooLarge(2))
        );
    }
}
