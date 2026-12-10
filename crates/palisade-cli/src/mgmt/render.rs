//! Output of management-API responses: table, JSON, YAML, NDJSON, CSV and
//! IDs, with client-side `--filter`, `--sort`, `--limit` and `--fields`.
//!
//! `--output json` and `--output yaml` print the raw API shape, so scripts
//! see the documented response. When `--filter`, `--sort` or `--limit`
//! narrow a list, only the list inside the response is replaced.

use std::cmp::Ordering;
use std::fmt::Write as _;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Failure;
use crate::output::{self, Format, escape};

/// How `pal` prints a response (`--output`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Aligned columns for lists, `key: value` lines for one object.
    Table,
    /// The raw API response as JSON.
    Json,
    /// The raw API response as YAML.
    Yaml,
    /// One compact JSON object per line.
    Ndjson,
    /// Comma-separated values with a header row.
    Csv,
    /// Only the ID of each object, one per line.
    Id,
}

/// The widest a table cell gets before it is shortened with `…`.
const MAX_CELL: usize = 48;

/// How to narrow and print a list.
#[derive(Debug, Default)]
pub struct View<'a> {
    pub fields: &'a [String],
    pub filter: &'a [String],
    pub sort: Option<&'a str>,
    pub limit: Option<usize>,
}

/// The value at a dotted path such as `request.id`.
pub fn get_path<'v>(value: &'v Value, path: &str) -> Option<&'v Value> {
    path.split('.')
        .try_fold(value, |v, key| v.as_object().and_then(|o| o.get(key)))
}

/// A value as one table or CSV cell, terminal-safe.
fn cell(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => escape(s),
        Some(other @ (Value::Array(_) | Value::Object(_))) => escape(&other.to_string()),
        Some(other) => other.to_string(),
    }
}

/// The ID of an object: `id`, then `device_id`, then `request.id`, then
/// the first field ending in `_id`.
fn id_of(value: &Value) -> String {
    for path in ["id", "device_id", "request.id"] {
        if let Some(v) = get_path(value, path).filter(|v| !v.is_null()) {
            return cell(Some(v));
        }
    }
    value
        .as_object()
        .and_then(|o| o.iter().find(|(k, _)| k.ends_with("_id")))
        .map(|(_, v)| cell(Some(v)))
        .unwrap_or_default()
}

enum Test {
    Eq(String),
    Ne(String),
    Contains(String),
}

fn parse_filter(raw: &str) -> Result<(String, Test), Failure> {
    let parsed = if let Some((k, v)) = raw.split_once("!=") {
        (k, Test::Ne(v.to_owned()))
    } else if let Some((k, v)) = raw.split_once('~') {
        (k, Test::Contains(v.to_owned()))
    } else if let Some((k, v)) = raw.split_once('=') {
        (k, Test::Eq(v.to_owned()))
    } else {
        return Err(Failure::usage(format!(
            "invalid --filter `{raw}`: use FIELD=VALUE, FIELD!=VALUE or FIELD~TEXT"
        )));
    };
    if parsed.0.is_empty() {
        return Err(Failure::usage(format!(
            "invalid --filter `{raw}`: empty field"
        )));
    }
    Ok((parsed.0.to_owned(), parsed.1))
}

fn compare(a: Option<&Value>, b: Option<&Value>) -> Ordering {
    match (a, b) {
        (Some(Value::Number(x)), Some(Value::Number(y))) => x
            .as_f64()
            .partial_cmp(&y.as_f64())
            .unwrap_or(Ordering::Equal),
        _ => cell(a).cmp(&cell(b)),
    }
}

/// Whether `item` passes every `--filter` expression.
pub fn matches(item: &Value, filter: &[String]) -> Result<bool, Failure> {
    for raw in filter {
        let (field, test) = parse_filter(raw)?;
        let text = cell(get_path(item, &field));
        let ok = match test {
            Test::Eq(v) => text == v,
            Test::Ne(v) => text != v,
            Test::Contains(v) => text.contains(v.as_str()),
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `items` narrowed by `view`, and whether anything changed.
fn narrow<'v>(items: &'v [Value], view: &View) -> Result<(Vec<&'v Value>, bool), Failure> {
    let mut out = Vec::new();
    for item in items {
        if matches(item, view.filter)? {
            out.push(item);
        }
    }
    if let Some(sort) = view.sort {
        let (field, descending) = match sort.strip_prefix('-') {
            Some(f) => (f, true),
            None => (sort, false),
        };
        out.sort_by(|a, b| {
            let o = compare(get_path(a, field), get_path(b, field));
            if descending { o.reverse() } else { o }
        });
    }
    if let Some(limit) = view.limit {
        out.truncate(limit);
    }
    let changed = !view.filter.is_empty() || view.sort.is_some() || view.limit.is_some();
    Ok((out, changed))
}

/// The columns of a table or CSV: `--fields`, else the command's defaults
/// that appear in the data, else the scalar fields of the first object.
fn columns(items: &[&Value], view: &View, defaults: &[&str]) -> Vec<String> {
    if !view.fields.is_empty() {
        return view.fields.to_vec();
    }
    let present: Vec<String> = defaults
        .iter()
        .filter(|d| items.iter().any(|i| get_path(i, d).is_some()))
        .map(|d| (*d).to_owned())
        .collect();
    if !present.is_empty() {
        return present;
    }
    items
        .first()
        .and_then(|i| i.as_object())
        .map(|o| {
            o.iter()
                .filter(|(_, v)| !v.is_array() && !v.is_object())
                .map(|(k, _)| k.clone())
                .take(8)
                .collect()
        })
        .unwrap_or_default()
}

fn shorten(text: String) -> String {
    if text.chars().count() <= MAX_CELL {
        return text;
    }
    let mut s: String = text.chars().take(MAX_CELL - 1).collect();
    s.push('…');
    s
}

fn table(items: &[&Value], cols: &[String]) -> String {
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|item| {
            cols.iter()
                .map(|c| shorten(cell(get_path(item, c))))
                .collect()
        })
        .collect();
    let header: Vec<String> = cols.iter().map(|c| escape(c).to_uppercase()).collect();
    let widths: Vec<usize> = (0..cols.len())
        .map(|i| {
            rows.iter()
                .filter_map(|r| r.get(i))
                .chain(header.get(i))
                .map(|s| s.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for row in std::iter::once(&header).chain(rows.iter()) {
        let mut line = String::new();
        for (i, text) in row.iter().enumerate() {
            let width = widths.get(i).copied().unwrap_or(0);
            if i + 1 == row.len() {
                line.push_str(text);
            } else {
                let _ = write!(line, "{text:<width$}  ");
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// One CSV field, quoted when needed. A text cell that a spreadsheet would
/// run as a formula gets a leading `'`.
fn csv_field(value: Option<&Value>) -> String {
    let mut text = cell(value);
    if matches!(value, Some(Value::String(_))) && text.starts_with(['=', '+', '-', '@', '\t', '\r'])
    {
        text.insert(0, '\'');
    }
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

fn csv(items: &[&Value], cols: &[String]) -> String {
    let mut out = cols
        .iter()
        .map(|c| csv_field(Some(&Value::String(c.clone()))))
        .collect::<Vec<_>>()
        .join(",");
    out.push('\n');
    for item in items {
        let row: Vec<String> = cols.iter().map(|c| csv_field(get_path(item, c))).collect();
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

/// Renders one object.
pub fn object(value: &Value, format: OutputFormat, fields: &[String]) -> String {
    match format {
        OutputFormat::Json => output::render(value, Format::Json, false),
        OutputFormat::Yaml => output::render(value, Format::Yaml, false),
        OutputFormat::Ndjson => output::render(value, Format::Json, true),
        OutputFormat::Id => format!("{}\n", id_of(value)),
        OutputFormat::Csv | OutputFormat::Table if !fields.is_empty() => {
            let view = View {
                fields,
                ..View::default()
            };
            let items = [value];
            let cols = columns(&items, &view, &[]);
            if format == OutputFormat::Csv {
                csv(&items, &cols)
            } else {
                cols.iter()
                    .map(|c| format!("{}: {}\n", escape(c), cell(get_path(value, c))))
                    .collect()
            }
        }
        OutputFormat::Csv => {
            let items = [value];
            let cols = columns(&items, &View::default(), &[]);
            csv(&items, &cols)
        }
        OutputFormat::Table => output::render(value, Format::Table, false),
    }
}

/// Renders the list under `key` in `raw` (or `raw` itself when it is an
/// array).
pub fn list(
    raw: &Value,
    key: &str,
    defaults: &[&str],
    format: OutputFormat,
    view: &View,
) -> Result<String, Failure> {
    let items = match raw {
        Value::Array(a) => a.as_slice(),
        other => other
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(|| Failure::generic(format!("the server response has no `{key}` list")))?,
    };
    let (kept, changed) = narrow(items, view)?;
    let reshaped = || -> Value {
        let list = Value::Array(kept.iter().map(|v| (*v).clone()).collect());
        match raw {
            Value::Object(o) if changed => {
                let mut o = o.clone();
                o.insert(key.to_owned(), list);
                Value::Object(o)
            }
            Value::Array(_) if changed => list,
            other => other.clone(),
        }
    };
    Ok(match format {
        OutputFormat::Json => output::render(&reshaped(), Format::Json, false),
        OutputFormat::Yaml => output::render(&reshaped(), Format::Yaml, false),
        OutputFormat::Ndjson => kept
            .iter()
            .map(|v| output::render(v, Format::Json, true))
            .collect(),
        OutputFormat::Id => kept.iter().map(|v| format!("{}\n", id_of(v))).collect(),
        OutputFormat::Csv => csv(&kept, &columns(&kept, view, defaults)),
        OutputFormat::Table => table(&kept, &columns(&kept, view, defaults)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn data() -> Value {
        json!({"devices": [
            {"device_id": "b", "hostname": "beta", "seen": 2},
            {"device_id": "a", "hostname": "=cmd|' /C calc'!A0", "seen": 10},
            {"device_id": "c", "hostname": "gamma,inc", "seen": 1},
        ], "total": 3})
    }

    #[test]
    fn table_uses_defaults_and_aligns_columns() {
        let out = list(
            &data(),
            "devices",
            &["device_id", "seen", "missing"],
            OutputFormat::Table,
            &View::default(),
        )
        .unwrap();
        assert_eq!(
            out,
            "DEVICE_ID  SEEN\nb          2\na          10\nc          1\n"
        );
    }

    #[test]
    fn filter_sort_and_limit_narrow_the_raw_shape() {
        let filter = vec!["seen!=1".to_owned()];
        let view = View {
            filter: &filter,
            sort: Some("-seen"),
            limit: Some(1),
            ..View::default()
        };
        let out = list(&data(), "devices", &[], OutputFormat::Json, &view).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["total"], 3, "other fields are kept");
        assert_eq!(
            v["devices"],
            json!([{"device_id": "a", "hostname": "=cmd|' /C calc'!A0", "seen": 10}])
        );
        let ids = list(&data(), "devices", &[], OutputFormat::Id, &view).unwrap();
        assert_eq!(ids, "a\n");
    }

    #[test]
    fn unchanged_json_is_the_raw_response() {
        let out = list(
            &data(),
            "devices",
            &[],
            OutputFormat::Json,
            &View::default(),
        )
        .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), data());
    }

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let fields = vec!["device_id".to_owned(), "hostname".to_owned()];
        let view = View {
            fields: &fields,
            ..View::default()
        };
        let out = list(&data(), "devices", &[], OutputFormat::Csv, &view).unwrap();
        assert_eq!(
            out,
            "device_id,hostname\nb,beta\na,'=cmd|' /C calc'!A0\nc,\"gamma,inc\"\n"
        );
    }

    #[test]
    fn ndjson_and_yaml_round_trip() {
        let out = list(
            &data(),
            "devices",
            &[],
            OutputFormat::Ndjson,
            &View::default(),
        )
        .unwrap();
        let lines: Vec<Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1]["device_id"], "a");
        let yaml = object(&json!({"id": "x", "n": 1}), OutputFormat::Yaml, &[]);
        assert_eq!(yaml, "---\n\"id\": \"x\"\n\"n\": 1\n");
    }

    #[test]
    fn terminal_control_characters_are_escaped_in_tables() {
        let v = json!({"items": [{"id": "x\u{1b}[2J\u{202e}"}]});
        let out = list(&v, "items", &["id"], OutputFormat::Table, &View::default()).unwrap();
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{202e}'),
            "{out}"
        );
    }

    #[test]
    fn bad_filters_are_usage_errors() {
        let filter = vec!["novalue".to_owned()];
        let view = View {
            filter: &filter,
            ..View::default()
        };
        let err = list(&data(), "devices", &[], OutputFormat::Table, &view).unwrap_err();
        assert_eq!(err.code, crate::exit::USAGE);
    }
}
