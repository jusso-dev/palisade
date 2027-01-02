//! Import of generic rule lists (#194): CSV (RFC 4180, UTF-8 with or
//! without a byte order mark, delimiter detected), a JSON array of
//! objects, NDJSON, and one-hash-per-line IOC lists.
//!
//! Each row becomes one rule in the target rule set. Columns are mapped to
//! rule fields by a [`ColumnMap`], or by their header when it is one of
//! the known names (`sha256`, `hash`, `path`, `publisher`, `product`,
//! `filename`, `version`, `action`, `name`, `comment`, `owner`, `ticket`,
//! `review_by`, `expires`). Each row is validated (hash length and digits,
//! path syntax, publisher name); an invalid row is reported with its
//! number and reason, and either skipped or fails the import.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::legacy_xml::publisher_criterion;
use super::{
    DraftBuilder, DraftRule, Fidelity, ImportError, ImportOptions, ImportOutcome, SourceFormat,
    sha256_hex,
};
use crate::model::{Action, Criterion, Date, Field, Match, Mode, Operator, RuleSetKind, Timestamp};
use crate::native::ci::translate::parse_flexible_version;

/// Most rows one list may hold: the model's rule limit.
pub const MAX_ROWS: usize = crate::model::limits::MAX_RULES_PER_POLICY;

/// A rule field a column can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    /// A hash; its kind is told by its length (SHA-256, SHA-1, MD5, ...).
    Hash,
    /// A SHA-256 Authenticode hash.
    AuthenticodeSha256,
    /// A full path or wildcard pattern.
    Path,
    /// A publisher: a common name or a distinguished name.
    Publisher,
    /// A product name.
    Product,
    /// An original file name.
    Filename,
    /// The lowest file version.
    Version,
    /// The highest file version.
    MaxVersion,
    /// `allow` or `deny` (or `block`).
    Action,
    /// The rule's name.
    Name,
    /// A comment or justification.
    Comment,
    /// The owner.
    Owner,
    /// A ticket reference.
    Ticket,
    /// The review date (`YYYY-MM-DD`).
    ReviewBy,
    /// The expiry (`YYYY-MM-DD` or an RFC 3339 date-time).
    Expires,
    /// The column is ignored.
    Ignore,
}

impl Column {
    /// The column a known header names.
    #[must_use]
    pub fn from_header(h: &str) -> Option<Self> {
        let k: String = h
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c == ' ' || c == '-' { '_' } else { c })
            .collect();
        Some(match k.as_str() {
            "sha256" | "sha_256" | "hash" | "sha1" | "md5" | "file_hash" | "filehash"
            | "sha384" | "sha512" => Self::Hash,
            "authenticode_sha256" | "authenticode" => Self::AuthenticodeSha256,
            "path" | "file_path" | "filepath" | "full_path" => Self::Path,
            "publisher" | "signer" | "publisher_name" | "subject" => Self::Publisher,
            "product" | "product_name" => Self::Product,
            "filename" | "file_name" | "original_filename" | "binary_name" => Self::Filename,
            "version" | "min_version" | "minimum_version" => Self::Version,
            "max_version" | "maximum_version" => Self::MaxVersion,
            "action" | "type" | "disposition" => Self::Action,
            "name" | "rule_name" | "title" => Self::Name,
            "comment" | "description" | "justification" | "notes" => Self::Comment,
            "owner" => Self::Owner,
            "ticket" | "ticket_ref" | "change" => Self::Ticket,
            "review_by" | "review" => Self::ReviewBy,
            "expires" | "expires_at" | "expiry" => Self::Expires,
            _ => return None,
        })
    }
}

/// An explicit header-to-column mapping (`--map map.yaml`): every header
/// named here takes this column, and the rest are auto-detected.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnMap {
    /// Header name (case-insensitive) to column.
    #[serde(default)]
    pub columns: BTreeMap<String, Column>,
}

/// Where the imported rows go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListTarget {
    /// The rule set's name.
    pub rule_set: String,
    /// `Allowlist` or `Blocklist`; rows of the other action are rejected.
    pub kind: RuleSetKind,
}

/// Options for a list import.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListOptions {
    /// The column mapping.
    pub map: ColumnMap,
    /// Skip invalid rows (reported) instead of failing the import.
    pub skip_invalid: bool,
    /// The target rule set. Unset means an allowlist named after the
    /// source, or a blocklist for a hash list.
    pub target: Option<ListTarget>,
    /// The format. Unset means detected from the content.
    pub format: Option<SourceFormat>,
}

/// One invalid row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowError {
    /// The 1-based row number (the header is row 1 in CSV).
    pub row: usize,
    /// Why it is invalid.
    pub reason: String,
}

/// Parses RFC 4180 CSV with the given delimiter.
///
/// # Errors
///
/// Returns the 1-based line of an unterminated quoted field.
pub fn parse_csv(text: &str, delimiter: char) -> Result<Vec<Vec<String>>, RowError> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut at_start = true;
    let mut line = 1usize;
    let mut quote_line = 1usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                if c == '\n' {
                    line += 1;
                }
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if at_start => {
                quoted = true;
                quote_line = line;
                at_start = false;
            }
            c if c == delimiter => {
                row.push(std::mem::take(&mut field));
                at_start = true;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                line += 1;
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
                at_start = true;
            }
            c => {
                field.push(c);
                at_start = false;
            }
        }
    }
    if quoted {
        return Err(RowError {
            row: quote_line,
            reason: "unterminated quoted field".to_owned(),
        });
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

/// The delimiter of a CSV header line: the most frequent of `,` `;` tab `|`.
#[must_use]
pub fn detect_delimiter(text: &str) -> char {
    let first = text.lines().next().unwrap_or("");
    [',', ';', '\t', '|']
        .into_iter()
        .max_by_key(|d| first.matches(*d).count())
        .filter(|d| first.contains(*d))
        .unwrap_or(',')
}

fn resolve_column(header: &str, map: &ColumnMap) -> Option<Column> {
    let trimmed = header.trim();
    map.columns
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(trimmed))
        .map(|(_, c)| *c)
        .or_else(|| Column::from_header(header))
}

fn apply_column(row: &mut Row, col: Option<Column>, raw: String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let Some(col) = col else {
        return;
    };
    if col == Column::Ignore {
        return;
    }
    let v = if trimmed.len() == raw.len() {
        raw
    } else {
        trimmed.to_owned()
    };
    match col {
        Column::Hash => row.hashes.push((v, false)),
        Column::AuthenticodeSha256 => row.hashes.push((v, true)),
        Column::Path => row.path = Some(v),
        Column::Publisher => row.publisher = Some(v),
        Column::Product => row.product = Some(v),
        Column::Filename => row.filename = Some(v),
        Column::Version => row.version = Some(v),
        Column::MaxVersion => row.max_version = Some(v),
        Column::Action => row.action = Some(v),
        Column::Name => row.name = Some(v),
        Column::Comment => row.comment = Some(v),
        Column::Owner => row.owner = Some(v),
        Column::Ticket => row.ticket = Some(v),
        Column::ReviewBy => row.review_by = Some(v),
        Column::Expires => row.expires = Some(v),
        Column::Ignore => {}
    }
}

fn parse_rows(
    text: &str,
    format: SourceFormat,
    map: &ColumnMap,
) -> Result<Vec<(usize, Row)>, ImportError> {
    let text = text.trim_start_matches('\u{feff}');
    match format {
        SourceFormat::Csv => {
            let rows =
                parse_csv(text, detect_delimiter(text)).map_err(|e| ImportError::Rows(vec![e]))?;
            let mut it = rows.into_iter();
            let header = it
                .next()
                .ok_or_else(|| ImportError::Parse("empty CSV".to_owned()))?;
            let cols: Vec<Option<Column>> = header.iter().map(|h| resolve_column(h, map)).collect();
            let mut out = Vec::with_capacity(it.len());
            for (i, r) in it.enumerate() {
                let mut row = Row::default();
                for (&col, cell) in cols.iter().zip(r) {
                    apply_column(&mut row, col, cell);
                }
                out.push((i + 2, row));
            }
            Ok(out)
        }
        SourceFormat::Json => {
            let v: serde_json::Value =
                serde_json::from_str(text).map_err(|e| ImportError::Parse(e.to_string()))?;
            let arr = v
                .as_array()
                .ok_or_else(|| ImportError::Parse("expected a JSON array of objects".to_owned()))?;
            arr.iter()
                .enumerate()
                .map(|(i, v)| json_row(i + 1, v, map))
                .collect()
        }
        SourceFormat::Ndjson => text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(i, l)| {
                let v: serde_json::Value = serde_json::from_str(l).map_err(|e| {
                    ImportError::Rows(vec![RowError {
                        row: i + 1,
                        reason: e.to_string(),
                    }])
                })?;
                json_row(i + 1, &v, map)
            })
            .collect(),
        SourceFormat::HashList => {
            let hash_col = resolve_column("hash", map);
            let comment_col = resolve_column("comment", map);
            Ok(text
                .lines()
                .enumerate()
                .filter_map(|(i, l)| {
                    let l = l.trim();
                    if l.is_empty() || l.starts_with('#') {
                        return None;
                    }
                    let mut parts = l.splitn(2, char::is_whitespace);
                    let hash = parts.next().unwrap_or("").to_owned();
                    let mut row = Row::default();
                    apply_column(&mut row, hash_col, hash);
                    if let Some(rest) = parts.next() {
                        apply_column(&mut row, comment_col, rest.trim().to_owned());
                    }
                    Some((i + 1, row))
                })
                .collect())
        }
        other => Err(ImportError::Format(format!(
            "`{}` is not a list format",
            other.as_str()
        ))),
    }
}

fn json_row(
    row_no: usize,
    v: &serde_json::Value,
    map: &ColumnMap,
) -> Result<(usize, Row), ImportError> {
    let obj = v.as_object().ok_or_else(|| {
        ImportError::Rows(vec![RowError {
            row: row_no,
            reason: "not a JSON object".to_owned(),
        }])
    })?;
    let mut row = Row::default();
    for (k, v) in obj {
        let s = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => String::new(),
            other => other.to_string(),
        };
        apply_column(&mut row, resolve_column(k, map), s);
    }
    Ok((row_no, row))
}

/// The field of a hash, by its length in hex digits.
fn hash_field(hex: &str, authenticode: bool) -> Result<Field, String> {
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "hash `{hex}` has a character that is not hexadecimal"
        ));
    }
    Ok(match (hex.len(), authenticode) {
        (64, true) => Field::HashAuthenticodeSha256,
        (64, false) => Field::HashSha256,
        (40, _) => Field::HashSha1,
        (32, _) => Field::HashMd5,
        (96, _) => Field::HashSha384,
        (128, _) => Field::HashSha512,
        (n, _) => {
            return Err(format!(
                "hash has {n} hex digits; expected 32 (MD5), 40 (SHA-1), 64 (SHA-256), 96 or 128"
            ));
        }
    })
}

/// Checks path syntax: a drive, UNC, path variable, or a wildcard pattern.
fn check_path(p: &str) -> Result<(), String> {
    if p.contains('\0') || p.chars().any(char::is_control) {
        return Err("path has a control character".to_owned());
    }
    if p.len() > 2048 {
        return Err("path is longer than 2048 bytes".to_owned());
    }
    let b = p.as_bytes();
    let drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    let unc = p.starts_with("\\\\");
    let var = p.starts_with('%') && p[1..].contains('%');
    let wild = p.starts_with('*') || p.starts_with('?');
    if drive || unc || var || wild {
        Ok(())
    } else {
        Err(format!(
            "path `{p}` is not absolute: write `C:\\...`, `\\\\server\\share\\...`, a path variable such as `%PROGRAMFILES%\\...`, or a pattern such as `**\\tool.exe`"
        ))
    }
}

/// A row's fields, by column.
#[derive(Default)]
struct Row {
    hashes: Vec<(String, bool)>,
    path: Option<String>,
    publisher: Option<String>,
    product: Option<String>,
    filename: Option<String>,
    version: Option<String>,
    max_version: Option<String>,
    action: Option<String>,
    name: Option<String>,
    comment: Option<String>,
    owner: Option<String>,
    ticket: Option<String>,
    review_by: Option<String>,
    expires: Option<String>,
}

fn crit(field: Field, op: Operator, values: Vec<String>) -> Match {
    Match::Criterion(Criterion::new(field, op, values))
}

fn normalize_row_hash(raw: String) -> String {
    let trimmed = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"));
    match trimmed {
        Some(rest) => rest.to_ascii_lowercase(),
        None if raw.bytes().all(|b| !b.is_ascii_uppercase()) => raw,
        None => raw.to_ascii_lowercase(),
    }
}

/// Builds the rule of one row.
fn row_rule(
    row_no: usize,
    mut row: Row,
    kind: RuleSetKind,
) -> Result<(DraftRule, Vec<String>, bool), String> {
    let deny_set = kind == RuleSetKind::Blocklist;
    let is_deny = match row
        .action
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None => deny_set,
        Some("allow" | "permit" | "trust" | "allowed") => false,
        Some("deny" | "block" | "blocked" | "denied" | "ban") => true,
        Some(other) => return Err(format!("action `{other}` is neither allow nor deny")),
    };
    if is_deny != deny_set {
        return Err(format!(
            "a `{}` row cannot go into a {} rule set",
            if is_deny { "deny" } else { "allow" },
            if deny_set { "deny" } else { "allow" }
        ));
    }
    let mut parts = Vec::new();
    let mut summary = Vec::new();
    let mut weak = false;
    let first_hash_prefix = if row.name.is_none()
        && row.filename.is_none()
        && row.path.is_none()
        && row.product.is_none()
        && row.publisher.is_none()
    {
        row.hashes
            .first()
            .map(|(h, _)| h.chars().take(16).collect::<String>())
    } else {
        None
    };
    match row.hashes.len() {
        0 => {}
        1 => {
            if let Some((h, authenticode)) = row.hashes.pop() {
                let hex = normalize_row_hash(h);
                let field = hash_field(&hex, authenticode)?;
                weak |= field.is_weak_hash();
                summary.push(format!("{} hash", field.as_str()));
                parts.push(crit(field, Operator::Equals, vec![hex]));
            }
        }
        _ => {
            let mut by_field: BTreeMap<Field, Vec<String>> = BTreeMap::new();
            for (h, authenticode) in row.hashes.drain(..) {
                let hex = normalize_row_hash(h);
                let field = hash_field(&hex, authenticode)?;
                weak |= field.is_weak_hash();
                by_field.entry(field).or_default().push(hex);
            }
            let mut hash_nodes: Vec<Match> = by_field
                .into_iter()
                .map(|(f, v)| {
                    summary.push(format!("{} hash", f.as_str()));
                    crit(f, Operator::Equals, v)
                })
                .collect();
            match hash_nodes.len() {
                0 => {}
                1 => parts.extend(hash_nodes.pop()),
                _ => parts.push(Match::Any(hash_nodes)),
            }
        }
    }
    if let Some(p) = &row.path {
        check_path(p)?;
        let op = if p.contains(['*', '?']) {
            Operator::Wildcard
        } else {
            Operator::Equals
        };
        parts.push(crit(Field::PathFull, op, vec![p.clone()]));
        summary.push("path".to_owned());
    }
    if let Some(p) = &row.publisher {
        let (m, _) = publisher_criterion(p)?;
        parts.push(m);
        summary.push("publisher".to_owned());
    }
    if let Some(p) = &row.product {
        parts.push(crit(
            Field::MetaProductName,
            Operator::Equals,
            vec![p.clone()],
        ));
        summary.push("product".to_owned());
    }
    if let Some(f) = &row.filename {
        if f.contains(['\\', '/']) {
            return Err(format!("file name `{f}` contains a path separator"));
        }
        parts.push(crit(
            Field::MetaOriginalFilename,
            Operator::Equals,
            vec![f.clone()],
        ));
        summary.push("file name".to_owned());
    }
    let ver = |s: &str| {
        parse_flexible_version(s)
            .map(|v| v.to_string())
            .ok_or_else(|| format!("version `{s}` is not a dotted version"))
    };
    match (row.version.as_deref(), row.max_version.as_deref()) {
        (Some(lo), Some(hi)) => parts.push(crit(
            Field::MetaFileVersion,
            Operator::VersionBetween,
            vec![ver(lo)?, ver(hi)?],
        )),
        (Some(lo), None) => parts.push(crit(
            Field::MetaFileVersion,
            Operator::VersionGe,
            vec![ver(lo)?],
        )),
        (None, Some(hi)) => parts.push(crit(
            Field::MetaFileVersion,
            Operator::VersionLe,
            vec![ver(hi)?],
        )),
        (None, None) => {}
    }
    if parts.is_empty() {
        return Err("no hash, path, publisher, product or file name".to_owned());
    }
    let tree = if parts.len() == 1 {
        parts.pop().unwrap_or(Match::All(Vec::new()))
    } else {
        Match::All(parts)
    };
    let name = row
        .name
        .or(row.filename)
        .or(row.path)
        .or(row.product)
        .or(row.publisher)
        .or(first_hash_prefix)
        .unwrap_or_else(|| format!("Row {row_no}"));
    let mut rule = DraftRule::new(
        format!("row:{row_no}"),
        &name,
        tree,
        if is_deny {
            Action::deny()
        } else {
            Action::Allow {}
        },
    );
    rule.comment = row.comment;
    rule.owner = row.owner;
    rule.ticket = row.ticket;
    if let Some(r) = &row.review_by {
        rule.review_by = Some(
            Date::parse(r).ok_or_else(|| format!("review_by `{r}` is not a YYYY-MM-DD date"))?,
        );
    }
    if let Some(e) = &row.expires {
        rule.expires_at = Some(
            Timestamp::parse(e)
                .or_else(|| Date::parse(e).map(Date::start))
                .ok_or_else(|| format!("expires `{e}` is not a date"))?,
        );
    }
    Ok((rule, summary, weak))
}

/// Imports a generic list.
///
/// # Errors
///
/// Returns [`ImportError::Rows`] when a row is invalid and `skip_invalid`
/// is off, or when no row is valid; other variants when the source cannot
/// be read.
pub fn import(
    bytes: &[u8],
    list: &ListOptions,
    opts: &ImportOptions,
) -> Result<ImportOutcome, ImportError> {
    let format = match list.format {
        Some(f) => f,
        None => super::detect_format(bytes)
            .ok_or_else(|| ImportError::Format("cannot tell the list's format".to_owned()))?,
    };
    let text =
        std::str::from_utf8(bytes).map_err(|e| ImportError::Parse(format!("not UTF-8: {e}")))?;
    let rows = parse_rows(text, format, &list.map)?;
    if rows.len() > MAX_ROWS {
        return Err(ImportError::Parse(format!(
            "{} rows; at most {MAX_ROWS} fit in one policy",
            rows.len()
        )));
    }
    let target = list.target.clone().unwrap_or_else(|| ListTarget {
        rule_set: if format == SourceFormat::HashList {
            "Imported hash blocklist".to_owned()
        } else {
            "Imported rules".to_owned()
        },
        kind: if format == SourceFormat::HashList {
            RuleSetKind::Blocklist
        } else {
            RuleSetKind::Allowlist
        },
    });
    if !matches!(target.kind, RuleSetKind::Allowlist | RuleSetKind::Blocklist) {
        return Err(ImportError::Format(
            "a list imports into an allowlist or a blocklist".to_owned(),
        ));
    }
    let sha = sha256_hex(bytes);
    let mut b = DraftBuilder::new(opts, format, format!("list:{sha}"), &target.rule_set);
    b.report.source_sha256.push(sha);
    b.set_mode(Mode::Audit);
    let mut errors = Vec::new();
    let mut ok = 0usize;
    for (row_no, row) in rows {
        match row_rule(row_no, row, target.kind) {
            Ok((mut rule, summary, weak)) => {
                let detail = summary.join(" + ");
                let (fidelity, detail) = if weak {
                    (
                        Fidelity::Mapped,
                        format!("{detail} (a compatibility hash: lint G009)"),
                    )
                } else {
                    (Fidelity::Mapped, detail)
                };
                let i = b.report.push("row", row_no.to_string(), fidelity, detail);
                rule.items.push(i);
                b.add_rule("list", &target.rule_set, target.kind, rule);
                ok += 1;
            }
            Err(reason) => {
                b.report.push(
                    "row",
                    row_no.to_string(),
                    Fidelity::Unsupported,
                    format!("invalid row: {reason}"),
                );
                errors.push(RowError {
                    row: row_no,
                    reason,
                });
            }
        }
    }
    if (!errors.is_empty() && !list.skip_invalid) || ok == 0 {
        if errors.is_empty() {
            return Err(ImportError::Parse("the list has no rows".to_owned()));
        }
        return Err(ImportError::Rows(errors));
    }
    b.describe_set(
        "list",
        Some(format!("Imported from a {} list.", format.as_str())),
        &[format!("import-format:{}", format.as_str())],
    );
    b.finish()
}
