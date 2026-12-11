//! Building a report for one tenant and writing it out.
//!
//! [`build`] asks a [`DatasetSource`] for each section's rows, checks that
//! every table was produced for the requested tenant and matches its
//! dataset's columns, then sorts, trims and hashes the result. The
//! renderers ([`Report::to_json`], [`Report::section_csv`],
//! [`Report::to_html`]) are pure functions of the built report, so the same
//! inputs always produce the same bytes.
//!
//! The report hash is the SHA-256 of the canonical JSON body without the
//! hash itself; the JSON, every CSV file name and the HTML footer carry it,
//! so any rendering can be matched to its audit record.

use std::cmp::Ordering;
use std::fmt::Write as _;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use palisade_proto::events::{TenantId, Uuid7};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::catalogue::{Column, ColumnKind, Dataset};
use super::definition::{Parameters, ReportDefinition, Section, Source, Visualisation};
use super::{ReportError, invalid};

/// The default locale.
pub const DEFAULT_LOCALE: &str = "en-AU";

/// The most cells (rows × columns) one report may hold. Larger reports
/// must be narrowed or split; the background export pipeline enforces the
/// same bound on its output.
pub const MAX_REPORT_CELLS: usize = 2_000_000;

/// The longest single text cell.
pub const MAX_CELL_CHARS: usize = 32 * 1024;

/// One value in a dataset row.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cell {
    /// No value.
    Null,
    /// Text.
    Text(String),
    /// A number.
    Integer(i64),
    /// A flag.
    Bool(bool),
    /// An instant, in seconds since 1970 UTC.
    Timestamp(i64),
}

impl Cell {
    const fn fits(&self, kind: ColumnKind) -> bool {
        matches!(
            (self, kind),
            (Self::Null, _)
                | (Self::Text(_), ColumnKind::Text)
                | (Self::Integer(_), ColumnKind::Integer)
                | (Self::Bool(_), ColumnKind::Bool)
                | (Self::Timestamp(_), ColumnKind::Timestamp)
        )
    }
}

/// The rows a dataset query returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// The tenant whose scope produced these rows.
    pub tenant: TenantId,
    /// The column keys, in the dataset's order.
    pub columns: Vec<String>,
    /// The rows; each has one cell per column.
    pub rows: Vec<Vec<Cell>>,
}

/// The period a report covers: `[from, to)` in seconds since 1970 UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Window {
    /// Start, inclusive.
    pub from: i64,
    /// End, exclusive: the data-as-of time.
    pub to: i64,
}

/// Runs the typed dataset queries. Implementations must run every query
/// inside `tenant`'s scope and stamp the returned [`Table`] with it.
pub trait DatasetSource {
    /// The rows of `dataset` for `tenant`, narrowed by the section's query,
    /// the report scope and the window.
    ///
    /// # Errors
    ///
    /// [`ReportError::Data`] when the query fails.
    fn fetch(
        &self,
        tenant: TenantId,
        dataset: &'static Dataset,
        source: &Source,
        parameters: &Parameters,
        window: Window,
    ) -> Result<Table, ReportError>;
}

/// What a report is built for and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    /// The run's id.
    pub report_id: Uuid7,
    /// The tenant the report is for.
    pub tenant: TenantId,
    /// The tenant's display name, for the cover page.
    pub tenant_name: String,
    /// The tenant's IANA time zone, used when the definition sets none.
    pub tenant_time_zone: String,
    /// When the report was generated, in seconds since 1970 UTC.
    pub generated_at: i64,
    /// The instant the data reflects, in seconds since 1970 UTC.
    pub data_as_of: i64,
}

/// One built section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltSection {
    /// The heading.
    pub title: String,
    /// The dataset id.
    pub dataset: &'static str,
    /// How to show it.
    pub visualisation: Visualisation,
    /// Text above the table.
    pub narrative_text: String,
    /// The shown columns.
    pub columns: Vec<&'static Column>,
    /// The shown rows, sorted and limited.
    pub rows: Vec<Vec<Cell>>,
    /// How many rows the dataset returned before the limit.
    pub total_rows: usize,
}

/// A built report, ready to render.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The run's id.
    pub report_id: Uuid7,
    /// The tenant.
    pub tenant: TenantId,
    /// The tenant's display name.
    pub tenant_name: String,
    /// The report name.
    pub name: String,
    /// The report description.
    pub description: String,
    /// The parameters it was built with.
    pub parameters: Parameters,
    /// The IANA time zone timestamps are shown in.
    pub time_zone: String,
    /// The locale.
    pub locale: String,
    /// When it was generated.
    pub generated_at: i64,
    /// The period it covers.
    pub window: Window,
    /// The sections.
    pub sections: Vec<BuiltSection>,
    /// The SHA-256 of the canonical JSON body, lowercase hex.
    pub hash: String,
}

/// Builds a report for `context.tenant`.
///
/// # Errors
///
/// Any validation error in the definition; [`ReportError::TenantMismatch`]
/// when the source returns another tenant's rows;
/// [`ReportError::Data`] for a malformed table; and
/// [`ReportError::TooLarge`] past [`MAX_REPORT_CELLS`].
pub fn build(
    definition: &ReportDefinition,
    context: &Context,
    source: &dyn DatasetSource,
) -> Result<Report, ReportError> {
    definition.validate()?;
    let time_zone = definition
        .time_zone
        .clone()
        .unwrap_or_else(|| context.tenant_time_zone.clone());
    TimeZone::get(&time_zone).map_err(|_| invalid(format!("unknown time zone `{time_zone}`")))?;
    let locale = definition
        .locale
        .clone()
        .unwrap_or_else(|| DEFAULT_LOCALE.to_owned());
    if context.generated_at < context.data_as_of {
        return Err(invalid("data_as_of is after generated_at"));
    }
    let window = Window {
        from: context
            .data_as_of
            .saturating_sub(definition.parameters.time_range.seconds()),
        to: context.data_as_of,
    };
    let mut cells = 0usize;
    let mut sections = Vec::with_capacity(definition.sections.len());
    for section in &definition.sections {
        let dataset = section.dataset()?;
        let table = source.fetch(
            context.tenant,
            dataset,
            &section.source,
            &definition.parameters,
            window,
        )?;
        let built = build_section(section, dataset, table, context.tenant)?;
        cells = cells.saturating_add(built.rows.len().saturating_mul(built.columns.len()));
        if cells > MAX_REPORT_CELLS {
            return Err(ReportError::TooLarge(format!(
                "more than {MAX_REPORT_CELLS} cells"
            )));
        }
        sections.push(built);
    }
    let mut report = Report {
        report_id: context.report_id,
        tenant: context.tenant,
        tenant_name: context.tenant_name.clone(),
        name: definition.name.clone(),
        description: definition.description.clone(),
        parameters: definition.parameters.clone(),
        time_zone,
        locale,
        generated_at: context.generated_at,
        window,
        sections,
        hash: String::new(),
    };
    report.hash = hex(&Sha256::digest(canonical(&report.body()).as_bytes()));
    Ok(report)
}

fn build_section(
    section: &Section,
    dataset: &'static Dataset,
    table: Table,
    tenant: TenantId,
) -> Result<BuiltSection, ReportError> {
    if table.tenant != tenant {
        return Err(ReportError::TenantMismatch);
    }
    let expected: Vec<&str> = dataset.columns.iter().map(|c| c.key).collect();
    if table.columns != expected {
        return Err(ReportError::Data(format!(
            "dataset `{}` returned columns {:?}, expected {expected:?}",
            dataset.id, table.columns
        )));
    }
    for row in &table.rows {
        if row.len() != dataset.columns.len() {
            return Err(ReportError::Data(format!(
                "dataset `{}` returned a row of the wrong width",
                dataset.id
            )));
        }
        for (cell, column) in row.iter().zip(dataset.columns) {
            if !cell.fits(column.kind) {
                return Err(ReportError::Data(format!(
                    "dataset `{}` column `{}` holds the wrong kind of value",
                    dataset.id, column.key
                )));
            }
            if let Cell::Text(t) = cell
                && t.chars().count() > MAX_CELL_CHARS
            {
                return Err(ReportError::TooLarge(format!(
                    "a `{}` cell is longer than {MAX_CELL_CHARS} characters",
                    column.key
                )));
            }
        }
    }
    let index = |key: &str| dataset.columns.iter().position(|c| c.key == key);
    let sort: Vec<(usize, bool)> = section
        .sort
        .iter()
        .filter_map(|k| index(&k.column).map(|i| (i, k.descending)))
        .collect();
    let mut rows = table.rows;
    // The tie-break on whole rows makes the order independent of the order
    // the dataset layer happened to return.
    rows.sort_by(|a, b| {
        for &(i, descending) in &sort {
            let ordering = a[i].cmp(&b[i]);
            let ordering = if descending {
                ordering.reverse()
            } else {
                ordering
            };
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        a.cmp(b)
    });
    let total_rows = rows.len();
    if let Some(limit) = section.limit {
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    }
    let shown: Vec<usize> = if section.columns.is_empty() {
        (0..dataset.columns.len()).collect()
    } else {
        section.columns.iter().filter_map(|k| index(k)).collect()
    };
    let columns = shown.iter().map(|&i| &dataset.columns[i]).collect();
    let rows = rows
        .into_iter()
        .map(|row| shown.iter().map(|&i| row[i].clone()).collect())
        .collect();
    Ok(BuiltSection {
        title: section.title.clone(),
        dataset: dataset.id,
        visualisation: section.visualisation,
        narrative_text: section.narrative_text.clone(),
        columns,
        rows,
        total_rows,
    })
}

impl Report {
    /// The JSON body the hash covers.
    fn body(&self) -> Value {
        let sections: Vec<Value> = self
            .sections
            .iter()
            .map(|s| {
                let columns: Vec<Value> = s
                    .columns
                    .iter()
                    .map(|c| json!({ "key": c.key, "label": c.label, "kind": c.kind }))
                    .collect();
                let rows: Vec<Value> = s
                    .rows
                    .iter()
                    .map(|row| Value::Array(row.iter().map(json_cell).collect()))
                    .collect();
                json!({
                    "title": s.title,
                    "dataset": s.dataset,
                    "visualisation": s.visualisation,
                    "narrative_text": s.narrative_text,
                    "columns": columns,
                    "rows": rows,
                    "total_rows": s.total_rows,
                })
            })
            .collect();
        json!({
            "format": "palisade.report-output.v1",
            "report_id": self.report_id.to_string(),
            "tenant_id": self.tenant.0.to_string(),
            "tenant_name": self.tenant_name,
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "time_zone": self.time_zone,
            "locale": self.locale,
            "generated_at": rfc3339(self.generated_at),
            "data_as_of": rfc3339(self.window.to),
            "window": { "from": rfc3339(self.window.from), "to": rfc3339(self.window.to) },
            "sections": sections,
        })
    }

    /// The canonical JSON rendering: the body plus `report_hash`, with
    /// sorted keys and no insignificant whitespace.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut body = self.body();
        if let Value::Object(map) = &mut body {
            map.insert("report_hash".into(), Value::String(self.hash.clone()));
        }
        canonical(&body)
    }

    /// The file name for a section's CSV.
    #[must_use]
    pub fn csv_file_name(&self, index: usize) -> String {
        let short = self.hash.get(..12).unwrap_or(&self.hash);
        format!("report-{short}-section-{:02}.csv", index + 1)
    }

    /// One section as RFC 4180 CSV with CRLF line endings and a header row
    /// of column keys. Timestamps are ISO 8601 in the report's time zone.
    /// Text that a spreadsheet would read as a formula is prefixed with `'`.
    #[must_use]
    pub fn section_csv(&self, index: usize) -> Option<String> {
        let section = self.sections.get(index)?;
        let tz = self.tz();
        let mut out = String::new();
        let header: Vec<String> = section.columns.iter().map(|c| csv_field(c.key)).collect();
        out.push_str(&header.join(","));
        out.push_str("\r\n");
        for row in &section.rows {
            let fields: Vec<String> = row
                .iter()
                .map(|cell| match cell {
                    Cell::Null => String::new(),
                    Cell::Text(t) => csv_field(&defuse_formula(t)),
                    Cell::Integer(n) => n.to_string(),
                    Cell::Bool(b) => b.to_string(),
                    Cell::Timestamp(s) => iso_local(*s, &tz),
                })
                .collect();
            out.push_str(&fields.join(","));
            out.push_str("\r\n");
        }
        Some(out)
    }

    /// A self-contained, print-ready HTML document: a cover page with the
    /// tenant's name and the generated-at and data-as-of times, a table of
    /// contents, one page-broken block per section, and paged-media rules
    /// that put the page number and the report hash in every footer. A
    /// paginating engine turns it into the PDF rendering.
    #[must_use]
    pub fn to_html(&self) -> String {
        let tz = self.tz();
        let locale = Locale::of(&self.locale);
        let mut out = String::new();
        let _ = write!(
            out,
            "<!DOCTYPE html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
             <title>{name}</title>\n<style>\n\
             @page {{ size: A4; margin: 18mm 15mm 20mm; \
             @bottom-left {{ content: \"Report hash {hash}\"; font-size: 7pt; }} \
             @bottom-right {{ content: \"Page \" counter(page) \" of \" counter(pages); font-size: 8pt; }} }}\n\
             body {{ font-family: sans-serif; font-size: 9pt; }}\n\
             .cover, section {{ page-break-after: always; }}\n\
             table {{ border-collapse: collapse; width: 100%; }}\n\
             th, td {{ border: 1px solid #999; padding: 2px 4px; text-align: left; vertical-align: top; }}\n\
             td.num {{ text-align: right; }}\n\
             </style>\n</head>\n<body>\n",
            lang = escape(&self.locale),
            name = escape(&self.name),
            hash = self.hash,
        );
        let _ = write!(
            out,
            "<div class=\"cover\">\n<p class=\"tenant\">{tenant}</p>\n<h1>{name}</h1>\n",
            tenant = escape(&self.tenant_name),
            name = escape(&self.name),
        );
        if !self.description.is_empty() {
            let _ = writeln!(out, "<p>{}</p>", escape(&self.description));
        }
        let _ = write!(
            out,
            "<dl>\n<dt>Generated</dt><dd>{generated}</dd>\n<dt>Data as of</dt><dd>{as_of}</dd>\n\
             <dt>Period</dt><dd>{from} to {to}</dd>\n<dt>Time zone</dt><dd>{tz_name}</dd>\n\
             <dt>Report id</dt><dd>{id}</dd>\n<dt>Report hash</dt><dd>{hash}</dd>\n</dl>\n",
            generated = escape(&locale.timestamp(self.generated_at, &tz)),
            as_of = escape(&locale.timestamp(self.window.to, &tz)),
            from = escape(&locale.timestamp(self.window.from, &tz)),
            to = escape(&locale.timestamp(self.window.to, &tz)),
            tz_name = escape(&self.time_zone),
            id = self.report_id,
            hash = self.hash,
        );
        out.push_str("<nav>\n<h2>Contents</h2>\n<ol>\n");
        for (i, section) in self.sections.iter().enumerate() {
            let _ = writeln!(
                out,
                "<li><a href=\"#section-{n}\">{title}</a></li>",
                n = i + 1,
                title = escape(&section.title),
            );
        }
        out.push_str("</ol>\n</nav>\n</div>\n");
        for (i, section) in self.sections.iter().enumerate() {
            self.html_section(&mut out, i, section, &tz, locale);
        }
        out.push_str("</body>\n</html>\n");
        out
    }

    fn html_section(
        &self,
        out: &mut String,
        index: usize,
        section: &BuiltSection,
        tz: &TimeZone,
        locale: Locale,
    ) {
        let _ = writeln!(
            out,
            "<section id=\"section-{n}\" data-dataset=\"{dataset}\" data-visualisation=\"{vis}\">\n<h2>{n}. {title}</h2>",
            n = index + 1,
            dataset = section.dataset,
            vis = visualisation_name(section.visualisation),
            title = escape(&section.title),
        );
        for paragraph in section.narrative_text.split("\n\n") {
            if !paragraph.trim().is_empty() {
                let _ = writeln!(out, "<p>{}</p>", escape(paragraph.trim()));
            }
        }
        if section.visualisation == Visualisation::Metric {
            let total: i64 = section
                .columns
                .iter()
                .position(|c| c.kind == ColumnKind::Integer)
                .map_or(0, |i| {
                    section
                        .rows
                        .iter()
                        .filter_map(|r| match r[i] {
                            Cell::Integer(n) => Some(n),
                            _ => None,
                        })
                        .fold(0i64, i64::saturating_add)
                });
            let _ = writeln!(out, "<p class=\"metric\">{}</p>", locale.integer(total));
        }
        if section.rows.is_empty() {
            out.push_str("<p>No data for this period.</p>\n");
        } else {
            out.push_str("<table>\n<thead><tr>");
            for column in &section.columns {
                let _ = write!(out, "<th>{}</th>", escape(column.label));
            }
            out.push_str("</tr></thead>\n<tbody>\n");
            for row in &section.rows {
                out.push_str("<tr>");
                for cell in row {
                    match cell {
                        Cell::Integer(n) => {
                            let _ = write!(out, "<td class=\"num\">{}</td>", locale.integer(*n));
                        }
                        other => {
                            let _ = write!(out, "<td>{}</td>", escape(&locale.cell(other, tz)));
                        }
                    }
                }
                out.push_str("</tr>\n");
            }
            out.push_str("</tbody>\n</table>\n");
        }
        if section.total_rows > section.rows.len() {
            let _ = writeln!(
                out,
                "<p>Showing {} of {} rows.</p>",
                locale.integer(i64::try_from(section.rows.len()).unwrap_or(i64::MAX)),
                locale.integer(i64::try_from(section.total_rows).unwrap_or(i64::MAX)),
            );
        }
        out.push_str("</section>\n");
    }

    fn tz(&self) -> TimeZone {
        TimeZone::get(&self.time_zone).unwrap_or(TimeZone::UTC)
    }
}

/// Lowercase hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Compact JSON with sorted keys (`serde_json`'s map is ordered).
fn canonical(value: &Value) -> String {
    value.to_string()
}

fn json_cell(cell: &Cell) -> Value {
    match cell {
        Cell::Null => Value::Null,
        Cell::Text(t) => Value::String(t.clone()),
        Cell::Integer(n) => Value::from(*n),
        Cell::Bool(b) => Value::Bool(*b),
        Cell::Timestamp(s) => Value::String(rfc3339(*s)),
    }
}

fn timestamp(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// RFC 3339 in UTC, to the second.
fn rfc3339(seconds: i64) -> String {
    timestamp(seconds)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn iso_local(seconds: i64, tz: &TimeZone) -> String {
    timestamp(seconds)
        .to_zoned_datetime(tz.clone())
        .strftime("%Y-%m-%dT%H:%M:%S%:z")
        .to_string()
}

const fn visualisation_name(v: Visualisation) -> &'static str {
    match v {
        Visualisation::Table => "table",
        Visualisation::Bar => "bar",
        Visualisation::Line => "line",
        Visualisation::Metric => "metric",
    }
}

/// Date, number and flag conventions for the supported locales. Unknown
/// locales use ISO 8601 dates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Locale {
    /// Day first (`en-AU`, `en-GB`, `en-NZ`).
    DayFirst,
    /// Month first with a 12-hour clock (`en-US`).
    MonthFirst,
    /// ISO 8601.
    Iso,
}

impl Locale {
    fn of(tag: &str) -> Self {
        match tag {
            "en-AU" | "en-GB" | "en-NZ" | "en-IE" => Self::DayFirst,
            "en-US" => Self::MonthFirst,
            _ => Self::Iso,
        }
    }

    fn timestamp(self, seconds: i64, tz: &TimeZone) -> String {
        let format = match self {
            Self::DayFirst => "%d/%m/%Y %H:%M %Z",
            Self::MonthFirst => "%m/%d/%Y %I:%M %p %Z",
            Self::Iso => "%Y-%m-%d %H:%M %Z",
        };
        timestamp(seconds)
            .to_zoned_datetime(tz.clone())
            .strftime(format)
            .to_string()
    }

    fn integer(self, n: i64) -> String {
        let digits = n.unsigned_abs().to_string();
        let separator = match self {
            Self::DayFirst | Self::MonthFirst => ',',
            Self::Iso => ' ',
        };
        let mut grouped = String::with_capacity(digits.len() + digits.len() / 3 + 1);
        if n < 0 {
            grouped.push('-');
        }
        for (i, ch) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                grouped.push(separator);
            }
            grouped.push(ch);
        }
        grouped
    }

    fn cell(self, cell: &Cell, tz: &TimeZone) -> String {
        match cell {
            Cell::Null => String::new(),
            Cell::Text(t) => t.clone(),
            Cell::Integer(n) => self.integer(*n),
            Cell::Bool(true) => "Yes".to_owned(),
            Cell::Bool(false) => "No".to_owned(),
            Cell::Timestamp(s) => self.timestamp(*s, tz),
        }
    }
}

/// Escapes text for HTML element content and attribute values.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\n' && c != '\t' => {
                let _ = write!(out, "&#x{:X};", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Prefixes text a spreadsheet would evaluate as a formula.
fn defuse_formula(text: &str) -> String {
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_owned()
    }
}

fn csv_field(text: &str) -> String {
    if text.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_owned()
    }
}
