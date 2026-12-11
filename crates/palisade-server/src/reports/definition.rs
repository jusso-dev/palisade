//! The declarative report definition and its YAML exchange form.
//!
//! A report is `{ name, description, sections[] }` with parameters. Each
//! section is `{ title, source, visualisation, columns, sort, limit,
//! narrative_text }`; its source is a named catalogue dataset, optionally
//! narrowed by a query in the event query language (#202), which the
//! dataset layer applies inside the tenant's scope.
//!
//! Definitions are read strictly: unknown fields are refused, every
//! section's dataset and columns must exist, and every text is bounded.
//! The YAML written by [`ReportDefinition::to_yaml`] is canonical (fixed
//! key order, every string quoted), so a definition exported and imported
//! again is identical.

use std::fmt::Write as _;

use palisade_policy::dsl::{Limits, to_json_value};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::catalogue::{self, Dataset};
use super::{ReportError, check_optional_text, check_text, invalid};

/// The format marker written at the top of the YAML exchange form.
pub const FORMAT: &str = "palisade.report.v1";

/// The most sections in one report.
pub const MAX_SECTIONS: usize = 64;

/// The most rows any one section may show.
pub const MAX_SECTION_ROWS: u32 = 100_000;

/// The longest name or title.
pub const MAX_NAME: usize = 200;

/// The longest description, query or narrative text.
pub const MAX_TEXT: usize = 8192;

/// The most bytes of YAML accepted on import.
pub const MAX_YAML_BYTES: usize = 1024 * 1024;

/// The most hosts, groups or tags in a scope.
pub const MAX_SCOPE: usize = 1024;

/// A declarative report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportDefinition {
    /// The report's name, shown on the cover page.
    pub name: String,
    /// What the report is for.
    #[serde(default)]
    pub description: String,
    /// The parameters every section is evaluated with.
    #[serde(default)]
    pub parameters: Parameters,
    /// An IANA time zone for timestamps and the schedule. `None` uses the
    /// tenant's time zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// A BCP 47 locale. `None` uses `en-AU`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// The sections, in order.
    pub sections: Vec<Section>,
}

/// The parameters a report is evaluated with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parameters {
    /// The period the data covers.
    #[serde(default)]
    pub time_range: TimeRange,
    /// Which hosts are in scope. Empty lists mean the whole tenant.
    #[serde(default)]
    pub scope: Scope,
    /// The Essential Eight maturity level to assess against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maturity_level: Option<u8>,
}

/// The period a report covers, ending at the data-as-of time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeRange {
    /// The last 24 hours.
    LastDay,
    /// The last 7 days.
    #[default]
    LastWeek,
    /// The last 30 days.
    LastMonth,
    /// The last 90 days.
    LastQuarter,
    /// The last 365 days.
    LastYear,
}

impl TimeRange {
    /// The length of the period in seconds.
    #[must_use]
    pub const fn seconds(self) -> i64 {
        const DAY: i64 = 86_400;
        match self {
            Self::LastDay => DAY,
            Self::LastWeek => 7 * DAY,
            Self::LastMonth => 30 * DAY,
            Self::LastQuarter => 90 * DAY,
            Self::LastYear => 365 * DAY,
        }
    }
}

/// Which hosts a report covers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Host groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Host tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// One section of a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section {
    /// The section heading.
    pub title: String,
    /// Where the rows come from.
    pub source: Source,
    /// How the rows are shown.
    #[serde(default)]
    pub visualisation: Visualisation,
    /// The columns to show, in order. Empty shows every dataset column.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<String>,
    /// The sort keys, most significant first. Rows equal on every key keep
    /// a stable order by all their cells.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sort: Vec<SortKey>,
    /// The most rows to show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Text shown above the table.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub narrative_text: String,
}

/// A section's data source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// The catalogue dataset id.
    pub dataset: String,
    /// An optional filter in the event query language (#202).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

/// How a section's rows are shown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visualisation {
    /// A table of rows.
    #[default]
    Table,
    /// A bar chart of the first numeric column by the first text column.
    Bar,
    /// A line chart over the first timestamp column.
    Line,
    /// A single headline number: the sum of the first numeric column.
    Metric,
}

/// One sort key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SortKey {
    /// The column key.
    pub column: String,
    /// Sort largest first.
    #[serde(default)]
    pub descending: bool,
}

impl Section {
    /// The section's dataset.
    ///
    /// # Errors
    ///
    /// [`ReportError::UnknownDataset`] when it is not in the catalogue.
    pub fn dataset(&self) -> Result<&'static Dataset, ReportError> {
        catalogue::dataset(&self.source.dataset)
            .ok_or_else(|| ReportError::UnknownDataset(self.source.dataset.clone()))
    }

    fn validate(&self, index: usize) -> Result<(), ReportError> {
        let at = format!("section {}", index + 1);
        check_text(&format!("{at} title"), &self.title, MAX_NAME)?;
        check_optional_text(
            &format!("{at} narrative_text"),
            &self.narrative_text,
            MAX_TEXT,
        )?;
        if let Some(query) = &self.source.query {
            check_text(&format!("{at} query"), query, MAX_TEXT)?;
        }
        let dataset = self.dataset()?;
        let mut seen = Vec::with_capacity(self.columns.len());
        for column in &self.columns {
            if dataset.column(column).is_none() {
                return Err(invalid(format!(
                    "{at}: dataset `{}` has no column `{column}`",
                    dataset.id
                )));
            }
            if seen.contains(&column) {
                return Err(invalid(format!("{at}: column `{column}` is listed twice")));
            }
            seen.push(column);
        }
        for key in &self.sort {
            if dataset.column(&key.column).is_none() {
                return Err(invalid(format!(
                    "{at}: cannot sort by unknown column `{}`",
                    key.column
                )));
            }
        }
        if self.sort.len() > dataset.columns.len() {
            return Err(invalid(format!("{at}: too many sort keys")));
        }
        if let Some(limit) = self.limit
            && (limit == 0 || limit > MAX_SECTION_ROWS)
        {
            return Err(invalid(format!(
                "{at}: limit must be between 1 and {MAX_SECTION_ROWS}"
            )));
        }
        Ok(())
    }
}

impl ReportDefinition {
    /// Checks the definition against the catalogue and the limits.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), ReportError> {
        check_text("name", &self.name, MAX_NAME)?;
        check_optional_text("description", &self.description, MAX_TEXT)?;
        if self.sections.is_empty() {
            return Err(invalid("a report needs at least one section"));
        }
        if self.sections.len() > MAX_SECTIONS {
            return Err(invalid(format!("more than {MAX_SECTIONS} sections")));
        }
        if let Some(ml) = self.parameters.maturity_level
            && ml > 3
        {
            return Err(invalid("maturity_level must be 0 to 3"));
        }
        let scope = &self.parameters.scope;
        if scope.groups.len() > MAX_SCOPE || scope.tags.len() > MAX_SCOPE {
            return Err(invalid(format!("a scope list is longer than {MAX_SCOPE}")));
        }
        for item in scope.groups.iter().chain(&scope.tags) {
            check_text("scope entry", item, MAX_NAME)?;
        }
        if let Some(tz) = &self.time_zone {
            jiff::tz::TimeZone::get(tz)
                .map_err(|_| invalid(format!("unknown time zone `{tz}`")))?;
        }
        if let Some(locale) = &self.locale {
            validate_locale(locale)?;
        }
        for (i, section) in self.sections.iter().enumerate() {
            section.validate(i)?;
        }
        Ok(())
    }

    /// Reads and validates a definition from its YAML (or JSON) exchange
    /// form. The document is `{ format: palisade.report.v1, report: {...} }`.
    ///
    /// # Errors
    ///
    /// [`ReportError::Yaml`] when the text is not one well-formed document
    /// of the right format; otherwise any validation error.
    pub fn from_yaml(input: &str) -> Result<Self, ReportError> {
        let limits = Limits {
            max_bytes: MAX_YAML_BYTES,
            max_depth: 16,
            max_nodes: 200_000,
            max_lookahead: 64 * 1024,
        };
        let value = to_json_value(input, &limits).map_err(|e| ReportError::Yaml(e.to_string()))?;
        let Value::Object(mut root) = value else {
            return Err(ReportError::Yaml(
                "a report document is a map with `format` and `report`".into(),
            ));
        };
        match root.remove("format") {
            Some(Value::String(f)) if f == FORMAT => {}
            _ => {
                return Err(ReportError::Yaml(format!(
                    "missing or unsupported `format` (expected `{FORMAT}`)"
                )));
            }
        }
        let report = root
            .remove("report")
            .ok_or_else(|| ReportError::Yaml("missing `report`".into()))?;
        if let Some(extra) = root.keys().next() {
            return Err(ReportError::Yaml(format!("unknown field `{extra}`")));
        }
        let definition: Self =
            serde_json::from_value(report).map_err(|e| ReportError::Yaml(e.to_string()))?;
        definition.validate()?;
        Ok(definition)
    }

    /// Writes the canonical YAML exchange form.
    ///
    /// # Errors
    ///
    /// Only when the definition cannot be represented as JSON, which its
    /// types never are.
    pub fn to_yaml(&self) -> Result<String, ReportError> {
        let report = serde_json::to_value(self).map_err(|e| ReportError::Yaml(e.to_string()))?;
        let mut out = String::new();
        let _ = writeln!(out, "format: {}", quote(FORMAT));
        out.push_str("report:\n");
        write_yaml(&report, 1, &mut out);
        Ok(out)
    }
}

/// Accepts a small BCP 47 subset: a 2–3 letter language and an optional
/// 2 letter region or 4 letter script, separated by `-`.
fn validate_locale(locale: &str) -> Result<(), ReportError> {
    let mut parts = locale.split('-');
    let language = parts.next().unwrap_or_default();
    let ok_language =
        (2..=3).contains(&language.len()) && language.bytes().all(|b| b.is_ascii_lowercase());
    let ok_rest = parts.all(|p| {
        (p.len() == 2 && p.bytes().all(|b| b.is_ascii_uppercase()))
            || (p.len() == 4 && p.bytes().all(|b| b.is_ascii_alphabetic()))
    });
    if ok_language && ok_rest && locale.len() <= 16 {
        Ok(())
    } else {
        Err(invalid(format!("unsupported locale `{locale}`")))
    }
}

/// A JSON string literal, which is also a valid YAML double-quoted scalar.
fn quote(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(s) => quote(s),
        Value::Object(_) => "{}".to_owned(),
        Value::Array(_) => "[]".to_owned(),
        other => other.to_string(),
    }
}

fn is_block(value: &Value) -> bool {
    match value {
        Value::Object(o) => !o.is_empty(),
        Value::Array(a) => !a.is_empty(),
        _ => false,
    }
}

/// Block-style YAML with every key and string quoted. Struct fields keep
/// their declaration order through `serde_json`'s map, which sorts keys;
/// either way the output is a pure function of the definition.
fn write_yaml(value: &Value, level: usize, out: &mut String) {
    let pad = "  ".repeat(level);
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (key, v) in map {
                if is_block(v) {
                    let _ = writeln!(out, "{pad}{}:", quote(key));
                    write_yaml(v, level + 1, out);
                } else {
                    let _ = writeln!(out, "{pad}{}: {}", quote(key), scalar(v));
                }
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for item in items {
                if is_block(item) {
                    let _ = writeln!(out, "{pad}-");
                    write_yaml(item, level + 1, out);
                } else {
                    let _ = writeln!(out, "{pad}- {}", scalar(item));
                }
            }
        }
        other => {
            let _ = writeln!(out, "{pad}{}", scalar(other));
        }
    }
}
