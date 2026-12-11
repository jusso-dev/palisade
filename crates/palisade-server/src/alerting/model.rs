//! The alert rule model (#201) and its YAML form.
//!
//! [`AlertRule`] is the stored, editable rule. [`AlertRule::compile`]
//! checks every bound and compiles the expressions into a [`CompiledRule`]
//! the engine evaluates. Rules round-trip through YAML
//! ([`rules_from_yaml`], [`rules_to_yaml`]) for policy-as-code.

#![forbid(unsafe_code)]

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::actions::ActionSpec;
use super::expr::{Expr, ExprError, Field};
pub use crate::notify::event::Severity;

/// Shortest aggregation window or correlation span (1 minute).
pub const MIN_WINDOW_SECS: u64 = 60;
/// Longest aggregation window or correlation span (24 hours).
pub const MAX_WINDOW_SECS: u64 = 24 * 60 * 60;
/// Default suppression quiet period (1 hour).
pub const DEFAULT_QUIET_SECS: u64 = 60 * 60;
/// Longest suppression quiet period (7 days).
pub const MAX_QUIET_SECS: u64 = 7 * 24 * 60 * 60;
/// Most actions per rule.
pub const MAX_ACTIONS: usize = 16;
/// Most correlation steps.
pub const MAX_STEPS: usize = 8;
/// Most `group_by` / `same` fields.
pub const MAX_KEY_FIELDS: usize = 4;
/// Most tags per rule.
pub const MAX_TAGS: usize = 32;
/// Largest threat score change one rule may make.
pub const MAX_THREAT_DELTA: f64 = 1000.0;
/// Most bytes of YAML accepted by an import.
pub const MAX_YAML_BYTES: usize = 1024 * 1024;
/// Most rules in one import.
pub const MAX_IMPORT_RULES: usize = 500;
/// The dedup key used when a rule does not set one.
pub const DEFAULT_DEDUP_KEY: &str = "{rule.id}:{host.id}";

/// A duration in seconds, written in YAML and JSON as `30s`, `5m`, `1h`
/// or `1d` (a bare integer is read as seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Duration(pub u64);

impl Duration {
    /// The number of seconds.
    #[must_use]
    pub const fn secs(self) -> u64 {
        self.0
    }

    /// Parses `30s`, `5m`, `1h`, `1d`, `2w` or a bare number of seconds.
    ///
    /// # Errors
    ///
    /// Returns a message if the text is not a duration.
    pub fn parse(text: &str) -> Result<Self, String> {
        let t = text.trim();
        let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
        let (num, unit) = t.split_at(split);
        let n: u64 = num
            .parse()
            .map_err(|_| format!("`{text}` is not a duration such as `5m`"))?;
        let mult = match unit {
            "" | "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => 86_400,
            "w" => 604_800,
            _ => return Err(format!("`{text}` has an unknown unit (s, m, h, d, w)")),
        };
        n.checked_mul(mult)
            .map(Self)
            .ok_or_else(|| format!("`{text}` is too long"))
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        if s != 0 && s.is_multiple_of(86_400) {
            write!(f, "{}d", s / 86_400)
        } else if s != 0 && s.is_multiple_of(3_600) {
            write!(f, "{}h", s / 3_600)
        } else if s != 0 && s.is_multiple_of(60) {
            write!(f, "{}m", s / 60)
        } else {
            write!(f, "{s}s")
        }
    }
}

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::Number(n) => n
                .as_u64()
                .map(Self)
                .ok_or_else(|| serde::de::Error::custom("durations are whole seconds")),
            Value::String(s) => Self::parse(&s).map_err(serde::de::Error::custom),
            _ => Err(serde::de::Error::custom("expected a duration such as `5m`")),
        }
    }
}

/// Whether a rule's actions run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    /// Alerts are recorded with `would_act = true`; actions are skipped.
    #[default]
    Monitor,
    /// Alerts are raised and actions run.
    Active,
}

/// Where a rule applies. The tenant is implied by the store the rule lives
/// in; an empty host group list means every host in the tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleScope {
    /// Host group IDs or names; the event's `host.groups` must include one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_groups: Vec<String>,
}

/// The threshold an aggregation must reach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Threshold {
    /// `count >= min` matching events in the window.
    Count {
        /// The least number of events.
        min: u64,
    },
    /// `distinct(field) >= min` values in the window.
    Distinct {
        /// The field whose distinct values are counted.
        field: String,
        /// The least number of distinct values.
        min: u64,
    },
}

/// A windowed threshold over matching events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Aggregation {
    /// Fields that partition the count (for example `host.id`).
    #[serde(default)]
    pub group_by: Vec<String>,
    /// The window, 1 minute to 24 hours.
    pub window: Duration,
    /// The threshold.
    pub threshold: Threshold,
}

/// A simple sequence: every step must match, in order, within `within`, on
/// events that agree on the `same` fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Correlation {
    /// Two or more step expressions.
    pub steps: Vec<String>,
    /// The longest span from the first to the last step.
    pub within: Duration,
    /// Fields the steps must share (`host.id`, `user.sid`, `process.key`).
    #[serde(default)]
    pub same: Vec<String>,
}

/// Alert deduplication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    /// Template with `{field}` placeholders; `{rule.id}` is the rule.
    #[serde(default = "default_dedup_key")]
    pub dedup_key: String,
    /// Matches within this period of the last one add to the open alert.
    #[serde(default = "default_quiet")]
    pub quiet_period: Duration,
}

fn default_dedup_key() -> String {
    DEFAULT_DEDUP_KEY.to_owned()
}

const fn default_quiet() -> Duration {
    Duration(DEFAULT_QUIET_SECS)
}

impl Default for Suppression {
    fn default() -> Self {
        Self {
            dedup_key: default_dedup_key(),
            quiet_period: default_quiet(),
        }
    }
}

/// How alerts from a rule are grouped into incidents automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentGrouping {
    /// Alerts on the same host within 24 hours share an incident.
    Host,
    /// Alerts for the same user within 24 hours share an incident.
    User,
}

fn default_true() -> bool {
    true
}

fn default_match() -> String {
    "true".to_owned()
}

fn is_default_suppression(s: &Suppression) -> bool {
    *s == Suppression::default()
}

/// One alert rule as stored and exchanged.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRule {
    /// Stable ID (`[a-z0-9_.-]`, 1-64 bytes).
    pub id: String,
    /// Display name.
    pub name: String,
    /// What the rule detects and why.
    #[serde(default)]
    pub description: String,
    /// Whether the rule is evaluated at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Monitor or active.
    #[serde(default)]
    pub mode: RuleMode,
    /// RFC 3339 time at which a monitor rule switches to active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_activate_at: Option<String>,
    /// Alert severity.
    pub severity: Severity,
    /// Where the rule applies.
    #[serde(default)]
    pub scope: RuleScope,
    /// The event match expression ([`super::expr`]).
    #[serde(rename = "match", default = "default_match")]
    pub match_expr: String,
    /// Optional windowed threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregation: Option<Aggregation>,
    /// Optional sequence correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<Correlation>,
    /// Deduplication.
    #[serde(default, skip_serializing_if = "is_default_suppression")]
    pub suppression: Suppression,
    /// Actions run when the rule fires in active mode.
    #[serde(default)]
    pub actions: Vec<ActionSpec>,
    /// Points added to the host threat score each time the rule fires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_score_delta: Option<f64>,
    /// Automatic incident grouping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_group_by: Option<IncidentGrouping>,
    /// Free-form tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// The owning team or person.
    #[serde(default)]
    pub owner: String,
}

/// Why a rule was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleError {
    /// The rule ID, if known.
    pub rule_id: Option<String>,
    /// The offending part (`match`, `aggregation.window`, ...).
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.rule_id {
            Some(id) => write!(f, "rule `{id}`: {}: {}", self.path, self.message),
            None => write!(f, "{}: {}", self.path, self.message),
        }
    }
}

impl std::error::Error for RuleError {}

/// A dedup key template, split into literal text and fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyPart {
    /// Literal text.
    Text(String),
    /// The rule ID.
    RuleId,
    /// A field of the event.
    Field(Field),
}

/// A rule ready to evaluate.
#[derive(Clone, Debug)]
pub struct CompiledRule {
    /// The source rule.
    pub rule: AlertRule,
    /// The compiled `match`.
    pub matcher: Expr,
    /// Compiled `group_by` fields.
    pub group_by: Vec<Field>,
    /// The field for a distinct-count threshold.
    pub distinct: Option<Field>,
    /// Compiled correlation steps.
    pub steps: Vec<Expr>,
    /// Compiled correlation `same` fields.
    pub same: Vec<Field>,
    /// The dedup key template.
    pub dedup: Vec<KeyPart>,
    /// `auto_activate_at` in seconds since the epoch.
    pub auto_activate_secs: Option<i64>,
}

impl CompiledRule {
    /// The mode in effect at `now_secs`, honouring `auto_activate_at`.
    #[must_use]
    pub fn effective_mode(&self, now_secs: i64) -> RuleMode {
        match (self.rule.mode, self.auto_activate_secs) {
            (RuleMode::Monitor, Some(at)) if now_secs >= at => RuleMode::Active,
            (mode, _) => mode,
        }
    }
}

impl AlertRule {
    fn err(&self, path: &str, message: impl Into<String>) -> RuleError {
        RuleError {
            rule_id: Some(self.id.clone()),
            path: path.to_owned(),
            message: message.into(),
        }
    }

    fn expr(&self, path: &str, src: &str) -> Result<Expr, RuleError> {
        Expr::parse(src).map_err(|e: ExprError| self.err(path, e.to_string()))
    }

    fn fields(&self, path: &str, names: &[String]) -> Result<Vec<Field>, RuleError> {
        if names.len() > MAX_KEY_FIELDS {
            return Err(self.err(path, format!("at most {MAX_KEY_FIELDS} fields")));
        }
        names
            .iter()
            .map(|n| Field::parse(n).map_err(|m| self.err(path, m)))
            .collect()
    }

    fn window(&self, path: &str, d: Duration) -> Result<(), RuleError> {
        if (MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&d.secs()) {
            Ok(())
        } else {
            Err(self.err(path, "must be between 1m and 24h"))
        }
    }

    /// Checks every bound and compiles the rule.
    ///
    /// # Errors
    ///
    /// Returns the first [`RuleError`] found.
    pub fn compile(&self) -> Result<CompiledRule, RuleError> {
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        {
            return Err(self.err("id", "1-64 bytes of [a-z0-9_.-]"));
        }
        if self.name.trim().is_empty() || self.name.len() > 200 {
            return Err(self.err("name", "1-200 bytes"));
        }
        if self.description.len() > 4000 || self.owner.len() > 200 {
            return Err(self.err("description", "description or owner too long"));
        }
        if self.tags.len() > MAX_TAGS || self.tags.iter().any(|t| t.is_empty() || t.len() > 64) {
            return Err(self.err("tags", format!("at most {MAX_TAGS} tags of 1-64 bytes")));
        }
        if self.scope.host_groups.len() > 256 {
            return Err(self.err("scope.host_groups", "at most 256 host groups"));
        }
        let matcher = self.expr("match", &self.match_expr)?;
        let auto_activate_secs = match &self.auto_activate_at {
            None => None,
            Some(text) => Some(
                text.parse::<jiff::Timestamp>()
                    .map_err(|e| self.err("auto_activate_at", format!("not RFC 3339: {e}")))?
                    .as_second(),
            ),
        };
        let (group_by, distinct) = match &self.aggregation {
            None => (Vec::new(), None),
            Some(agg) => {
                self.window("aggregation.window", agg.window)?;
                let group_by = self.fields("aggregation.group_by", &agg.group_by)?;
                let distinct = match &agg.threshold {
                    Threshold::Count { min } | Threshold::Distinct { min, .. } if *min == 0 => {
                        return Err(self.err("aggregation.threshold", "min must be at least 1"));
                    }
                    Threshold::Count { .. } => None,
                    Threshold::Distinct { field, .. } => Some(
                        Field::parse(field)
                            .map_err(|m| self.err("aggregation.threshold.field", m))?,
                    ),
                };
                (group_by, distinct)
            }
        };
        let (steps, same) = match &self.correlation {
            None => (Vec::new(), Vec::new()),
            Some(c) => {
                if self.aggregation.is_some() {
                    return Err(self.err(
                        "correlation",
                        "a rule has either an aggregation or a correlation",
                    ));
                }
                if c.steps.len() < 2 || c.steps.len() > MAX_STEPS {
                    return Err(self.err("correlation.steps", format!("2 to {MAX_STEPS} steps")));
                }
                self.window("correlation.within", c.within)?;
                let steps = c
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(i, s)| self.expr(&format!("correlation.steps[{i}]"), s))
                    .collect::<Result<Vec<_>, _>>()?;
                (steps, self.fields("correlation.same", &c.same)?)
            }
        };
        if self.suppression.quiet_period.secs() > MAX_QUIET_SECS {
            return Err(self.err("suppression.quiet_period", "at most 7d"));
        }
        let dedup = parse_template(&self.suppression.dedup_key)
            .map_err(|m| self.err("suppression.dedup_key", m))?;
        if self.actions.len() > MAX_ACTIONS {
            return Err(self.err("actions", format!("at most {MAX_ACTIONS} actions")));
        }
        for (i, a) in self.actions.iter().enumerate() {
            a.validate()
                .map_err(|m| self.err(&format!("actions[{i}]"), m))?;
        }
        if let Some(d) = self.threat_score_delta
            && (!d.is_finite() || d.abs() > MAX_THREAT_DELTA)
        {
            return Err(self.err(
                "threat_score_delta",
                format!("a finite number within ±{MAX_THREAT_DELTA}"),
            ));
        }
        Ok(CompiledRule {
            rule: self.clone(),
            matcher,
            group_by,
            distinct,
            steps,
            same,
            dedup,
            auto_activate_secs,
        })
    }
}

fn parse_template(template: &str) -> Result<Vec<KeyPart>, String> {
    if template.is_empty() || template.len() > 256 {
        return Err("1-256 bytes".to_owned());
    }
    let mut parts = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (text, tail) = rest.split_at(open);
        if !text.is_empty() {
            parts.push(KeyPart::Text(text.to_owned()));
        }
        let Some(close) = tail.find('}') else {
            return Err("unclosed `{`".to_owned());
        };
        let name = tail.get(1..close).unwrap_or_default();
        parts.push(if name == "rule.id" {
            KeyPart::RuleId
        } else {
            KeyPart::Field(Field::parse(name)?)
        });
        rest = tail.get(close + 1..).unwrap_or_default();
        if parts.len() > 16 {
            return Err("at most 16 parts".to_owned());
        }
    }
    if !rest.is_empty() {
        parts.push(KeyPart::Text(rest.to_owned()));
    }
    Ok(parts)
}

// ---------------------------------------------------------------------------
// YAML
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(untagged)]
enum RuleFile {
    Wrapped { rules: Vec<AlertRule> },
    List(Vec<AlertRule>),
    One(Box<AlertRule>),
}

/// Reads rules from YAML (or JSON): a single rule, a list of rules, or a
/// map with a `rules` list. Every rule is compiled to check it.
///
/// # Errors
///
/// Returns a [`RuleError`] for unreadable YAML, an unknown field or an
/// invalid rule.
pub fn rules_from_yaml(input: &str) -> Result<Vec<AlertRule>, RuleError> {
    let fail = |message: String| RuleError {
        rule_id: None,
        path: "yaml".to_owned(),
        message,
    };
    if input.len() > MAX_YAML_BYTES {
        return Err(fail(format!("at most {MAX_YAML_BYTES} bytes")));
    }
    let limits = palisade_policy::dsl::Limits {
        max_bytes: MAX_YAML_BYTES,
        max_depth: 32,
        max_nodes: 200_000,
        max_lookahead: 64 * 1024,
    };
    let value =
        palisade_policy::dsl::to_json_value(input, &limits).map_err(|e| fail(e.to_string()))?;
    let rules = match serde_json::from_value::<RuleFile>(value.clone()) {
        Ok(RuleFile::Wrapped { rules } | RuleFile::List(rules)) => rules,
        Ok(RuleFile::One(rule)) => vec![*rule],
        Err(_) => {
            // Re-read as one rule for a precise message.
            let one: AlertRule = serde_json::from_value(value).map_err(|e| fail(e.to_string()))?;
            vec![one]
        }
    };
    if rules.len() > MAX_IMPORT_RULES {
        return Err(fail(format!("at most {MAX_IMPORT_RULES} rules")));
    }
    for rule in &rules {
        rule.compile()?;
    }
    Ok(rules)
}

/// Writes rules as YAML (`rules:` list), readable by [`rules_from_yaml`].
#[must_use]
pub fn rules_to_yaml(rules: &[AlertRule]) -> String {
    let value = serde_json::json!({ "rules": rules });
    let mut out = String::from("# Palisade alert rules (#201)\n");
    emit_block(&value, 0, &mut out);
    out
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("null".to_owned()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        // A JSON string is a valid YAML double-quoted scalar.
        Value::String(s) => Some(Value::String(s.clone()).to_string()),
        Value::Array(a) if a.is_empty() => Some("[]".to_owned()),
        Value::Object(m) if m.is_empty() => Some("{}".to_owned()),
        _ => None,
    }
}

fn key(k: &str) -> String {
    if !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        k.to_owned()
    } else {
        Value::String(k.to_owned()).to_string()
    }
}

fn emit_block(v: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                match scalar(child) {
                    Some(s) => out.push_str(&format!("{pad}{}: {s}\n", key(k))),
                    None => {
                        out.push_str(&format!("{pad}{}:\n", key(k)));
                        emit_block(child, indent + 2, out);
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match scalar(item) {
                    Some(s) => out.push_str(&format!("{pad}- {s}\n")),
                    None => {
                        let mut child = String::new();
                        emit_block(item, indent + 2, &mut child);
                        let body = child.get(indent + 2..).unwrap_or_default();
                        out.push_str(&format!("{pad}- {body}"));
                    }
                }
            }
        }
        other => {
            if let Some(s) = scalar(other) {
                out.push_str(&format!("{pad}{s}\n"));
            }
        }
    }
}
