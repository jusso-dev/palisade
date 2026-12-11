//! Body templates for `template`-format webhooks (#188).
//!
//! A deliberately tiny, logic-free substitution language:
//!
//! - `{{ field.path }}` reads a value from the event envelope (`id`, `type`,
//!   `spec_version`, `tenant_id`, `occurred_at`, `sequence`, `data.*`,
//!   `links.*`). Filters follow a pipe: `| json` (encode as a JSON value),
//!   `| urlencode` (form-encode) and `| truncate(n)` (keep the first `n`
//!   characters). Filters apply left to right.
//! - `%%Field%%` is a named placeholder from [`PLACEHOLDERS`], compared
//!   without case. It is shorthand for the mapped `{{ path }}`.
//!
//! Escaping is context-aware and automatic: unless a value was already
//! encoded by `| json` or `| urlencode`, it is escaped for the template's
//! [`EscapeContext`] (JSON string contents for JSON bodies, form encoding
//! for `application/x-www-form-urlencoded`, unchanged for text). A JSON
//! template must render to valid JSON. Unknown placeholders, fields and
//! filters fail at compile (save) time, and the rendered body is capped at
//! [`MAX_RENDERED_BYTES`].

#![forbid(unsafe_code)]

use serde_json::Value;

/// The largest rendered body, in bytes (64 KiB).
pub const MAX_RENDERED_BYTES: usize = 64 * 1024;
/// The largest template source, in bytes.
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;
/// The most path segments in one field reference.
const MAX_PATH_SEGMENTS: usize = 16;

/// The top-level envelope fields a template may read.
pub const ENVELOPE_ROOTS: &[&str] = &[
    "id",
    "type",
    "spec_version",
    "tenant_id",
    "occurred_at",
    "sequence",
    "data",
    "links",
];

/// The documented `%%Field%%` placeholders and the envelope path each reads.
pub const PLACEHOLDERS: &[(&str, &str)] = &[
    ("EventId", "id"),
    ("EventType", "type"),
    ("TenantId", "tenant_id"),
    ("OccurredAt", "occurred_at"),
    ("Sequence", "sequence"),
    ("Hostname", "data.computer.hostname"),
    ("ComputerId", "data.computer.id"),
    ("UserName", "data.user.name"),
    ("FilePath", "data.file.path"),
    ("FileName", "data.file.name"),
    ("Sha256", "data.file.sha256"),
    ("Publisher", "data.file.publisher"),
    ("Reason", "data.reason"),
    ("RequestId", "data.request_id"),
    ("Status", "data.status"),
    ("Duration", "data.duration"),
    ("PolicyName", "data.policy.name"),
    ("PolicyVersion", "data.policy.version"),
    ("ActionType", "data.action_type"),
    ("ApprovalLink", "links.console"),
    ("ConsoleLink", "links.console"),
    ("ApiLink", "links.api"),
    ("ApproveLink", "links.approve"),
    ("DenyLink", "links.deny"),
];

/// A shipped, editable starting template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinTemplate {
    /// The name used to select it.
    pub name: &'static str,
    /// The content type it renders.
    pub content_type: &'static str,
    /// The template source.
    pub body: &'static str,
}

/// The built-in templates: generic JSON, a generic team-chat card and a
/// generic ITSM "create ticket" payload.
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[
    BuiltinTemplate {
        name: "generic_json",
        content_type: "application/json",
        body: r#"{"id": "{{id}}", "type": "{{type}}", "tenant_id": "{{tenant_id}}", "occurred_at": "{{occurred_at}}", "hostname": "%%Hostname%%", "user": "%%UserName%%", "reason": "%%Reason%%", "link": "%%ConsoleLink%%", "data": {{data | json}}}"#,
    },
    BuiltinTemplate {
        name: "chat_card",
        content_type: "application/json",
        body: r#"{"type": "message", "title": "Palisade: {{type}}", "sections": [{"facts": [{"name": "Computer", "value": "%%Hostname%%"}, {"name": "User", "value": "%%UserName%%"}, {"name": "File", "value": "%%FileName%%"}, {"name": "Reason", "value": "%%Reason%%"}]}], "actions": [{"type": "open_url", "title": "Open in console", "url": "%%ConsoleLink%%"}]}"#,
    },
    BuiltinTemplate {
        name: "itsm_ticket",
        content_type: "application/json",
        body: r#"{"short_description": "Palisade {{type}} on %%Hostname%%", "description": "{{data.reason | truncate(1000)}}", "category": "security", "correlation_id": "{{id}}", "caller": "%%UserName%%", "urgency": "3"}"#,
    },
];

/// Finds a built-in template by name.
#[must_use]
pub fn builtin(name: &str) -> Option<&'static BuiltinTemplate> {
    BUILTIN_TEMPLATES.iter().find(|t| t.name == name)
}

/// How substituted values are escaped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeContext {
    /// Inside a JSON body: values become JSON string contents.
    Json,
    /// A form body: values are form-encoded.
    Form,
    /// Plain text: values are inserted unchanged.
    Text,
}

impl EscapeContext {
    /// The context for a `Content-Type` value.
    #[must_use]
    pub fn for_content_type(content_type: &str) -> Self {
        let lower = content_type.to_ascii_lowercase();
        let essence = lower.split(';').next().unwrap_or_default().trim();
        if essence == "application/x-www-form-urlencoded" {
            Self::Form
        } else if essence.ends_with("/json") || essence.ends_with("+json") {
            Self::Json
        } else {
            Self::Text
        }
    }
}

/// Template compile and render errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplateError {
    /// The template is malformed.
    Syntax(String),
    /// A `%%Field%%` placeholder is not in [`PLACEHOLDERS`].
    UnknownPlaceholder(String),
    /// A `{{ path }}` does not start at a known envelope field.
    UnknownField(String),
    /// A filter is not `json`, `urlencode` or `truncate(n)`.
    UnknownFilter(String),
    /// The template or its rendering exceeds the size limit.
    TooLarge {
        /// The size reached, in bytes.
        bytes: usize,
    },
    /// The rendered body is not valid for its content type.
    InvalidOutput(String),
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax(m) => write!(f, "template syntax: {m}"),
            Self::UnknownPlaceholder(p) => write!(f, "unknown placeholder `%%{p}%%`"),
            Self::UnknownField(p) => write!(f, "unknown template field `{p}`"),
            Self::UnknownFilter(p) => write!(f, "unknown template filter `{p}`"),
            Self::TooLarge { bytes } => write!(
                f,
                "template output of {bytes} bytes exceeds {MAX_RENDERED_BYTES} bytes"
            ),
            Self::InvalidOutput(m) => write!(f, "template output: {m}"),
        }
    }
}

impl std::error::Error for TemplateError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Filter {
    Json,
    UrlEncode,
    Truncate(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Field {
        path: Vec<String>,
        filters: Vec<Filter>,
    },
}

/// A compiled template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    context: EscapeContext,
    segments: Vec<Segment>,
}

impl Template {
    /// Compiles `source` for `context`.
    ///
    /// # Errors
    ///
    /// [`TemplateError`] for malformed syntax and unknown placeholders,
    /// fields or filters.
    pub fn compile(source: &str, context: EscapeContext) -> Result<Self, TemplateError> {
        if source.len() > MAX_TEMPLATE_BYTES {
            return Err(TemplateError::TooLarge {
                bytes: source.len(),
            });
        }
        let mut segments = Vec::new();
        let mut literal = String::new();
        let mut rest = source;
        while !rest.is_empty() {
            let next_brace = rest.find("{{");
            let next_pct = rest.find("%%");
            let (pos, is_brace) = match (next_brace, next_pct) {
                (None, None) => {
                    literal.push_str(rest);
                    break;
                }
                (Some(b), Some(p)) if p < b => (p, false),
                (Some(b), _) => (b, true),
                (None, Some(p)) => (p, false),
            };
            literal.push_str(&rest[..pos]);
            let after = &rest[pos + 2..];
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
            if is_brace {
                let end = after
                    .find("}}")
                    .ok_or_else(|| TemplateError::Syntax("unterminated `{{`".to_owned()))?;
                segments.push(parse_expression(&after[..end])?);
                rest = &after[end + 2..];
            } else {
                let end = after
                    .find("%%")
                    .ok_or_else(|| TemplateError::Syntax("unterminated `%%`".to_owned()))?;
                let name = &after[..end];
                if name.is_empty()
                    || name.len() > 64
                    || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(TemplateError::Syntax(
                        "`%%` must enclose a placeholder name".to_owned(),
                    ));
                }
                let path = PLACEHOLDERS
                    .iter()
                    .find(|(p, _)| p.eq_ignore_ascii_case(name))
                    .map(|(_, path)| *path)
                    .ok_or_else(|| TemplateError::UnknownPlaceholder(name.to_owned()))?;
                segments.push(Segment::Field {
                    path: path.split('.').map(str::to_owned).collect(),
                    filters: Vec::new(),
                });
                rest = &after[end + 2..];
            }
        }
        if !literal.is_empty() {
            segments.push(Segment::Literal(literal));
        }
        Ok(Self { context, segments })
    }

    /// The escape context this template was compiled for.
    #[must_use]
    pub const fn context(&self) -> EscapeContext {
        self.context
    }

    /// Renders against `envelope`.
    ///
    /// # Errors
    ///
    /// [`TemplateError::TooLarge`] past [`MAX_RENDERED_BYTES`], and
    /// [`TemplateError::InvalidOutput`] when a JSON template does not render
    /// to valid JSON.
    pub fn render(&self, envelope: &Value) -> Result<String, TemplateError> {
        let mut out = String::new();
        for segment in &self.segments {
            match segment {
                Segment::Literal(s) => out.push_str(s),
                Segment::Field { path, filters } => {
                    out.push_str(&apply(lookup(envelope, path), filters, self.context));
                }
            }
            if out.len() > MAX_RENDERED_BYTES {
                return Err(TemplateError::TooLarge { bytes: out.len() });
            }
        }
        if self.context == EscapeContext::Json && serde_json::from_str::<Value>(&out).is_err() {
            return Err(TemplateError::InvalidOutput(
                "a JSON template did not render to valid JSON".to_owned(),
            ));
        }
        Ok(out)
    }
}

fn parse_expression(inner: &str) -> Result<Segment, TemplateError> {
    let mut parts = inner.split('|');
    let path_raw = parts.next().unwrap_or_default().trim();
    if path_raw.is_empty() {
        return Err(TemplateError::Syntax("empty `{{ }}`".to_owned()));
    }
    let path: Vec<String> = path_raw.split('.').map(str::to_owned).collect();
    if path.len() > MAX_PATH_SEGMENTS
        || path
            .iter()
            .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        return Err(TemplateError::Syntax(format!(
            "invalid field path `{path_raw}`"
        )));
    }
    if !ENVELOPE_ROOTS.contains(&path[0].as_str()) {
        return Err(TemplateError::UnknownField(path_raw.to_owned()));
    }
    let mut filters = Vec::new();
    for raw in parts {
        let f = raw.trim();
        let filter = match f {
            "json" => Filter::Json,
            "urlencode" => Filter::UrlEncode,
            _ => {
                let n = f
                    .strip_prefix("truncate(")
                    .and_then(|r| r.strip_suffix(')'))
                    .and_then(|n| n.trim().parse::<usize>().ok())
                    .ok_or_else(|| TemplateError::UnknownFilter(f.to_owned()))?;
                if n == 0 || n > MAX_RENDERED_BYTES {
                    return Err(TemplateError::Syntax(format!(
                        "truncate length must be 1..={MAX_RENDERED_BYTES}"
                    )));
                }
                Filter::Truncate(n)
            }
        };
        filters.push(filter);
    }
    Ok(Segment::Field { path, filters })
}

fn lookup<'a>(root: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path {
        cur = match cur {
            Value::Object(map) => map.get(seg)?,
            Value::Array(items) => items.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

enum Cur {
    Raw(Value),
    Text(String),
    Encoded(String),
}

fn as_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn json_string(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

fn url_encode(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn apply(value: Option<&Value>, filters: &[Filter], context: EscapeContext) -> String {
    let mut cur = Cur::Raw(value.cloned().unwrap_or(Value::Null));
    for filter in filters {
        cur = match (filter, cur) {
            (Filter::Json, Cur::Raw(v)) => Cur::Encoded(v.to_string()),
            (Filter::Json, Cur::Text(s) | Cur::Encoded(s)) => Cur::Encoded(json_string(&s)),
            (Filter::UrlEncode, Cur::Raw(v)) => Cur::Encoded(url_encode(&as_text(&v))),
            (Filter::UrlEncode, Cur::Text(s) | Cur::Encoded(s)) => Cur::Encoded(url_encode(&s)),
            (Filter::Truncate(n), Cur::Raw(v)) => Cur::Text(as_text(&v).chars().take(*n).collect()),
            (Filter::Truncate(n), Cur::Text(s)) => Cur::Text(s.chars().take(*n).collect()),
            (Filter::Truncate(n), Cur::Encoded(s)) => Cur::Encoded(s.chars().take(*n).collect()),
        };
    }
    let text = match cur {
        Cur::Encoded(s) => return s,
        Cur::Raw(v) => as_text(&v),
        Cur::Text(s) => s,
    };
    match context {
        EscapeContext::Json => {
            let quoted = json_string(&text);
            quoted[1..quoted.len() - 1].to_owned()
        }
        EscapeContext::Form => url_encode(&text),
        EscapeContext::Text => text,
    }
}
