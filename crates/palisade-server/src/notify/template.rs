//! Notification templates (#205): subject, text, HTML and card bodies with
//! `{{ variable | filter(args) }}` substitution.
//!
//! Safety properties, each covered by tests:
//!
//! - **Escaping per output context.** A value substituted into HTML is
//!   HTML-escaped, into a JSON template it is JSON-string escaped, into a
//!   subject it loses every control character (no header injection), and
//!   into text it loses every control character but newline and tab.
//!   Values are substituted once and never re-parsed, so a value containing
//!   `{{ ... }}` stays literal.
//! - **Secret redaction.** A variable whose name marks it as secret
//!   ([`crate::redact::is_sensitive_name`]) renders as `[REDACTED]`, and
//!   every value passes through [`crate::redact::redact_text`] (bearer
//!   credentials, API tokens, PEM private keys).
//! - **PII minimisation.** `process.cmdline` renders as an empty string
//!   unless the rule sets `include_cmdline` (off by default).
//! - **Bounded work.** Templates and rendered output have size limits, and
//!   templates are compiled (and filter arguments checked) when saved.
//!
//! Filters: `date(fmt, tz)` (strftime format, IANA zone, default UTC; input
//! is epoch seconds or RFC 3339), `truncate(n)` (characters, adds `…`),
//! `default(text)`, `upper` and `lower`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::NotifyError;
use super::event::{NotificationEvent, Severity};
use crate::redact::{is_sensitive_name, redact_text};
use crate::secret::REDACTED;

/// The largest template source accepted, in bytes.
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;
/// The largest rendered output, in bytes. Longer output is cut.
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// The largest single substituted value, in characters, before `…`.
pub const MAX_VALUE_CHARS: usize = 4096;
/// The most filters on one placeholder.
const MAX_FILTERS: usize = 8;
/// The fallback locale.
pub const FALLBACK_LOCALE: &str = "en";
/// Variables only the server sets; event fields with these names are ignored.
pub const RESERVED_VARS: &[&str] = &[
    "console_url",
    "request.approve_url",
    "request.deny_url",
    "request.review_url",
    "tenant.name",
    "branding.logo_url",
    "recipient.name",
];

/// The output context a template renders into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Escape {
    /// Plain text body: control characters other than `\n` and `\t` removed.
    Text,
    /// A single-line header such as a subject: every control character
    /// becomes a space.
    Line,
    /// HTML element content or a quoted attribute value.
    Html,
    /// The inside of a JSON string literal.
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Filter {
    Date { fmt: String, tz: Option<String> },
    Truncate(usize),
    Default(String),
    Upper,
    Lower,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Text(String),
    Var { name: String, filters: Vec<Filter> },
}

/// A compiled template string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compiled {
    nodes: Vec<Node>,
}

impl Compiled {
    /// Compiles `source`.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Template`] for oversized input, unclosed or empty
    /// placeholders, bad variable names, and unknown filters or arguments.
    pub fn compile(source: &str) -> Result<Self, NotifyError> {
        if source.len() > MAX_TEMPLATE_BYTES {
            return Err(err("template is too large"));
        }
        let mut nodes = Vec::new();
        let mut rest = source;
        while let Some(open) = rest.find("{{") {
            if open > 0 {
                nodes.push(Node::Text(rest[..open].to_owned()));
            }
            let after = &rest[open + 2..];
            let close = find_close(after).ok_or_else(|| err("unclosed `{{` placeholder"))?;
            nodes.push(parse_placeholder(&after[..close])?);
            rest = &after[close + 2..];
        }
        if !rest.is_empty() {
            nodes.push(Node::Text(rest.to_owned()));
        }
        Ok(Self { nodes })
    }

    /// The variable names this template references.
    pub fn variables(&self) -> impl Iterator<Item = &str> {
        self.nodes.iter().filter_map(|n| match n {
            Node::Var { name, .. } => Some(name.as_str()),
            Node::Text(_) => None,
        })
    }

    /// Renders with `vars`, escaping every substituted value for `escape`.
    #[must_use]
    pub fn render(&self, vars: &Vars, escape: Escape) -> String {
        let mut out = String::new();
        for node in &self.nodes {
            match node {
                Node::Text(t) => out.push_str(t),
                Node::Var { name, filters } => {
                    let mut value = vars.get(name);
                    for f in filters {
                        value = apply_filter(f, value);
                    }
                    let value = clamp_chars(&value, MAX_VALUE_CHARS);
                    let value = if escape == Escape::Html && name.ends_with("_url") {
                        safe_url(&value).to_owned()
                    } else {
                        value
                    };
                    escape_into(&mut out, &value, escape);
                }
            }
            if out.len() > MAX_OUTPUT_BYTES {
                let mut cut = MAX_OUTPUT_BYTES;
                while !out.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.truncate(cut);
                break;
            }
        }
        out
    }
}

fn err(m: &str) -> NotifyError {
    NotifyError::Template(m.to_owned())
}

/// Finds the `}}` that closes a placeholder, skipping quoted arguments.
fn find_close(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quoted = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if quoted => i += 1,
            b'"' => quoted = !quoted,
            b'}' if !quoted && bytes.get(i + 1) == Some(&b'}') => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && !name.starts_with('.')
        && !name.ends_with('.')
}

fn parse_placeholder(inner: &str) -> Result<Node, NotifyError> {
    let parts = split_pipes(inner);
    let mut parts = parts.iter().map(|p| p.trim());
    let name = parts.next().unwrap_or_default();
    if !is_var_name(name) {
        return Err(err("placeholder needs a variable name"));
    }
    let mut filters = Vec::new();
    for raw in parts {
        if filters.len() == MAX_FILTERS {
            return Err(err("too many filters"));
        }
        filters.push(parse_filter(raw)?);
    }
    Ok(Node::Var {
        name: name.to_owned(),
        filters,
    })
}

fn split_pipes(s: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut quoted = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        let cur = parts.last_mut();
        match c {
            '\\' if quoted => {
                if let Some(cur) = cur {
                    cur.push(c);
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                }
            }
            '"' => {
                quoted = !quoted;
                if let Some(cur) = cur {
                    cur.push(c);
                }
            }
            '|' if !quoted => parts.push(String::new()),
            _ => {
                if let Some(cur) = cur {
                    cur.push(c);
                }
            }
        }
    }
    parts
}

fn parse_filter(raw: &str) -> Result<Filter, NotifyError> {
    let (name, args) = match raw.split_once('(') {
        Some((n, rest)) => {
            let inner = rest
                .trim_end()
                .strip_suffix(')')
                .ok_or_else(|| err("filter arguments need a closing `)`"))?;
            (n.trim(), parse_args(inner)?)
        }
        None => (raw, Vec::new()),
    };
    match (name, args.as_slice()) {
        ("date", [fmt]) => Ok(Filter::Date {
            fmt: check_date_fmt(fmt)?,
            tz: None,
        }),
        ("date", [fmt, tz]) => {
            jiff::tz::TimeZone::get(tz).map_err(|_| err("unknown time zone in `date`"))?;
            Ok(Filter::Date {
                fmt: check_date_fmt(fmt)?,
                tz: Some(tz.clone()),
            })
        }
        ("truncate", [n]) => n
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX_VALUE_CHARS).contains(n))
            .map(Filter::Truncate)
            .ok_or_else(|| err("`truncate` needs a length from 1 to 4096")),
        ("default", [d]) => Ok(Filter::Default(d.clone())),
        ("upper", []) => Ok(Filter::Upper),
        ("lower", []) => Ok(Filter::Lower),
        _ => Err(err("unknown filter or wrong arguments")),
    }
}

fn check_date_fmt(fmt: &str) -> Result<String, NotifyError> {
    let sample = jiff::Timestamp::UNIX_EPOCH.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    jiff::fmt::strtime::format(fmt, &sample).map_err(|_| err("invalid `date` format"))?;
    Ok(fmt.to_owned())
}

/// Parses comma-separated arguments: `"quoted strings"` or bare words.
fn parse_args(inner: &str) -> Result<Vec<String>, NotifyError> {
    let mut args = Vec::new();
    let mut chars = inner.trim().chars().peekable();
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut arg = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                match c {
                    '\\' => arg.push(chars.next().ok_or_else(|| err("dangling escape"))?),
                    '"' => {
                        closed = true;
                        break;
                    }
                    _ => arg.push(c),
                }
            }
            if !closed {
                return Err(err("unterminated string argument"));
            }
            while chars.peek().is_some_and(|c| c.is_whitespace()) {
                chars.next();
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                arg.push(c);
                chars.next();
            }
            arg = arg.trim().to_owned();
            if arg.is_empty() {
                return Err(err("empty filter argument"));
            }
        }
        args.push(arg);
        match chars.next() {
            None => break,
            Some(',') => {
                if chars.peek().is_none() {
                    return Err(err("trailing comma in filter arguments"));
                }
            }
            Some(_) => return Err(err("expected `,` between filter arguments")),
        }
    }
    Ok(args)
}

fn apply_filter(f: &Filter, value: String) -> String {
    match f {
        Filter::Default(d) => {
            if value.trim().is_empty() {
                d.clone()
            } else {
                value
            }
        }
        Filter::Truncate(n) => clamp_chars(&value, *n),
        Filter::Upper => value.to_uppercase(),
        Filter::Lower => value.to_lowercase(),
        Filter::Date { fmt, tz } => format_date(&value, fmt, tz.as_deref()).unwrap_or(value),
    }
}

fn format_date(value: &str, fmt: &str, tz: Option<&str>) -> Option<String> {
    let ts = match value.trim().parse::<i64>() {
        Ok(secs) => jiff::Timestamp::from_second(secs).ok()?,
        Err(_) => value.trim().parse::<jiff::Timestamp>().ok()?,
    };
    let zone = match tz {
        Some(name) => jiff::tz::TimeZone::get(name).ok()?,
        None => jiff::tz::TimeZone::UTC,
    };
    jiff::fmt::strtime::format(fmt, &ts.to_zoned_datetime(zone)).ok()
}

fn clamp_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    let mut out: String = value.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// `value` if it is an absolute `https://` or `http://` URL, else `#`.
fn safe_url(value: &str) -> &str {
    let lower = value.trim_start().to_ascii_lowercase();
    if value.is_empty() || lower.starts_with("https://") || lower.starts_with("http://") {
        value
    } else {
        "#"
    }
}

/// Escapes `value` for `escape` into `out`.
pub fn escape_into(out: &mut String, value: &str, escape: Escape) {
    match escape {
        Escape::Html => {
            for line in value.split_inclusive('\n') {
                let (body, nl) = match line.strip_suffix('\n') {
                    Some(b) => (b, true),
                    None => (line, false),
                };
                let body: String = body
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\t')
                    .collect();
                palisade_console::html::escape_html_into(out, &body);
                if nl {
                    out.push_str("<br>\n");
                }
            }
        }
        Escape::Json => {
            let quoted = Value::String(value.to_owned()).to_string();
            out.push_str(&quoted[1..quoted.len() - 1]);
        }
        Escape::Text => out.extend(
            value
                .chars()
                .filter(|c| !c.is_control() || *c == '\n' || *c == '\t'),
        ),
        Escape::Line => out.extend(value.chars().map(|c| if c.is_control() { ' ' } else { c })),
    }
}

/// Variables for one render. Values are redacted on insertion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vars {
    values: BTreeMap<String, String>,
}

impl Vars {
    /// Sets `key`, redacting secret names and secret-looking values.
    pub fn set(&mut self, key: impl Into<String>, value: impl AsRef<str>) {
        let key = key.into();
        let value = if is_sensitive_name(&key) {
            REDACTED.to_owned()
        } else {
            redact_text(value.as_ref())
        };
        self.values.insert(key, value);
    }

    /// Sets `key` without redaction. Only for values the server itself
    /// generated and that must reach the recipient intact, such as the
    /// signed approval links.
    pub(crate) fn set_trusted(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.values.insert(key.into(), value.into());
    }

    /// The value of `key`, or an empty string.
    #[must_use]
    pub fn get(&self, key: &str) -> String {
        self.values.get(key).cloned().unwrap_or_default()
    }

    /// Builds the variables for `event`. Event fields cannot set the
    /// server-generated variables in [`RESERVED_VARS`], so an event cannot
    /// plant its own approval link.
    #[must_use]
    pub fn for_event(event: &NotificationEvent, ctx: &RenderContext<'_>) -> Self {
        let mut v = Self::default();
        for (k, val) in &event.fields {
            if (k == "process.cmdline" && !ctx.include_cmdline)
                || RESERVED_VARS.contains(&k.as_str())
            {
                continue;
            }
            v.set(k.clone(), val);
        }
        v.set("event.id", &event.id);
        v.set("event.type", event.event_type.as_str());
        v.set(
            "event.severity",
            event.severity.map_or("", Severity::as_str),
        );
        v.set("event.occurred_at", event.occurred_at_secs.to_string());
        if let Some(r) = &event.request_id {
            v.set("request.id", r);
        }
        if let Some(h) = &event.host_id {
            v.set("host.id", h);
        }
        v.set("tenant.name", &ctx.branding.tenant_name);
        v.set("branding.logo_url", &ctx.branding.logo_url);
        v.set_trusted("console_url", ctx.console_url);
        if let Some(u) = &ctx.approve_url {
            v.set_trusted("request.approve_url", u.clone());
        }
        if let Some(u) = &ctx.deny_url {
            v.set_trusted("request.deny_url", u.clone());
        }
        v.set_trusted(
            "request.review_url",
            ctx.approve_url
                .clone()
                .unwrap_or_else(|| ctx.console_url.to_owned()),
        );
        if let Some(name) = &ctx.recipient_name {
            v.set("recipient.name", name);
        }
        v
    }
}

/// Per-tenant branding for HTML mail and cards.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Branding {
    /// The tenant's display name.
    pub tenant_name: String,
    /// An `https://` logo URL, or empty.
    pub logo_url: String,
    /// The accent colour, `#rrggbb`.
    pub accent_colour: String,
    /// Footer text, plain.
    pub footer: String,
}

/// Inputs to a render beyond the event itself.
#[derive(Clone, Debug)]
pub struct RenderContext<'a> {
    /// Tenant branding.
    pub branding: &'a Branding,
    /// The console base URL.
    pub console_url: &'a str,
    /// The recipient's locale, for example `en-AU`.
    pub locale: &'a str,
    /// Whether `process.cmdline` may be rendered.
    pub include_cmdline: bool,
    /// Signed approve link, for approval requests.
    pub approve_url: Option<String>,
    /// Signed deny link, for approval requests.
    pub deny_url: Option<String>,
    /// The recipient's display name.
    pub recipient_name: Option<String>,
}

/// One labelled fact in a card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactTemplate {
    /// Label template.
    pub label: String,
    /// Value template.
    pub value: String,
}

/// The source of one message template, for one locale.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageTemplateSource {
    /// The subject (email) or card title.
    pub subject: String,
    /// The plain-text body.
    pub text: String,
    /// The HTML body fragment. When empty, the text body is used, escaped.
    #[serde(default)]
    pub html: String,
    /// Facts for card payloads.
    #[serde(default)]
    pub facts: Vec<FactTemplate>,
    /// A custom JSON payload template for `custom` webhook channels.
    #[serde(default)]
    pub custom_json: String,
}

/// A compiled message template for one locale.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageTemplate {
    subject: Compiled,
    text: Compiled,
    html: Option<Compiled>,
    facts: Vec<(Compiled, Compiled)>,
    custom_json: Option<Compiled>,
}

impl MessageTemplate {
    /// Compiles every part of `src`.
    ///
    /// # Errors
    ///
    /// As [`Compiled::compile`]. A custom JSON template must render to
    /// valid JSON with sample values.
    pub fn compile(src: &MessageTemplateSource) -> Result<Self, NotifyError> {
        let custom_json = if src.custom_json.trim().is_empty() {
            None
        } else {
            let c = Compiled::compile(&src.custom_json)?;
            let mut sample = Vars::default();
            for name in c.variables() {
                sample.set(name, "sample \"value\"\n");
            }
            serde_json::from_str::<Value>(&c.render(&sample, Escape::Json))
                .map_err(|_| err("custom JSON template does not render to valid JSON"))?;
            Some(c)
        };
        Ok(Self {
            subject: Compiled::compile(&src.subject)?,
            text: Compiled::compile(&src.text)?,
            html: if src.html.trim().is_empty() {
                None
            } else {
                Some(Compiled::compile(&src.html)?)
            },
            facts: src
                .facts
                .iter()
                .map(|f| Ok((Compiled::compile(&f.label)?, Compiled::compile(&f.value)?)))
                .collect::<Result<_, NotifyError>>()?,
            custom_json,
        })
    }

    /// Renders every part.
    #[must_use]
    pub fn render(
        &self,
        vars: &Vars,
        event: &NotificationEvent,
        ctx: &RenderContext<'_>,
    ) -> RenderedMessage {
        let subject = self.subject.render(vars, Escape::Line);
        let text = self.text.render(vars, Escape::Text);
        let body_html = match &self.html {
            Some(h) => h.render(vars, Escape::Html),
            None => {
                let mut s = String::new();
                escape_into(&mut s, &text, Escape::Html);
                s
            }
        };
        let facts: Vec<(String, String)> = self
            .facts
            .iter()
            .map(|(l, v)| (l.render(vars, Escape::Line), v.render(vars, Escape::Line)))
            .collect();
        let mut buttons = Vec::new();
        if let Some(u) = &ctx.approve_url {
            buttons.push(CardButton {
                label: "Approve".into(),
                url: u.clone(),
            });
        }
        if let Some(u) = &ctx.deny_url {
            buttons.push(CardButton {
                label: "Deny".into(),
                url: u.clone(),
            });
        }
        if !ctx.console_url.is_empty() {
            buttons.push(CardButton {
                label: "Open console".into(),
                url: ctx.console_url.to_owned(),
            });
        }
        let card = Card {
            title: subject.clone(),
            summary: text.clone(),
            colour: event
                .severity
                .map_or(Severity::Info.colour(), Severity::colour)
                .to_owned(),
            facts,
            buttons,
        };
        RenderedMessage {
            html: wrap_html(&body_html, &subject, ctx.branding),
            subject,
            text,
            card,
            custom_json: self
                .custom_json
                .as_ref()
                .map(|c| c.render(vars, Escape::Json)),
        }
    }
}

fn wrap_html(body: &str, subject: &str, branding: &Branding) -> String {
    use palisade_console::html::escape_html;
    let accent = if is_hex_colour(&branding.accent_colour) {
        branding.accent_colour.as_str()
    } else {
        "#2f6fdf"
    };
    let mut out = String::from("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>");
    out.push_str(&escape_html(subject));
    out.push_str("</title></head><body style=\"font-family:sans-serif\">");
    out.push_str(&format!(
        "<div style=\"border-top:4px solid {accent};padding:12px\">"
    ));
    if branding.logo_url.starts_with("https://") {
        out.push_str(&format!(
            "<img src=\"{}\" alt=\"{}\" height=\"40\"><br>",
            escape_html(&branding.logo_url),
            escape_html(&branding.tenant_name)
        ));
    }
    out.push_str(body);
    if !branding.footer.is_empty() {
        out.push_str("<hr><small>");
        out.push_str(&escape_html(&branding.footer));
        out.push_str("</small>");
    }
    out.push_str("</div></body></html>");
    out
}

fn is_hex_colour(s: &str) -> bool {
    s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// A template with one compiled variant per locale.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalisedTemplate {
    /// The template id that rules reference.
    pub id: String,
    fallback: MessageTemplate,
    locales: BTreeMap<String, MessageTemplate>,
}

impl LocalisedTemplate {
    /// Compiles every locale of `sources`. An `en` variant is required, so
    /// every lookup has a fallback.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Template`] when `en` is missing or a variant fails to
    /// compile (the error names the locale).
    pub fn compile(
        id: impl Into<String>,
        sources: &BTreeMap<String, MessageTemplateSource>,
    ) -> Result<Self, NotifyError> {
        let fallback_src = sources
            .get(FALLBACK_LOCALE)
            .ok_or_else(|| err("a template needs an `en` variant"))?;
        let fallback = MessageTemplate::compile(fallback_src)
            .map_err(|e| NotifyError::Template(format!("locale `en`: {e}")))?;
        let mut locales = BTreeMap::new();
        for (loc, src) in sources {
            let compiled = MessageTemplate::compile(src)
                .map_err(|e| NotifyError::Template(format!("locale `{loc}`: {e}")))?;
            locales.insert(loc.to_ascii_lowercase(), compiled);
        }
        Ok(Self {
            id: id.into(),
            fallback,
            locales,
        })
    }

    /// The variant for `locale`: an exact match, then the language alone
    /// (`fr-CA` → `fr`), then `en`.
    #[must_use]
    pub fn for_locale(&self, locale: &str) -> (&str, &MessageTemplate) {
        let lower = locale.to_ascii_lowercase().replace('_', "-");
        let lang = lower.split('-').next().unwrap_or_default().to_owned();
        for key in [lower, lang] {
            if let Some((k, t)) = self.locales.get_key_value(&key) {
                return (k.as_str(), t);
            }
        }
        (FALLBACK_LOCALE, &self.fallback)
    }

    /// Renders `event` for `ctx.locale`.
    #[must_use]
    pub fn render(&self, event: &NotificationEvent, ctx: &RenderContext<'_>) -> RenderedMessage {
        let vars = Vars::for_event(event, ctx);
        self.for_locale(ctx.locale).1.render(&vars, event, ctx)
    }
}

/// A link button on a card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardButton {
    /// Button label.
    pub label: String,
    /// Target URL.
    pub url: String,
}

/// The generic card that the shipped dialects render.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    /// Title.
    pub title: String,
    /// Body text.
    pub summary: String,
    /// Severity colour, `#rrggbb`.
    pub colour: String,
    /// Label and value pairs.
    pub facts: Vec<(String, String)>,
    /// Link buttons.
    pub buttons: Vec<CardButton>,
}

/// The shipped card dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CardDialect {
    /// An adaptive-card style schema: a container with a fact set and
    /// open-URL actions.
    CardV1,
    /// A block-style schema: header, section, fields and action blocks.
    BlocksV1,
    /// A flat JSON object with `title`, `text`, `severity` and `links`.
    SimpleJson,
}

impl Card {
    /// The JSON payload for `dialect`. Values are placed with
    /// `serde_json`, so no value can break out of its string.
    #[must_use]
    pub fn to_json(&self, dialect: CardDialect) -> Value {
        match dialect {
            CardDialect::CardV1 => {
                let facts: Vec<Value> = self
                    .facts
                    .iter()
                    .map(|(t, v)| json!({ "title": t, "value": v }))
                    .collect();
                let actions: Vec<Value> = self
                    .buttons
                    .iter()
                    .map(|b| json!({ "type": "Action.OpenUrl", "title": b.label, "url": b.url }))
                    .collect();
                json!({
                    "type": "message",
                    "attachments": [{
                        "contentType": "application/vnd.card.v1+json",
                        "content": {
                            "type": "AdaptiveCard",
                            "version": "1.4",
                            "body": [
                                { "type": "TextBlock", "text": self.title, "weight": "Bolder", "size": "Medium", "wrap": true, "color": "Accent" },
                                { "type": "TextBlock", "text": self.summary, "wrap": true },
                                { "type": "FactSet", "facts": facts }
                            ],
                            "actions": actions,
                            "accentColor": self.colour
                        }
                    }]
                })
            }
            CardDialect::BlocksV1 => {
                let fields: Vec<Value> = self
                    .facts
                    .iter()
                    .map(|(t, v)| json!({ "type": "mrkdwn", "text": format!("*{}*\n{}", escape_markup(t), escape_markup(v)) }))
                    .collect();
                let mut blocks = vec![
                    json!({ "type": "header", "text": { "type": "plain_text", "text": self.title } }),
                    json!({ "type": "section", "text": { "type": "mrkdwn", "text": escape_markup(&self.summary) } }),
                ];
                if !fields.is_empty() {
                    blocks.push(json!({ "type": "section", "fields": fields }));
                }
                if !self.buttons.is_empty() {
                    let elements: Vec<Value> = self
                        .buttons
                        .iter()
                        .map(|b| json!({ "type": "button", "text": { "type": "plain_text", "text": b.label }, "url": b.url }))
                        .collect();
                    blocks.push(json!({ "type": "actions", "elements": elements }));
                }
                json!({
                    "text": self.title,
                    "attachments": [{ "color": self.colour, "blocks": blocks }]
                })
            }
            CardDialect::SimpleJson => json!({
                "title": self.title,
                "text": self.summary,
                "colour": self.colour,
                "facts": self.facts.iter().map(|(t, v)| json!({ "name": t, "value": v })).collect::<Vec<_>>(),
                "links": self.buttons.iter().map(|b| json!({ "label": b.label, "url": b.url })).collect::<Vec<_>>(),
            }),
        }
    }
}

/// Escapes the characters a markdown-like chat dialect treats as control.
fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A fully rendered message, ready for any channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedMessage {
    /// Subject line, single-line.
    pub subject: String,
    /// Plain-text body.
    pub text: String,
    /// Complete HTML document.
    pub html: String,
    /// Card model for chat channels.
    pub card: Card,
    /// The custom JSON payload, when the template has one.
    pub custom_json: Option<String>,
}

/// The built-in templates, one per built-in rule.
#[must_use]
pub fn builtin_sources() -> BTreeMap<&'static str, MessageTemplateSource> {
    let mut m = BTreeMap::new();
    let fact = |l: &str, v: &str| FactTemplate {
        label: l.to_owned(),
        value: v.to_owned(),
    };
    m.insert(
        "approval_requested",
        MessageTemplateSource {
            subject: "Approval needed: {{ file.name | default(\"a file\") }} on {{ host.name | default(\"a device\") }}".into(),
            text: "{{ requester.name | default(\"A user\") }} asked to run {{ file.name }} on {{ host.name }}.\nReason: {{ request.reason | default(\"none given\") }}\nReview: {{ request.review_url }}".into(),
            html: String::new(),
            facts: vec![
                fact("Requester", "{{ requester.name }}"),
                fact("Device", "{{ host.name }}"),
                fact("File", "{{ file.name }}"),
                fact("Publisher", "{{ file.publisher | default(\"unsigned\") }}"),
            ],
            custom_json: String::new(),
        },
    );
    m.insert(
        "approval_decided",
        MessageTemplateSource {
            subject: "Your request for {{ file.name }} was {{ request.decision }}".into(),
            text: "Your request to run {{ file.name }} on {{ host.name }} was {{ request.decision }} by {{ request.decided_by | default(\"an approver\") }}.\n{{ request.note }}".into(),
            facts: vec![fact("Decision", "{{ request.decision }}")],
            ..MessageTemplateSource::default()
        },
    );
    m.insert(
        "approval_escalated",
        MessageTemplateSource {
            subject: "Escalated approval: {{ file.name }} on {{ host.name }}".into(),
            text: "An approval request has passed its SLA and was escalated to you.\nReview: {{ request.review_url }}".into(),
            ..MessageTemplateSource::default()
        },
    );
    m.insert(
        "alert",
        MessageTemplateSource {
            subject: "[{{ event.severity | upper }}] {{ alert.title | default(\"Alert\") }}".into(),
            text: "{{ alert.title }} on {{ host.name | default(\"the fleet\") }} at {{ event.occurred_at | date(\"%Y-%m-%d %H:%M UTC\") }}.\n{{ alert.summary | truncate(500) }}\nCommand line: {{ process.cmdline | default(\"(not included)\") }}".into(),
            facts: vec![
                fact("Severity", "{{ event.severity }}"),
                fact("Device", "{{ host.name }}"),
            ],
            ..MessageTemplateSource::default()
        },
    );
    m.insert(
        "agent_offline",
        MessageTemplateSource {
            subject: "Agent offline: {{ host.name }}".into(),
            text: "{{ host.name }} has not checked in since {{ agent.last_seen | date(\"%Y-%m-%d %H:%M UTC\") }}.".into(),
            ..MessageTemplateSource::default()
        },
    );
    m.insert(
        "integration_failure",
        MessageTemplateSource {
            subject: "Integration failing: {{ integration.name }}".into(),
            text: "{{ integration.name }} failed: {{ integration.error | truncate(300) }}".into(),
            ..MessageTemplateSource::default()
        },
    );
    m.insert(
        "report_delivered",
        MessageTemplateSource {
            subject: "Report ready: {{ report.name }}".into(),
            text: "The scheduled report {{ report.name }} is ready: {{ report.url | default(\"see the console\") }}".into(),
            ..MessageTemplateSource::default()
        },
    );
    m.insert(
        "digest",
        MessageTemplateSource {
            subject: "{{ digest.count }} notifications for {{ tenant.name }}".into(),
            text: "{{ digest.count }} notifications were held back and summarised here:\n{{ digest.summary }}".into(),
            ..MessageTemplateSource::default()
        },
    );
    m.insert(
        "test",
        MessageTemplateSource {
            subject: "Palisade test notification".into(),
            text: "This is a test notification from {{ tenant.name | default(\"Palisade\") }}."
                .into(),
            ..MessageTemplateSource::default()
        },
    );
    m
}

#[cfg(test)]
mod tests;
