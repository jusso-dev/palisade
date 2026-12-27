//! Type-safe HTML builder, strict escaping, URL sanitisation, and restricted
//! Markdown-subset rendering (#136, #147, #229).
//!
//! All untrusted text and attribute values are escaped automatically so stored
//! XSS (`<script>`, `on*=` attributes, `javascript:` URLs) is structurally
//! prevented (mitigates T-console-04).

use std::fmt::{self, Write as _};

/// Maximum length accepted by [`render_restricted_markdown`] (4,000 chars per #147).
pub const MAX_MARKDOWN_CHARS: usize = 4_000;

/// An already-escaped HTML fragment.
///
/// The inner `String` is private so arbitrary unescaped text cannot be wrapped
/// accidentally outside this module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Html(String);

impl Html {
    /// Creates an empty [`Html`] fragment.
    #[must_use]
    pub const fn empty() -> Self {
        Self(String::new())
    }

    /// Creates an [`Html`] fragment from plain text, HTML-escaping every
    /// special character (`&`, `<`, `>`, `"`, `'`).
    #[must_use]
    pub fn text(input: &str) -> Self {
        Self(escape_html(input))
    }

    /// Concatenates a slice of [`Html`] fragments in order.
    #[must_use]
    pub fn join(parts: &[Self]) -> Self {
        let cap: usize = parts.iter().map(|p| p.0.len()).sum();
        let mut out = String::with_capacity(cap);
        for part in parts {
            out.push_str(&part.0);
        }
        Self(out)
    }

    /// Appends another [`Html`] fragment in place.
    pub fn push(&mut self, other: &Self) {
        self.0.push_str(&other.0);
    }

    /// Appends plain text, automatically HTML-escaped.
    pub fn push_text(&mut self, text: &str) {
        escape_html_into(&mut self.0, text);
    }

    /// Returns the rendered HTML as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes `self` and returns the underlying HTML `String`.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }

    /// Returns `true` if the fragment has zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Wraps a complete HTML5 document (`<!DOCTYPE html>...`).
    #[must_use]
    pub fn document(root: &Self) -> Self {
        let mut out = String::with_capacity(16 + root.0.len());
        out.push_str("<!DOCTYPE html>");
        out.push_str(&root.0);
        Self(out)
    }

    /// Internal constructor for verified structural HTML emitted by this module.
    pub(crate) const fn from_trusted_internal(raw: String) -> Self {
        Self(raw)
    }
}

impl fmt::Display for Html {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Escapes HTML text and double-quoted attribute values.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    escape_html_into(&mut out, input);
    out
}

/// Escapes `input` into `out` using HTML character references.
pub fn escape_html_into(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

/// Percent-encodes a string for safe inclusion in query parameters or `mailto:`
/// URI fields (RFC 3986 unreserved characters are preserved).
#[must_use]
pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Returns `true` if `name` is a valid, non-event-handler HTML attribute name.
///
/// Any attribute starting with `on` (e.g. `onclick`, `onerror`) or containing
/// whitespace/quotes/angle brackets is rejected to prevent inline script injection.
#[must_use]
pub fn is_safe_attr_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("on") || lower == "srcdoc" {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
}

/// Validates a URL for console navigation links (`href`) or form `action`.
///
/// Permits relative paths (`/path`, `?query`, `#anchor`), `https://`, and
/// `mailto:`. Rejects `javascript:`, `data:`, `vbscript:`, `file:`, and
/// protocol-relative `//` URLs.
#[must_use]
pub fn sanitize_href(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    // Browsers read `\` as `/`, so `/\host` is protocol-relative too.
    if trimmed.starts_with("//") || trimmed.starts_with("/\\") {
        return None;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('?') || trimmed.starts_with('#') {
        return Some(trimmed);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("mailto:") {
        return Some(trimmed);
    }
    None
}

/// Validates a URL for restricted Markdown links (`https:` and `mailto:` ONLY per #147).
#[must_use]
pub fn sanitize_markdown_url(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("mailto:") {
        return Some(trimmed);
    }
    None
}

/// Validates a static asset source (`src` for stylesheets, scripts, or images).
///
/// Permits relative `/assets/...` paths and `https://` URLs. Rejects `javascript:`,
/// `file:`, `data:text/html`, and protocol-relative `//` or `/\` URLs.
#[must_use]
pub fn sanitize_asset_src(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    if trimmed.starts_with("//") || trimmed.starts_with("/\\") {
        return None;
    }
    if trimmed.starts_with('/') {
        return Some(trimmed);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Some(trimmed);
    }
    None
}

/// Validates an HTML `srcset` attribute so every candidate URL satisfies
/// [`sanitize_asset_src`].
#[must_use]
pub fn sanitize_srcset(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    for candidate in trimmed.split(',') {
        let url = candidate.split_whitespace().next()?;
        sanitize_asset_src(url)?;
    }
    Some(trimmed)
}

/// HTML5 void elements that never have a closing tag.
fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "source"
            | "track"
            | "wbr"
    )
}

/// Type-safe fluent builder for an HTML element.
///
/// Rejects unsafe attribute names (such as `onclick`) and automatically
/// escapes all attribute values and text children.
#[derive(Clone, Debug)]
pub struct Element {
    tag: &'static str,
    attrs: Vec<(String, Option<String>)>,
    children: Vec<Html>,
}

impl Element {
    /// Creates a new HTML element with a static tag name.
    #[must_use]
    pub const fn new(tag: &'static str) -> Self {
        Self {
            tag,
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Adds a key-value attribute if `name` is safe (`is_safe_attr_name`).
    ///
    /// Unsafe attribute names (like `onclick`) are silently dropped.
    /// `href` and `action` values are sanitised with [`sanitize_href`];
    /// `src` values are sanitised with [`sanitize_asset_src`].
    #[must_use]
    pub fn attr(mut self, name: &str, value: &str) -> Self {
        if !is_safe_attr_name(name) {
            return self;
        }
        let lower = name.to_ascii_lowercase();
        let checked = match lower.as_str() {
            "href" | "action" | "formaction" => sanitize_href(value),
            "src" | "poster" => sanitize_asset_src(value),
            "srcset" => sanitize_srcset(value),
            _ => Some(value),
        };
        if let Some(v) = checked {
            self.attrs.push((name.to_owned(), Some(v.to_owned())));
        }
        self
    }

    /// Adds a boolean attribute (e.g. `disabled`, `checked`, `hidden`, `required`)
    /// when `present` is `true`.
    #[must_use]
    pub fn bool_attr(mut self, name: &str, present: bool) -> Self {
        if present && is_safe_attr_name(name) {
            self.attrs.push((name.to_owned(), None));
        }
        self
    }

    /// Shorthand for `.attr("class", classes)`.
    #[must_use]
    pub fn class(self, classes: &str) -> Self {
        self.attr("class", classes)
    }

    /// Shorthand for `.attr("id", id)`.
    #[must_use]
    pub fn id(self, id: &str) -> Self {
        self.attr("id", id)
    }

    /// Appends an HTML-escaped text child.
    #[must_use]
    pub fn text(mut self, text: &str) -> Self {
        self.children.push(Html::text(text));
        self
    }

    /// Appends an [`Html`] child fragment.
    #[must_use]
    pub fn child(mut self, child: Html) -> Self {
        self.children.push(child);
        self
    }

    /// Appends a child element after building it.
    #[must_use]
    pub fn elem(mut self, child: Self) -> Self {
        self.children.push(child.build());
        self
    }

    /// Appends multiple [`Html`] children.
    #[must_use]
    pub fn children<I>(mut self, iter: I) -> Self
    where
        I: IntoIterator<Item = Html>,
    {
        self.children.extend(iter);
        self
    }

    /// Conditionally appends an optional [`Html`] child.
    #[must_use]
    pub fn opt_child(mut self, child: Option<Html>) -> Self {
        if let Some(c) = child {
            self.children.push(c);
        }
        self
    }

    /// Renders this element into a finished [`Html`] fragment.
    #[must_use]
    pub fn build(self) -> Html {
        let mut out = String::new();
        out.push('<');
        out.push_str(self.tag);
        for (k, v) in &self.attrs {
            out.push(' ');
            out.push_str(k);
            if let Some(val) = v {
                out.push_str("=\"");
                escape_html_into(&mut out, val);
                out.push('"');
            }
        }
        out.push('>');
        if !is_void_tag(self.tag) {
            for child in &self.children {
                out.push_str(child.as_str());
            }
            out.push_str("</");
            out.push_str(self.tag);
            out.push('>');
        }
        Html::from_trusted_internal(out)
    }
}

/// Convenience constructor for [`Element::new`].
#[must_use]
pub const fn el(tag: &'static str) -> Element {
    Element::new(tag)
}

/// Renders a technical string (hash, file path, command line) inside a
/// Unicode bidi-isolated LTR `<code>` span so RTL layouts never mirror hashes
/// or file paths (#148).
#[must_use]
pub fn bidi_ltr_code(value: &str) -> Html {
    // In a table, a value that fits the 32-character limit of its cell stays
    // on one line, spaces included.
    let class = if value.chars().count() <= 32 {
        "mono bidi-ltr nowrap"
    } else {
        "mono bidi-ltr"
    };
    el("code")
        .class(class)
        .attr("dir", "ltr")
        .text(value)
        .build()
}

/// Renders a trusted inline SVG fragment generated strictly from deterministic
/// geometry (e.g., QR modules from `palisade_proto::pki::qr::QrCode`).
///
/// Only `<rect>` modules with integer coordinates are emitted; no user strings
/// are interpolated unescaped.
#[must_use]
pub fn render_svg_matrix(
    size: usize,
    quiet_zone: usize,
    aria_label: &str,
    mut is_dark: impl FnMut(usize, usize) -> bool,
) -> Html {
    let total = size.saturating_add(quiet_zone.saturating_mul(2));
    let mut svg = el("svg")
        .attr("xmlns", "http://www.w3.org/2000/svg")
        .attr("viewBox", &format!("0 0 {total} {total}"))
        .attr("width", "192")
        .attr("height", "192")
        .attr("role", "img")
        .attr("aria-label", aria_label)
        .attr("shape-rendering", "crispEdges")
        .elem(
            el("rect")
                .attr("width", &total.to_string())
                .attr("height", &total.to_string())
                .attr("fill", "#ffffff"),
        );

    for y in 0..size {
        for x in 0..size {
            if is_dark(x, y) {
                let px = x + quiet_zone;
                let py = y + quiet_zone;
                svg = svg.elem(
                    el("rect")
                        .attr("x", &px.to_string())
                        .attr("y", &py.to_string())
                        .attr("width", "1")
                        .attr("height", "1")
                        .attr("fill", "#000000"),
                );
            }
        }
    }
    svg.build()
}

/// Renders the Palisade restricted Markdown subset into safe [`Html`] (#147, #229).
///
/// Supported syntax:
/// - Paragraphs and line breaks
/// - Bullet lists (`- item` or `* item`)
/// - **Bold** (`**text**`), *italic* (`*text*`), and `inline code` (`` `code` ``)
/// - Links (`[label](url)`) restricted strictly to `https:` and `mailto:` URLs
///
/// Security guarantees:
/// - Raw HTML tags (`<script>`, `<img onerror=...>`, etc.) are always HTML-escaped.
/// - Disallowed link schemes (`javascript:`, `data:`, `file:`, `vbscript:`) are
///   rendered as plain text, never as clickable anchors.
/// - Input is bounded to [`MAX_MARKDOWN_CHARS`] Unicode scalar values.
#[must_use]
pub fn render_restricted_markdown(input: &str) -> Html {
    render_restricted_markdown_with_vars(input, None)
}

/// Renders restricted Markdown while substituting `{var}` placeholders AFTER
/// Markdown syntax parsing, so untrusted variable values (file names, paths,
/// command lines) can never inject links, code breakouts, or block elements.
pub(crate) fn render_restricted_markdown_with_vars(
    input: &str,
    resolve_var: Option<&dyn Fn(&str) -> String>,
) -> Html {
    let bounded: String = input.chars().take(MAX_MARKDOWN_CHARS).collect();
    let mut blocks: Vec<Html> = Vec::new();
    let mut para_lines: Vec<String> = Vec::new();
    let mut list_items: Vec<Html> = Vec::new();

    let flush_para = |lines: &mut Vec<String>, out: &mut Vec<Html>| {
        if lines.is_empty() {
            return;
        }
        let mut p = el("p");
        for (idx, line) in lines.iter().enumerate() {
            if idx > 0 {
                p = p.elem(el("br"));
            }
            p = p.child(render_inline_markdown(line, resolve_var));
        }
        out.push(p.build());
        lines.clear();
    };

    let flush_list = |items: &mut Vec<Html>, out: &mut Vec<Html>| {
        if items.is_empty() {
            return;
        }
        let ul = el("ul").children(std::mem::take(items)).build();
        out.push(ul);
    };

    for raw_line in bounded.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            flush_para(&mut para_lines, &mut blocks);
            flush_list(&mut list_items, &mut blocks);
            continue;
        }
        if let Some(item_text) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_para(&mut para_lines, &mut blocks);
            list_items.push(
                el("li")
                    .child(render_inline_markdown(item_text, resolve_var))
                    .build(),
            );
        } else {
            flush_list(&mut list_items, &mut blocks);
            para_lines.push(trimmed.to_owned());
        }
    }

    flush_para(&mut para_lines, &mut blocks);
    flush_list(&mut list_items, &mut blocks);

    Html::join(&blocks)
}

fn expand_inline_vars(
    input: &str,
    resolve_var: Option<&dyn Fn(&str) -> String>,
    url_mode: bool,
) -> String {
    let Some(resolver) = resolve_var else {
        return input.to_owned();
    };
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let rest = &input[i..];
        if let Some(after) = rest.strip_prefix('{')
            && !after.starts_with('{')
            && let Some(end) = after.find('}')
        {
            let key = after[..end].trim();
            if !key.is_empty() && !key.contains(char::is_whitespace) {
                let val = resolver(key);
                if url_mode && (out.contains('?') || out.contains('#')) {
                    out.push_str(&url_encode(&val));
                } else {
                    out.push_str(&val);
                }
                i += 1 + end + 1;
                continue;
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn render_inline_markdown(line: &str, resolve_var: Option<&dyn Fn(&str) -> String>) -> Html {
    let mut out = Html::empty();
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let rest = &line[i..];

        // Inline code: `code`
        if let Some(after) = rest.strip_prefix('`')
            && let Some(end) = after.find('`')
        {
            let code_text = expand_inline_vars(&after[..end], resolve_var, false);
            out.push(&el("code").class("mono bidi-ltr").text(&code_text).build());
            i += 1 + end + 1;
            continue;
        }

        // Bold: **text**
        if let Some(after) = rest.strip_prefix("**")
            && let Some(end) = after.find("**")
            && end > 0
        {
            let inner = &after[..end];
            out.push(
                &el("strong")
                    .child(render_inline_markdown(inner, resolve_var))
                    .build(),
            );
            i += 2 + end + 2;
            continue;
        }

        // Italic: *text*
        if let Some(after) = rest.strip_prefix('*')
            && !after.starts_with('*')
            && let Some(end) = after.find('*')
            && end > 0
        {
            let inner = expand_inline_vars(&after[..end], resolve_var, false);
            out.push(&el("em").text(&inner).build());
            i += 1 + end + 1;
            continue;
        }

        // Link: [label](url) — strictly https: or mailto:
        if rest.starts_with('[')
            && let Some((raw_label, raw_url, consumed)) = parse_markdown_link(rest)
        {
            let label = expand_inline_vars(raw_label, resolve_var, false);
            let url = expand_inline_vars(raw_url, resolve_var, true);
            if let Some(safe_url) = sanitize_markdown_url(&url) {
                let mut anchor = el("a").attr("href", safe_url).text(&label);
                if safe_url.to_ascii_lowercase().starts_with("https://") {
                    anchor = anchor.attr("rel", "noopener noreferrer");
                }
                out.push(&anchor.build());
            } else {
                // Disallowed scheme: render label as plain text, drop URL.
                out.push_text(&label);
            }
            i += consumed;
            continue;
        }

        // Template variable placeholder in plain text: emit strictly as escaped text.
        if let Some(resolver) = resolve_var
            && let Some(after) = rest.strip_prefix('{')
            && !after.starts_with('{')
            && let Some(end) = after.find('}')
        {
            let key = after[..end].trim();
            if !key.is_empty() && !key.contains(char::is_whitespace) {
                out.push_text(&resolver(key));
                i += 1 + end + 1;
                continue;
            }
        }

        // Emit next UTF-8 character safely escaped.
        if let Some(ch) = rest.chars().next() {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            out.push_text(s);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn parse_markdown_link(rest: &str) -> Option<(&str, &str, usize)> {
    let after_open = rest.strip_prefix('[')?;
    let close_bracket = after_open.find(']')?;
    let label = &after_open[..close_bracket];
    let after_bracket = &after_open[close_bracket + 1..];
    let after_paren = after_bracket.strip_prefix('(')?;
    let close_paren = after_paren.find(')')?;
    let url = &after_paren[..close_paren];
    let consumed = 1 + close_bracket + 1 + 1 + close_paren + 1;
    Some((label, url, consumed))
}
