//! Sanitisers for catalogue content shown to end users (#145).
//!
//! - [`sanitise_svg`] parses an SVG icon strictly and rebuilds it from an
//!   allowlist of elements and attributes. Scripts, `foreignObject`, event
//!   handlers, styles, external references and `javascript:` values never
//!   survive; DTDs and processing instructions are refused outright.
//! - [`sanitise_markdown`] reduces descriptions and instructions to a
//!   Markdown subset: raw HTML is removed (with the contents of `script`,
//!   `style`, `iframe` and similar elements), and link and image targets
//!   that are not `https:`, `mailto:` or in-page anchors become `#`.
//!
//! Both are allowlists, so anything not named here is dropped.

#![forbid(unsafe_code)]

use std::fmt;

use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};

/// Deepest SVG element nesting accepted.
const MAX_SVG_DEPTH: usize = 32;
/// Most SVG elements accepted.
const MAX_SVG_ELEMENTS: usize = 4096;

/// Why content could not be sanitised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitiseError(pub String);

impl fmt::Display for SanitiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SanitiseError {}

fn err(msg: impl Into<String>) -> SanitiseError {
    SanitiseError(msg.into())
}

/// SVG elements kept. Everything else is dropped with its subtree.
const SVG_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "defs",
    "lineargradient",
    "radialgradient",
    "stop",
    "clippath",
    "mask",
    "symbol",
    "use",
    "title",
    "desc",
    "text",
    "tspan",
];

/// SVG attributes kept (compared case-insensitively).
const SVG_ATTRIBUTES: &[&str] = &[
    "xmlns",
    "xmlns:xlink",
    "version",
    "id",
    "class",
    "viewbox",
    "preserveaspectratio",
    "width",
    "height",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "fx",
    "fy",
    "d",
    "points",
    "transform",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-opacity",
    "opacity",
    "offset",
    "stop-color",
    "stop-opacity",
    "gradientunits",
    "gradienttransform",
    "spreadmethod",
    "clip-path",
    "clip-rule",
    "clippathunits",
    "mask",
    "maskunits",
    "display",
    "visibility",
    "font-family",
    "font-size",
    "font-weight",
    "text-anchor",
    "dominant-baseline",
    "letter-spacing",
    "href",
    "xlink:href",
];

/// Characters an attribute value or text may not contain after decoding.
fn has_bad_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

/// Whether an attribute value could execute or fetch anything.
fn value_is_dangerous(name: &str, value: &str) -> bool {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if name == "href" || name == "xlink:href" {
        // In-document fragment references only.
        return !compact.starts_with('#');
    }
    if compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:")
        || compact.contains("expression(")
    {
        return true;
    }
    // `url(...)` is only allowed for in-document references (`url(#grad)`).
    let mut rest = compact.as_str();
    while let Some(i) = rest.find("url(") {
        let after = rest.get(i + 4..).unwrap_or_default();
        let after = after.trim_start_matches(['\'', '"']);
        if !after.starts_with('#') {
            return true;
        }
        rest = after;
    }
    false
}

fn escape_into(out: &mut String, s: &str, attr: bool) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attr => out.push_str("&quot;"),
            '\'' if attr => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

fn element_name(e: &BytesStart<'_>) -> Result<String, SanitiseError> {
    let qname = e.name();
    let raw: &str = qname.as_ref();
    let local = raw.rsplit(':').next().unwrap_or(raw);
    if raw.contains(':') && !raw.starts_with("svg:") {
        // A namespaced element from anything but SVG (e.g. XHTML): drop.
        return Ok(String::new());
    }
    Ok(local.to_ascii_lowercase())
}

fn write_start(out: &mut String, e: &BytesStart<'_>, name: &str) -> Result<(), SanitiseError> {
    out.push('<');
    out.push_str(name);
    let mut seen: Vec<String> = Vec::new();
    for a in e.attributes() {
        let a = a.map_err(|e| err(format!("malformed SVG attribute: {e}")))?;
        let key_raw: &str = a.key.as_ref();
        let key = key_raw.to_ascii_lowercase();
        let value = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| err(format!("invalid SVG attribute value: {e}")))?;
        if has_bad_chars(&value) {
            return Err(err("control characters in an SVG attribute"));
        }
        // Event handlers and anything not allowlisted are dropped.
        if key.starts_with("on") || !SVG_ATTRIBUTES.contains(&key.as_str()) {
            continue;
        }
        if value_is_dangerous(&key, &value) || seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(' ');
        // Keep the original case of the name (`viewBox`), which is allowlisted.
        out.push_str(key_raw);
        out.push_str("=\"");
        escape_into(out, &value, true);
        out.push('"');
    }
    Ok(())
}

/// Parses `input` as SVG and rebuilds it from the allowlist.
///
/// # Errors
///
/// When the input is not well-formed XML, is not an `<svg>` document, has
/// a DTD or processing instructions, or exceeds the size limits.
pub fn sanitise_svg(input: &[u8]) -> Result<String, SanitiseError> {
    let text = std::str::from_utf8(input).map_err(|_| err("SVG is not valid UTF-8"))?;
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    {
        let cfg = reader.config_mut();
        cfg.trim_text(false);
        cfg.check_end_names = true;
        cfg.check_comments = true;
        cfg.expand_empty_elements = false;
    }
    let mut out = String::with_capacity(text.len());
    // Each open element: whether it is kept (and so needs a closing tag).
    let mut stack: Vec<Option<String>> = Vec::new();
    // Depth of the dropped subtree we are inside, if any.
    let mut dropping: Option<usize> = None;
    let mut elements = 0_usize;
    let mut saw_root = false;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| err(format!("malformed SVG: {e}")))?;
        match ev {
            Event::Decl(_) | Event::Comment(_) => {}
            Event::DocType(_) => return Err(err("DTDs are not allowed in SVG icons")),
            Event::PI(_) => return Err(err("processing instructions are not allowed")),
            Event::Start(_) | Event::Empty(_) if stack.is_empty() && saw_root => {
                return Err(err("more than one root element"));
            }
            Event::Start(e) => {
                elements += 1;
                if elements > MAX_SVG_ELEMENTS || stack.len() >= MAX_SVG_DEPTH {
                    return Err(err("SVG is too complex"));
                }
                let name = element_name(&e)?;
                if stack.is_empty() {
                    if name != "svg" {
                        return Err(err("the root element must be <svg>"));
                    }
                    saw_root = true;
                }
                if dropping.is_none() && SVG_ELEMENTS.contains(&name.as_str()) {
                    write_start(&mut out, &e, &name)?;
                    out.push('>');
                    stack.push(Some(name));
                } else {
                    dropping.get_or_insert(stack.len());
                    stack.push(None);
                }
            }
            Event::Empty(e) => {
                elements += 1;
                if elements > MAX_SVG_ELEMENTS {
                    return Err(err("SVG is too complex"));
                }
                let name = element_name(&e)?;
                if stack.is_empty() {
                    if name != "svg" {
                        return Err(err("the root element must be <svg>"));
                    }
                    saw_root = true;
                }
                if dropping.is_none() && SVG_ELEMENTS.contains(&name.as_str()) {
                    write_start(&mut out, &e, &name)?;
                    out.push_str("/>");
                }
            }
            Event::End(_) => {
                let kept = stack.pop().ok_or_else(|| err("unbalanced end tag"))?;
                if let Some(name) = kept {
                    out.push_str("</");
                    out.push_str(&name);
                    out.push('>');
                }
                if dropping == Some(stack.len()) {
                    dropping = None;
                }
            }
            Event::Text(t) => {
                let s = t.xml10_content();
                if has_bad_chars(&s) {
                    return Err(err("control characters in SVG text"));
                }
                if dropping.is_none() && !stack.is_empty() {
                    escape_into(&mut out, &s, false);
                }
            }
            Event::CData(c) => {
                let s = c.xml10_content();
                if dropping.is_none() && !stack.is_empty() {
                    escape_into(&mut out, &s, false);
                }
            }
            Event::GeneralRef(r) => {
                let ch = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(|e| err(format!("invalid character reference: {e}")))?
                        .ok_or_else(|| err("invalid character reference"))?
                } else {
                    match r.into_inner().as_ref() {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        other => return Err(err(format!("undeclared entity '&{other};'"))),
                    }
                };
                if dropping.is_none() && !stack.is_empty() {
                    let mut buf = [0_u8; 4];
                    escape_into(&mut out, ch.encode_utf8(&mut buf), false);
                }
            }
            Event::Eof => break,
        }
    }
    if !stack.is_empty() || !saw_root {
        return Err(err("incomplete SVG document"));
    }
    Ok(out)
}

/// Raw HTML elements whose contents are removed along with the tags.
const DROP_CONTENT_TAGS: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "template", "noscript", "textarea", "svg",
    "math", "xmp", "title",
];

fn tag_name(tag: &str) -> String {
    tag.trim_start_matches(['<', '/'])
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Removes raw HTML: tags, comments and declarations, and the whole
/// contents of the elements in [`DROP_CONTENT_TAGS`]. A `<` that does not
/// start a tag is escaped.
fn strip_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(i) = rest.find('<') {
        out.push_str(rest.get(..i).unwrap_or_default());
        let tail = rest.get(i..).unwrap_or_default();
        let next = tail.chars().nth(1);
        let is_tag =
            matches!(next, Some(c) if c.is_ascii_alphabetic() || c == '/' || c == '!' || c == '?');
        if !is_tag {
            out.push_str("&lt;");
            rest = tail.get(1..).unwrap_or_default();
            continue;
        }
        if tail.starts_with("<!--") {
            rest = tail
                .find("-->")
                .and_then(|j| tail.get(j + 3..))
                .unwrap_or_default();
            continue;
        }
        let Some(end) = tail.find('>') else {
            // An unterminated tag: drop the rest of the line.
            rest = tail
                .find('\n')
                .and_then(|j| tail.get(j..))
                .unwrap_or_default();
            continue;
        };
        let tag = tail.get(..=end).unwrap_or_default();
        let name = tag_name(tag);
        rest = tail.get(end + 1..).unwrap_or_default();
        if !tag.starts_with("</")
            && !tag.ends_with("/>")
            && DROP_CONTENT_TAGS.contains(&name.as_str())
        {
            // Skip to the matching close tag (case-insensitive), or the end.
            let lower = rest.to_ascii_lowercase();
            let close = format!("</{name}");
            rest = match lower.find(&close) {
                Some(j) => {
                    let after = rest.get(j..).unwrap_or_default();
                    after
                        .find('>')
                        .and_then(|k| after.get(k + 1..))
                        .unwrap_or_default()
                }
                None => "",
            };
        }
    }
    out.push_str(rest);
    // A stray `>` cannot start anything, but escape it so the output never
    // contains half a tag.
    out.replace('>', "&gt;")
}

/// Whether a Markdown link or image target is safe to keep.
fn safe_link_target(target: &str) -> bool {
    let t: String = target
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    let lower = t.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        return !host.is_empty() && !host.contains('@') && !host.contains('\\');
    }
    lower.starts_with("mailto:") || (lower.starts_with('#') && !lower.contains(':'))
}

/// Whether an optional Markdown link title is a simple single-line quoted
/// title safe to preserve alongside an allowlisted target.
fn safe_link_title(title: &str) -> bool {
    let t = title.trim();
    if t.contains('\n') || t.contains('\r') || t.contains("](") {
        return false;
    }
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return !inner.contains('"');
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return !inner.contains('\'');
    }
    false
}

/// Finds the byte offset of the closing `)` for a CommonMark §6.3 inline link
/// body `after` (immediately following `](`), handling balanced parentheses,
/// backslash escapes, single non-blank-line newlines, and quoted titles.
fn find_link_end(after: &str) -> Option<usize> {
    let mut depth = 0_usize;
    let mut escaped = false;
    let mut line_blank = false;
    let mut in_quote: Option<char> = None;
    let mut after_ws = true;
    let mut saw_target = false;
    for (j, c) in after.char_indices() {
        if escaped {
            escaped = false;
            after_ws = false;
            if c == '\n' {
                if line_blank {
                    return None;
                }
                line_blank = true;
                after_ws = true;
            } else if !matches!(c, ' ' | '\t' | '\r') {
                line_blank = false;
            }
            continue;
        }
        if let Some(q) = in_quote {
            match c {
                '\\' => {
                    escaped = true;
                    line_blank = false;
                }
                c if c == q => {
                    in_quote = None;
                    line_blank = false;
                }
                '\n' => {
                    if line_blank {
                        return None;
                    }
                    line_blank = true;
                }
                ' ' | '\t' | '\r' => {}
                _ => {
                    line_blank = false;
                }
            }
            after_ws = false;
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                line_blank = false;
                after_ws = false;
                saw_target = true;
            }
            '"' | '\'' if depth == 0 && after_ws && saw_target => {
                in_quote = Some(c);
                line_blank = false;
                after_ws = false;
            }
            '(' => {
                depth += 1;
                line_blank = false;
                after_ws = false;
                saw_target = true;
            }
            ')' if depth == 0 => return Some(j),
            ')' => {
                depth -= 1;
                line_blank = false;
                after_ws = false;
            }
            '\n' => {
                if line_blank {
                    return None;
                }
                line_blank = true;
                after_ws = true;
            }
            ' ' | '\t' | '\r' => {
                after_ws = true;
            }
            _ => {
                line_blank = false;
                after_ws = false;
                saw_target = true;
            }
        }
    }
    None
}

/// Rewrites unsafe `](target)` link and image targets to `#`, and drops
/// unsafe reference definitions (`[id]: target`).
fn neutralise_links(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(i) = rest.find("](") {
        out.push_str(rest.get(..i + 2).unwrap_or_default());
        let after = rest.get(i + 2..).unwrap_or_default();
        let Some(end) = find_link_end(after) else {
            rest = after;
            continue;
        };
        let inner = after.get(..end).unwrap_or_default();
        // A title may follow the target: `(url "title")`.
        let (target, title) = match inner.trim_start().split_once(char::is_whitespace) {
            Some((t, title)) => (t, Some(title.trim())),
            None => (inner.trim(), None),
        };
        let target = target.trim_start_matches('<').trim_end_matches('>');
        if safe_link_target(target) {
            out.push_str(target);
            if let Some(title) = title.filter(|t| safe_link_title(t)) {
                out.push(' ');
                out.push_str(title);
            }
        } else {
            out.push('#');
        }
        out.push(')');
        rest = after.get(end + 1..).unwrap_or_default();
    }
    out.push_str(rest);

    out.lines()
        .map(|line| {
            let t = line.trim_start();
            if t.starts_with('[')
                && let Some((_, target)) = t.split_once("]:")
            {
                let target = target.split_whitespace().next().unwrap_or_default();
                if !safe_link_target(target) {
                    return String::new();
                }
            }
            line.to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Reduces `input` to the safe Markdown subset.
#[must_use]
pub fn sanitise_markdown(input: &str) -> String {
    let no_controls: String = input
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    neutralise_links(&strip_html(&no_controls))
}
