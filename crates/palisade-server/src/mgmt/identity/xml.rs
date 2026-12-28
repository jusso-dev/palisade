//! Strict, minimal namespace-aware XML DOM and Exclusive XML
//! Canonicalization 1.0 (without comments) for SAML 2.0 (#204).
//!
//! The parser is deliberately unforgiving, because SAML responses are
//! attacker-controlled input:
//! - no DTDs (so no external or internal entities, no entity expansion),
//! - only the five predefined entity references and character references,
//! - no processing instructions,
//! - bounded input size, nesting depth and node count,
//! - duplicate attributes (also by expanded name) and unbound prefixes are
//!   errors.
//!
//! Comments are dropped while parsing and adjacent text is merged. That is
//! exactly what canonicalization without comments signs, so a value read from
//! the tree is always the value covered by the signature (the classic SAML
//! comment-injection attack relies on a reader that stops at a comment).

use std::collections::BTreeMap;

use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};

/// Largest XML document accepted (512 KiB).
pub const MAX_XML_BYTES: usize = 512 * 1024;
/// Deepest element nesting accepted.
const MAX_DEPTH: usize = 64;
/// Most elements accepted in one document.
const MAX_ELEMENTS: usize = 20_000;
/// The namespace bound to the reserved `xml` prefix.
pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// A parse or canonicalization failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError(pub String);

impl std::fmt::Display for XmlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(msg: impl Into<String>) -> XmlError {
    XmlError(msg.into())
}

/// A non-namespace attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    /// Prefix as written (`""` for none).
    pub prefix: String,
    /// Local name.
    pub local: String,
    /// Resolved namespace URI (`""` for unqualified attributes).
    pub ns: String,
    /// Normalized value.
    pub value: String,
}

/// A child node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// Index of a child element in [`Document::elements`].
    Element(usize),
    /// Character data (merged across comments, references and CDATA).
    Text(String),
}

/// One element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// Prefix as written (`""` for none).
    pub prefix: String,
    /// Local name.
    pub local: String,
    /// Resolved namespace URI (`""` for none).
    pub ns: String,
    /// Namespace declarations made on this element (`""` is the default
    /// namespace; an empty URI undeclares the default namespace).
    pub ns_decls: Vec<(String, String)>,
    /// Attributes other than namespace declarations.
    pub attrs: Vec<Attr>,
    /// Children in document order.
    pub children: Vec<Node>,
    /// Parent element, if any.
    pub parent: Option<usize>,
}

/// A parsed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Every element; index 0 is the root.
    pub elements: Vec<Element>,
}

impl Document {
    /// The root element index.
    #[must_use]
    pub const fn root(&self) -> usize {
        0
    }

    /// The element at `idx`.
    #[must_use]
    pub fn el(&self, idx: usize) -> &Element {
        &self.elements[idx]
    }

    /// Whether element `idx` has namespace `ns` and local name `local`.
    #[must_use]
    pub fn is(&self, idx: usize, ns: &str, local: &str) -> bool {
        let e = &self.elements[idx];
        e.ns == ns && e.local == local
    }

    /// Child element indices of `idx`, in order.
    pub fn child_elements(&self, idx: usize) -> impl Iterator<Item = usize> + '_ {
        self.elements[idx].children.iter().filter_map(|c| match c {
            Node::Element(i) => Some(*i),
            Node::Text(_) => None,
        })
    }

    /// Child elements of `idx` named `{ns}local`.
    #[must_use]
    pub fn children_named(&self, idx: usize, ns: &str, local: &str) -> Vec<usize> {
        self.child_elements(idx)
            .filter(|&c| self.is(c, ns, local))
            .collect()
    }

    /// The only child of `idx` named `{ns}local`; an error if there are
    /// several, `None` if there is none.
    pub fn single_child(
        &self,
        idx: usize,
        ns: &str,
        local: &str,
    ) -> Result<Option<usize>, XmlError> {
        let found = self.children_named(idx, ns, local);
        match found.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some(*one)),
            _ => Err(err(format!("element <{local}> appears more than once"))),
        }
    }

    /// Every element (including `idx` itself) in the subtree of `idx` named
    /// `{ns}local`.
    #[must_use]
    pub fn descendants_named(&self, idx: usize, ns: &str, local: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![idx];
        while let Some(i) = stack.pop() {
            if self.is(i, ns, local) {
                out.push(i);
            }
            stack.extend(self.child_elements(i));
        }
        out.sort_unstable();
        out
    }

    /// The unqualified attribute `local` of element `idx`.
    #[must_use]
    pub fn attr(&self, idx: usize, local: &str) -> Option<&str> {
        self.elements[idx]
            .attrs
            .iter()
            .find(|a| a.ns.is_empty() && a.local == local)
            .map(|a| a.value.as_str())
    }

    /// The concatenated direct text content of `idx`.
    #[must_use]
    pub fn text(&self, idx: usize) -> String {
        let mut out = String::new();
        for c in &self.elements[idx].children {
            if let Node::Text(t) = c {
                out.push_str(t);
            }
        }
        out
    }

    /// Whether `idx` is `ancestor` or lies inside it.
    #[must_use]
    pub fn is_within(&self, mut idx: usize, ancestor: usize) -> bool {
        loop {
            if idx == ancestor {
                return true;
            }
            match self.elements[idx].parent {
                Some(p) => idx = p,
                None => return false,
            }
        }
    }

    /// The namespaces in scope at `idx` (prefix to URI; a default namespace
    /// undeclared with `xmlns=""` maps to `""`).
    #[must_use]
    pub fn in_scope(&self, idx: usize) -> BTreeMap<String, String> {
        let mut chain = Vec::new();
        let mut cur = Some(idx);
        while let Some(i) = cur {
            chain.push(i);
            cur = self.elements[i].parent;
        }
        let mut map = BTreeMap::new();
        for i in chain.into_iter().rev() {
            for (p, u) in &self.elements[i].ns_decls {
                map.insert(p.clone(), u.clone());
            }
        }
        map
    }
}

struct Builder {
    elements: Vec<Element>,
    stack: Vec<usize>,
    root_closed: bool,
}

impl Builder {
    fn lookup(&self, ns_decls: &[(String, String)], prefix: &str) -> Option<String> {
        if prefix == "xml" {
            return Some(XML_NS.to_owned());
        }
        if let Some((_, u)) = ns_decls.iter().find(|(p, _)| p == prefix) {
            return Some(u.clone());
        }
        for &i in self.stack.iter().rev() {
            if let Some((_, u)) = self.elements[i].ns_decls.iter().find(|(p, _)| p == prefix) {
                return Some(u.clone());
            }
        }
        None
    }

    fn push_text(&mut self, text: &str) -> Result<(), XmlError> {
        if let Some(&top) = self.stack.last() {
            let children = &mut self.elements[top].children;
            if let Some(Node::Text(prev)) = children.last_mut() {
                prev.push_str(text);
            } else {
                children.push(Node::Text(text.to_owned()));
            }
            Ok(())
        } else if text.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) {
            Ok(())
        } else {
            Err(err("character data outside the root element"))
        }
    }

    fn open(&mut self, e: &BytesStart<'_>) -> Result<usize, XmlError> {
        if self.root_closed {
            return Err(err("more than one root element"));
        }
        if self.stack.len() >= MAX_DEPTH {
            return Err(err("XML nesting is too deep"));
        }
        if self.elements.len() >= MAX_ELEMENTS {
            return Err(err("XML document has too many elements"));
        }
        let qname: String = e.name().as_ref().to_owned();
        let (prefix, local) = split_qname(&qname)?;

        let mut ns_decls: Vec<(String, String)> = Vec::new();
        let mut seen_ns: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut raw_attrs: Vec<(String, String, String)> = Vec::new();
        for a in e.attributes() {
            let a = a.map_err(|e| err(format!("malformed attribute: {e}")))?;
            let key: String = a.key.as_ref().to_owned();
            let value = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|e| err(format!("invalid attribute value: {e}")))?
                .into_owned();
            check_chars(&value)?;
            if key == "xmlns" {
                if !seen_ns.insert(String::new()) {
                    return Err(err("duplicate default namespace declaration"));
                }
                if value == XML_NS || value == "http://www.w3.org/2000/xmlns/" {
                    return Err(err("reserved namespace bound as default"));
                }
                ns_decls.push((String::new(), value));
            } else if let Some(p) = key.strip_prefix("xmlns:") {
                if p.is_empty() || p.contains(':') {
                    return Err(err("malformed namespace prefix"));
                }
                if !seen_ns.insert(p.to_owned()) {
                    return Err(err(format!(
                        "duplicate namespace declaration for prefix '{p}'"
                    )));
                }
                if p == "xmlns" || (p == "xml" && value != XML_NS) {
                    return Err(err("reserved namespace prefix redeclared"));
                }
                if value.is_empty() {
                    return Err(err("namespace prefixes cannot be undeclared in XML 1.0"));
                }
                if p == "xml" {
                    continue;
                }
                ns_decls.push((p.to_owned(), value));
            } else {
                let (ap, al) = split_qname(&key)?;
                raw_attrs.push((ap, al, value));
            }
        }
        let ns = if prefix.is_empty() {
            self.lookup(&ns_decls, "").unwrap_or_default()
        } else {
            self.lookup(&ns_decls, &prefix)
                .ok_or_else(|| err(format!("unbound namespace prefix '{prefix}'")))?
        };
        let mut attrs: Vec<Attr> = Vec::with_capacity(raw_attrs.len());
        // Expanded names seen so far: duplicate detection is O(n log n), not
        // a pairwise scan, for wide elements.
        let mut seen: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for (ap, al, value) in raw_attrs {
            let ans = if ap.is_empty() {
                String::new()
            } else {
                self.lookup(&ns_decls, &ap)
                    .ok_or_else(|| err(format!("unbound attribute prefix '{ap}'")))?
            };
            if !seen.insert((ans.clone(), al.clone())) {
                return Err(err(format!("duplicate attribute '{al}'")));
            }
            attrs.push(Attr {
                prefix: ap,
                local: al,
                ns: ans,
                value,
            });
        }
        let parent = self.stack.last().copied();
        let idx = self.elements.len();
        self.elements.push(Element {
            prefix,
            local,
            ns,
            ns_decls,
            attrs,
            children: Vec::new(),
            parent,
        });
        if let Some(p) = parent {
            self.elements[p].children.push(Node::Element(idx));
        }
        Ok(idx)
    }
}

fn split_qname(q: &str) -> Result<(String, String), XmlError> {
    match q.split_once(':') {
        None if !q.is_empty() => Ok((String::new(), q.to_owned())),
        Some((p, l)) if !p.is_empty() && !l.is_empty() && !l.contains(':') => {
            Ok((p.to_owned(), l.to_owned()))
        }
        _ => Err(err(format!("malformed XML name '{q}'"))),
    }
}

fn check_chars(s: &str) -> Result<(), XmlError> {
    if s.chars().any(|c| {
        (c < ' ' && !matches!(c, '\t' | '\n' | '\r')) || matches!(c, '\u{FFFE}' | '\u{FFFF}')
    }) {
        return Err(err("XML contains a character that is not allowed"));
    }
    Ok(())
}

/// Parses `input` into a [`Document`] with the strict rules described in the
/// module documentation.
///
/// # Errors
///
/// An [`XmlError`] naming the first problem found.
pub fn parse(input: &[u8]) -> Result<Document, XmlError> {
    if input.len() > MAX_XML_BYTES {
        return Err(err("XML document is too large"));
    }
    let text = std::str::from_utf8(input).map_err(|_| err("XML is not valid UTF-8"))?;
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    {
        let cfg = reader.config_mut();
        cfg.trim_text(false);
        cfg.check_end_names = true;
        cfg.check_comments = true;
        cfg.expand_empty_elements = false;
    }
    let mut b = Builder {
        elements: Vec::new(),
        stack: Vec::new(),
        root_closed: false,
    };
    let mut seen_content = false;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| err(format!("malformed XML: {e}")))?;
        match ev {
            Event::Decl(_) => {
                if seen_content {
                    return Err(err("XML declaration is not at the start"));
                }
            }
            Event::DocType(_) => return Err(err("DTDs are not allowed")),
            Event::PI(_) => return Err(err("processing instructions are not allowed")),
            Event::Comment(_) => {}
            Event::Start(e) => {
                let idx = b.open(&e)?;
                b.stack.push(idx);
            }
            Event::Empty(e) => {
                b.open(&e)?;
                if b.stack.is_empty() {
                    b.root_closed = true;
                }
            }
            Event::End(_) => {
                b.stack.pop().ok_or_else(|| err("unbalanced end tag"))?;
                if b.stack.is_empty() {
                    b.root_closed = true;
                }
            }
            Event::Text(t) => {
                let s = t.xml10_content();
                if s.contains('&') {
                    return Err(err("unexpected '&' in character data"));
                }
                check_chars(&s)?;
                b.push_text(&s)?;
            }
            Event::CData(c) => {
                let s = c.xml10_content();
                check_chars(&s)?;
                if b.stack.is_empty() {
                    return Err(err("CDATA outside the root element"));
                }
                b.push_text(&s)?;
            }
            Event::GeneralRef(r) => {
                let ch = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(|e| err(format!("invalid character reference: {e}")))?
                        .ok_or_else(|| err("invalid character reference"))?
                } else {
                    let name = r.into_inner();
                    match name.as_ref() {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        other => return Err(err(format!("undeclared entity '&{other};'"))),
                    }
                };
                let mut buf = [0u8; 4];
                let s = ch.encode_utf8(&mut buf);
                check_chars(s)?;
                if b.stack.is_empty() {
                    return Err(err("reference outside the root element"));
                }
                b.push_text(s)?;
            }
            Event::Eof => break,
        }
        seen_content = true;
    }
    if !b.stack.is_empty() {
        return Err(err("unexpected end of XML document"));
    }
    if b.elements.is_empty() {
        return Err(err("XML document has no root element"));
    }
    Ok(Document {
        elements: b.elements,
    })
}

// ============================================================================
// Exclusive XML Canonicalization 1.0 (http://www.w3.org/2001/10/xml-exc-c14n#)
// ============================================================================

/// Exclusive canonicalization options.
#[derive(Debug, Clone, Default)]
pub struct C14nOptions {
    /// `InclusiveNamespaces PrefixList` tokens (`#default` for the default
    /// namespace).
    pub inclusive_prefixes: Vec<String>,
    /// An element (and its subtree) left out of the node-set, used for the
    /// enveloped-signature transform.
    pub exclude: Option<usize>,
}

/// Canonicalizes the subtree rooted at `apex` with Exclusive XML
/// Canonicalization 1.0, omitting comments.
#[must_use]
pub fn exc_c14n(doc: &Document, apex: usize, opts: &C14nOptions) -> Vec<u8> {
    // Normalised and deduplicated once, not per element.
    let mut inclusive: Vec<String> = opts
        .inclusive_prefixes
        .iter()
        .map(|p| {
            if p == "#default" {
                String::new()
            } else {
                p.clone()
            }
        })
        .collect();
    inclusive.sort();
    inclusive.dedup();
    let mut out = String::new();
    let mut scope = doc.in_scope(apex);
    let mut rendered = BTreeMap::new();
    write_element(
        doc,
        apex,
        &mut scope,
        &mut rendered,
        &inclusive,
        opts.exclude,
        &mut out,
    );
    out.into_bytes()
}

/// Undoes `insert`s on `map` recorded as `(key, previous value)`, newest
/// first.
fn restore(map: &mut BTreeMap<String, String>, undo: Vec<(String, Option<String>)>) {
    for (k, prev) in undo.into_iter().rev() {
        match prev {
            Some(v) => {
                map.insert(k, v);
            }
            None => {
                map.remove(&k);
            }
        }
    }
}

/// Writes one element. `scope` (in-scope namespace bindings) and `rendered`
/// (bindings already output by ancestors) are shared across the walk:
/// each element pushes its own changes and restores them on exit, so no
/// element copies its ancestors' bindings.
fn write_element(
    doc: &Document,
    idx: usize,
    scope: &mut BTreeMap<String, String>,
    rendered: &mut BTreeMap<String, String>,
    inclusive: &[String],
    exclude: Option<usize>,
    out: &mut String,
) {
    let e = &doc.elements[idx];
    let mut scope_undo = Vec::with_capacity(e.ns_decls.len());
    for (p, u) in &e.ns_decls {
        let prev = scope.insert(p.clone(), u.clone());
        scope_undo.push((p.clone(), prev));
    }

    let mut utilized: Vec<&str> = vec![e.prefix.as_str()];
    for a in &e.attrs {
        if !a.prefix.is_empty() && a.prefix != "xml" {
            utilized.push(a.prefix.as_str());
        }
    }
    for p in inclusive {
        if scope.contains_key(p) {
            utilized.push(p.as_str());
        }
    }
    utilized.sort_unstable();
    utilized.dedup();

    let mut ns_out: Vec<(String, String)> = Vec::new();
    for p in utilized {
        if p == "xml" {
            continue;
        }
        let uri = scope.get(p).map_or("", String::as_str);
        let prev = rendered.get(p).map(String::as_str);
        if p.is_empty() {
            if uri != prev.unwrap_or("") {
                ns_out.push((String::new(), uri.to_owned()));
            }
        } else if !uri.is_empty() && prev != Some(uri) {
            ns_out.push((p.to_owned(), uri.to_owned()));
        }
    }
    let mut rendered_undo = Vec::with_capacity(ns_out.len());
    for (p, u) in &ns_out {
        let prev = rendered.insert(p.clone(), u.clone());
        rendered_undo.push((p.clone(), prev));
    }

    let qname = if e.prefix.is_empty() {
        e.local.clone()
    } else {
        format!("{}:{}", e.prefix, e.local)
    };
    out.push('<');
    out.push_str(&qname);
    for (p, u) in &ns_out {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(p);
            out.push_str("=\"");
        }
        escape_attr(u, out);
        out.push('"');
    }
    let mut attrs: Vec<&Attr> = e.attrs.iter().collect();
    attrs.sort_by(|a, b| (a.ns.as_str(), a.local.as_str()).cmp(&(b.ns.as_str(), b.local.as_str())));
    for a in attrs {
        out.push(' ');
        if !a.prefix.is_empty() {
            out.push_str(&a.prefix);
            out.push(':');
        }
        out.push_str(&a.local);
        out.push_str("=\"");
        escape_attr(&a.value, out);
        out.push('"');
    }
    out.push('>');
    for c in &e.children {
        match c {
            Node::Text(t) => escape_text(t, out),
            Node::Element(ci) => {
                if Some(*ci) != exclude {
                    write_element(doc, *ci, scope, rendered, inclusive, exclude, out);
                }
            }
        }
    }
    out.push_str("</");
    out.push_str(&qname);
    out.push('>');
    restore(rendered, rendered_undo);
    restore(scope, scope_undo);
}

fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Escapes `s` for use in XML character data or a double-quoted attribute.
#[must_use]
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c14n(xml: &str) -> String {
        let doc = parse(xml.as_bytes()).unwrap();
        String::from_utf8(exc_c14n(&doc, 0, &C14nOptions::default())).unwrap()
    }

    #[test]
    fn rejects_dtd_entities_and_processing_instructions() {
        for bad in [
            "<!DOCTYPE r [<!ENTITY x \"y\">]><r>&x;</r>",
            "<r>&x;</r>",
            "<?xml-stylesheet href=\"x\"?><r/>",
            "<r><?pi data?></r>",
            "<r>a</r><r2/>",
            "<p:r/>",
            "<r a=\"1\" a=\"2\"/>",
            "<r xmlns:a=\"u\" xmlns:b=\"u\" a:x=\"1\" b:x=\"2\"/>",
            "<r>&#0;</r>",
            "<r>\u{1}</r>",
            "<r><a></r>",
            "",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_oversized_and_deep_documents() {
        let big = format!("<r>{}</r>", "a".repeat(MAX_XML_BYTES));
        assert!(parse(big.as_bytes()).is_err());
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 1),
            "</a>".repeat(MAX_DEPTH + 1)
        );
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn comments_merge_text_so_values_match_signed_content() {
        let doc = parse(b"<r>user@example.test<!-- x -->.evil.test</r>").unwrap();
        assert_eq!(doc.text(0), "user@example.test.evil.test");
        assert_eq!(c14n("<r>a<!--c-->b</r>"), "<r>ab</r>");
    }

    #[test]
    fn references_and_cdata_are_resolved() {
        let doc = parse(b"<r>&lt;&amp;&#x41;&#66;<![CDATA[<x>]]></r>").unwrap();
        assert_eq!(doc.text(0), "<&AB<x>");
        assert_eq!(
            c14n("<r>&lt;&amp;&#x41;<![CDATA[<x>]]></r>"),
            "<r>&lt;&amp;A&lt;x&gt;</r>"
        );
    }

    #[test]
    fn exc_c14n_sorts_attributes_and_renders_only_utilized_namespaces() {
        let xml = "<a:r xmlns:a=\"urn:a\" xmlns:unused=\"urn:u\" xmlns:b=\"urn:b\" z=\"1\" b:y=\"2\" a:x=\"3\"><a:c/></a:r>";
        assert_eq!(
            c14n(xml),
            "<a:r xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" z=\"1\" a:x=\"3\" b:y=\"2\"><a:c></a:c></a:r>"
        );
    }

    #[test]
    fn exc_c14n_of_subtree_pulls_in_inherited_namespaces() {
        let xml =
            "<p:outer xmlns:p=\"urn:p\" xmlns:q=\"urn:q\"><p:inner q:k=\"v\">t</p:inner></p:outer>";
        let doc = parse(xml.as_bytes()).unwrap();
        let inner = doc.child_elements(0).next().unwrap();
        let got = String::from_utf8(exc_c14n(&doc, inner, &C14nOptions::default())).unwrap();
        assert_eq!(
            got,
            "<p:inner xmlns:p=\"urn:p\" xmlns:q=\"urn:q\" q:k=\"v\">t</p:inner>"
        );
    }

    #[test]
    fn exc_c14n_default_namespace_handling() {
        assert_eq!(
            c14n("<r xmlns=\"urn:d\"><c xmlns=\"\"/></r>"),
            "<r xmlns=\"urn:d\"><c xmlns=\"\"></c></r>"
        );
        assert_eq!(c14n("<r><c xmlns=\"\"/></r>"), "<r><c></c></r>");
        assert_eq!(
            c14n("<r xmlns=\"urn:d\"><c/></r>"),
            "<r xmlns=\"urn:d\"><c></c></r>"
        );
    }

    #[test]
    fn exc_c14n_inclusive_prefix_list() {
        let xml = "<a:r xmlns:a=\"urn:a\" xmlns:xs=\"urn:xs\"><a:v>xs:string</a:v></a:r>";
        let doc = parse(xml.as_bytes()).unwrap();
        let opts = C14nOptions {
            inclusive_prefixes: vec!["xs".to_owned()],
            exclude: None,
        };
        let got = String::from_utf8(exc_c14n(&doc, 0, &opts)).unwrap();
        assert_eq!(
            got,
            "<a:r xmlns:a=\"urn:a\" xmlns:xs=\"urn:xs\"><a:v>xs:string</a:v></a:r>"
        );
    }

    #[test]
    fn exc_c14n_escapes_attribute_and_text_specials() {
        let xml = "<r a=\"&quot;&lt;&amp;&#9;&#10;&#13;>\">&gt;&#13;\"'</r>";
        assert_eq!(
            c14n(xml),
            "<r a=\"&quot;&lt;&amp;&#x9;&#xA;&#xD;>\">&gt;&#xD;\"'</r>"
        );
    }

    #[test]
    fn exc_c14n_excludes_enveloped_element() {
        let xml = "<r ID=\"x\"><s>sig</s><d>data</d></r>";
        let doc = parse(xml.as_bytes()).unwrap();
        let s = doc.child_elements(0).next().unwrap();
        let opts = C14nOptions {
            inclusive_prefixes: Vec::new(),
            exclude: Some(s),
        };
        let got = String::from_utf8(exc_c14n(&doc, 0, &opts)).unwrap();
        assert_eq!(got, "<r ID=\"x\"><d>data</d></r>");
    }

    #[test]
    fn line_endings_are_normalized() {
        let doc = parse(b"<r>a\r\nb\rc</r>").unwrap();
        assert_eq!(doc.text(0), "a\nb\nc");
    }

    #[test]
    fn duplicate_xmlns_declarations_are_rejected() {
        assert!(parse(b"<a:r xmlns:a=\"urn:first\" xmlns:a=\"urn:second\"/>").is_err());
        assert!(parse(b"<r xmlns=\"urn:first\" xmlns=\"urn:second\"/>").is_err());
        assert!(
            parse(
                b"<r xmlns:xml=\"http://www.w3.org/XML/1998/namespace\" xmlns:xml=\"http://www.w3.org/XML/1998/namespace\"/>"
            )
            .is_err()
        );
    }
}
