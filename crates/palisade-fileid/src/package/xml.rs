//! Bounded, namespace-aware XML parser without DTD support for package manifests and block maps.

#![forbid(unsafe_code)]

use std::sync::Arc;

use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;

/// Maximum element nesting depth accepted.
pub const MAX_DEPTH: usize = 64;
/// Maximum number of elements parsed per document.
pub const MAX_ELEMENTS: usize = 200_000;
/// Maximum byte length of an attribute value or element text.
pub const MAX_ATTR_LEN: usize = 64 * 1024;
/// Maximum input document size in bytes (16 MiB).
pub const MAX_INPUT: usize = 16 * 1024 * 1024;
/// Maximum attributes allowed on one element.
pub const MAX_ATTRS: usize = 64;
/// Maximum byte length of a namespace URI.
pub const MAX_NS_LEN: usize = 1024;
/// Maximum total bytes retained across all names, values, and text in a tree (32 MiB).
pub const MAX_TREE_BYTES: usize = 32 * 1024 * 1024;

/// Error returned when an XML document is malformed or exceeds safety limits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct XmlError(pub String);

crate::impl_display_error!(XmlError => {
    Self(msg) => "XML: {msg}";
});

fn err<T>(what: impl Into<String>) -> Result<T, XmlError> {
    Err(XmlError(what.into()))
}

/// Namespace-resolved XML element node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Element {
    /// Resolved namespace URI (empty if unbound).
    pub ns: Arc<str>,
    /// Local element name.
    pub name: String,
    /// Resolved attributes as `(namespace URI, local name, value)`.
    pub attrs: Vec<(Arc<str>, String, String)>,
    /// Child elements in document order.
    pub children: Vec<Element>,
    /// Concatenated direct text content.
    pub text: String,
}

impl Element {
    /// Returns the value of unprefixed attribute `name`.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(ns, n, _)| ns.is_empty() && n == name)
            .map(|(_, _, v)| v.as_str())
    }

    /// Iterates direct children whose namespace is in `ns` and local name equals `name`.
    pub fn children_named<'a>(
        &'a self,
        ns: &'a [&'a str],
        name: &'a str,
    ) -> impl Iterator<Item = &'a Element> + 'a {
        self.children
            .iter()
            .filter(move |c| c.name == name && ns.contains(&&*c.ns))
    }

    /// Returns the first direct child matching `ns` and `name`.
    #[must_use]
    pub fn child(&self, ns: &[&str], name: &str) -> Option<&Element> {
        self.children
            .iter()
            .find(|c| c.name == name && ns.contains(&&*c.ns))
    }

    /// Returns all elements in the subtree (including `self`) in depth-first pre-order.
    #[must_use]
    pub fn descendants(&self) -> Vec<&Element> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(e) = stack.pop() {
            out.push(e);
            for c in e.children.iter().rev() {
                stack.push(c);
            }
        }
        out
    }
}

#[derive(Default)]
struct Namespaces(std::collections::BTreeSet<Arc<str>>);

impl Namespaces {
    fn get(&mut self, r: &ResolveResult<'_>) -> Result<Arc<str>, XmlError> {
        let text = match r {
            ResolveResult::Unbound => "",
            ResolveResult::Bound(ns) => ns.as_ref(),
            ResolveResult::Unknown(p) => return err(format!("undeclared prefix {p}")),
        };
        if let Some(found) = self.0.get(text) {
            return Ok(Arc::clone(found));
        }
        let new: Arc<str> = Arc::from(text);
        self.0.insert(Arc::clone(&new));
        Ok(new)
    }
}

fn check_namespace_value(raw: &str) -> Result<(), XmlError> {
    if raw.len() > MAX_NS_LEN {
        return err("namespace URI too long");
    }
    if raw.contains(['&', '\t', '\n', '\r', '<']) {
        return err("namespace declaration with a reference or whitespace");
    }
    check_chars(raw)
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn check_chars(s: &str) -> Result<(), XmlError> {
    if s.chars().all(is_xml_char) {
        Ok(())
    } else {
        err("character not allowed in XML")
    }
}

fn element(
    reader: &NsReader<&[u8]>,
    e: &BytesStart<'_>,
    nss: &mut Namespaces,
    budget: &mut usize,
) -> Result<Element, XmlError> {
    let (ns, local) = reader.resolver().resolve_element(e.name());
    let ns = nss.get(&ns)?;
    let name = local.as_ref().to_owned();
    spend(budget, name.len())?;
    let mut attrs: Vec<(Arc<str>, String, String)> = Vec::new();
    let mut count = 0_usize;
    for a in e.attributes() {
        let a = a.or_else(|x| err(x.to_string()))?;
        count += 1;
        if count > MAX_ATTRS {
            return err("too many attributes");
        }
        let key = a.key;
        if key.as_ref() == "xmlns" || key.as_ref().starts_with("xmlns:") {
            check_namespace_value(&a.value)?;
            continue;
        }
        let (ans, alocal) = reader.resolver().resolve_attribute(key);
        let ans = nss.get(&ans)?;
        let alocal = alocal.as_ref().to_owned();
        let value = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .or_else(|x| err(x.to_string()))?;
        check_chars(&value)?;
        if value.len() > MAX_ATTR_LEN {
            return err("attribute value too long");
        }
        if attrs.iter().any(|(n, l, _)| *n == ans && *l == alocal) {
            return err(format!("attribute {alocal} appears twice"));
        }
        spend(budget, alocal.len().saturating_add(value.len()))?;
        attrs.push((ans, alocal, value.into_owned()));
    }
    Ok(Element {
        ns,
        name,
        attrs,
        children: Vec::new(),
        text: String::new(),
    })
}

fn spend(budget: &mut usize, n: usize) -> Result<(), XmlError> {
    *budget = budget
        .checked_sub(n)
        .ok_or_else(|| XmlError("document too large".into()))?;
    Ok(())
}

fn push_text(top: &mut Element, piece: &str, budget: &mut usize) -> Result<(), XmlError> {
    if top.text.len().saturating_add(piece.len()) > MAX_ATTR_LEN {
        return err("text too long");
    }
    spend(budget, piece.len())?;
    top.text.push_str(piece);
    Ok(())
}

fn check_decl(d: &quick_xml::events::BytesDecl<'_>) -> Result<(), XmlError> {
    let bad = || XmlError("an XML declaration that is not version 1.0 in UTF-8".into());
    if d.version().map_err(|_| bad())? != "1.0" {
        return Err(bad());
    }
    if let Some(e) = d.encoding()
        && !e.map_err(|_| bad())?.eq_ignore_ascii_case("utf-8")
    {
        return Err(bad());
    }
    if let Some(sa) = d.standalone()
        && !matches!(sa.map_err(|_| bad())?.as_ref(), "yes" | "no")
    {
        return Err(bad());
    }
    let text: &str = d;
    let mut names = Vec::new();
    let mut rest = text.strip_prefix("xml").unwrap_or(text);
    while let Some((name, after)) = rest.split_once('=') {
        names.push(name.trim().to_owned());
        let after = after.trim_start();
        let quote = after.chars().next().ok_or_else(bad)?;
        if !matches!(quote, '"' | '\'') {
            return Err(bad());
        }
        let (_, tail) = after
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or_else(bad)?;
        rest = tail;
    }
    if !rest.trim().is_empty() {
        return Err(bad());
    }
    let order = ["version", "encoding", "standalone"];
    let mut last = None;
    for n in &names {
        let pos = order.iter().position(|o| o == n).ok_or_else(bad)?;
        if last.is_some_and(|l| pos <= l) {
            return Err(bad());
        }
        last = Some(pos);
    }
    Ok(())
}

/// Parses UTF-8 XML bytes into a bounded, namespace-resolved root [`Element`].
pub fn parse(data: &[u8]) -> Result<Element, XmlError> {
    if data.len() > MAX_INPUT {
        return err("document too large");
    }
    let data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        return err("UTF-16 is not supported");
    }
    let text = std::str::from_utf8(data).or_else(|_| err("not UTF-8"))?;
    let mut reader = NsReader::from_str(text);
    reader.config_mut().check_end_names = true;
    reader.config_mut().check_comments = true;
    let (mut stack, mut root): (Vec<Element>, Option<Element>) = (Vec::new(), None);
    let (mut count, mut budget, mut first) = (0_usize, MAX_TREE_BYTES, true);
    let mut nss = Namespaces::default();
    let attach = |stack: &mut Vec<Element>, root: &mut Option<Element>, el: Element| match stack
        .last_mut()
    {
        Some(parent) => parent.children.push(el),
        None => *root = Some(el),
    };
    loop {
        let event = reader.read_event().or_else(|e| err(e.to_string()))?;
        if let Event::Decl(ref d) = event {
            if !first {
                return err("an XML declaration that is not at the start");
            }
            check_decl(d)?;
        }
        first = false;
        match event {
            Event::DocType(_) => return err("document type declarations are not allowed"),
            Event::Start(ref e) | Event::Empty(ref e) => {
                count += 1;
                if count > MAX_ELEMENTS {
                    return err("too many elements");
                }
                if stack.len() >= MAX_DEPTH {
                    return err("too deep");
                }
                if stack.is_empty() && root.is_some() {
                    return err("more than one root element");
                }
                let el = element(&reader, e, &mut nss, &mut budget)?;
                if matches!(event, Event::Empty(_)) {
                    attach(&mut stack, &mut root, el);
                } else {
                    stack.push(el);
                }
            }
            Event::End(_) => {
                let el = stack
                    .pop()
                    .ok_or_else(|| XmlError("unbalanced end tag".into()))?;
                attach(&mut stack, &mut root, el);
            }
            Event::Text(t) => {
                let raw = t.xml10_content();
                check_chars(&raw)?;
                match stack.last_mut() {
                    Some(top) => push_text(top, &raw, &mut budget)?,
                    None if raw.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) => {}
                    None => return err("text outside the root element"),
                }
            }
            Event::CData(t) => {
                let raw = t.xml10_content();
                check_chars(&raw)?;
                let top = stack
                    .last_mut()
                    .ok_or_else(|| XmlError("CDATA outside the root element".into()))?;
                push_text(top, &raw, &mut budget)?;
            }
            Event::GeneralRef(r) => {
                let resolved = match r.resolve_char_ref() {
                    Ok(Some(c)) if is_xml_char(c) => c.to_string(),
                    Ok(Some(_)) => return err("character reference not allowed in XML"),
                    Ok(None) => {
                        let name: &str = &r;
                        quick_xml::escape::resolve_predefined_entity(name)
                            .map(str::to_owned)
                            .ok_or_else(|| XmlError(format!("undefined entity &{name};")))?
                    }
                    Err(e) => return err(e.to_string()),
                };
                let top = stack
                    .last_mut()
                    .ok_or_else(|| XmlError("reference outside the root element".into()))?;
                push_text(top, &resolved, &mut budget)?;
            }
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }
    if !stack.is_empty() {
        return err("an element is not closed");
    }
    root.ok_or_else(|| XmlError("no root element".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_decl_namespaces_security_and_limits() {
        for ok in [
            &b"<?xml version=\"1.0\"?><a/>"[..],
            b"\xef\xbb\xbf<?xml version=\"1.0\"?><a/>",
            b"<a/>",
            b"<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"no\"?><a/>",
            b"<?xml version='1.0' encoding='UTF-8'?><a/>",
        ] {
            assert!(parse(ok).is_ok(), "{}", String::from_utf8_lossy(ok));
        }

        let doc = br#"<?xml version="1.0"?><p:Package xmlns:p="urn:x" xmlns:q="urn:q"><p:Identity Name="a&amp;b" q:Name="evil"/></p:Package>"#;
        let root = parse(doc).unwrap();
        assert_eq!((&*root.ns, root.name.as_str()), ("urn:x", "Package"));
        assert_eq!(
            root.child(&["urn:x"], "Identity").unwrap().attr("Name"),
            Some("a&b")
        );

        let long_ns = format!("<p:x xmlns:p=\"urn:{}\"/>", "a".repeat(MAX_NS_LEN));
        let too_many_refs = format!("<x>{}</x>", "&amp;".repeat(MAX_ATTR_LEN + 1));
        let too_many_attrs = format!(
            "<x{}/>",
            (0..=MAX_ATTRS)
                .map(|i| format!(" a{i}=\"1\""))
                .collect::<String>()
        );
        let too_deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 1),
            "</a>".repeat(MAX_DEPTH + 1)
        );
        for bad in [
            &b"<a/><?xml version=\"1.0\"?>"[..],
            b"<a><?xml version=\"1.0\"?></a>",
            b"<?xml version=\"1.0\"?><?xml version=\"1.0\"?><a/>",
            b"<!-- c --><?xml version=\"1.0\"?><a/>",
            b" <?xml version=\"1.0\"?><a/>",
            b"<?xml?><a/>",
            b"<?xml encoding=\"UTF-8\"?><a/>",
            b"<?xml version=\"1.1\"?><a/>",
            b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><a/>",
            b"<?xml version=\"1.0\" standalone=\"maybe\"?><a/>",
            b"<?xml version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"?><a/>",
            b"<?xml version=\"1.0\" foo=\"bar\"?><a/>",
            "<?xml version=\"1.0\" x=\u{00e9}\u{00e9}?><a/>".as_bytes(),
            "<?xml version=\u{00e9}1.0\u{00e9}?><a/>".as_bytes(),
            b"<?xml version=\"1.0\" x=y?><a/>",
            b"<?xml version=\"1.0\" trailing?><a/>",
            br#"<!DOCTYPE x [<!ENTITY e "boom">]><x>&e;</x>"#,
            b"<x>&e;</x>",
            b"<x y='1' y='2'/>",
            b"<p:x/>",
            b"<x/><y/>",
            b"<x/>text",
            br#"<p:x xmlns:p="urn:&#x61;"/>"#,
            br#"<p:x xmlns:p="urn:&undef;"/>"#,
            b"<p:x xmlns:p=\"urn:\ta\"/>",
            long_ns.as_bytes(),
            too_many_refs.as_bytes(),
            too_many_attrs.as_bytes(),
            too_deep.as_bytes(),
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
