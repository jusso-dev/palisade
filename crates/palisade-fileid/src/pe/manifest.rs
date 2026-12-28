//! Application manifest (`RT_MANIFEST`) XML parsing and elevation heuristics (#45).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

/// Manifests larger than this are not parsed.
pub const MAX_MANIFEST_SIZE: usize = 256 * 1024;
/// The deepest element nesting accepted.
pub const MAX_DEPTH: usize = 32;
/// At most this many elements are read.
pub const MAX_ELEMENTS: usize = 4096;
/// Attribute values and text longer than this many bytes are cut off.
pub const MAX_VALUE_LEN: usize = 1024;
/// At most this many `supportedOS` GUIDs are kept.
pub const MAX_SUPPORTED_OS: usize = 64;

/// The `requestedExecutionLevel` `level`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExecutionLevel {
    /// `asInvoker`: runs with the caller's token.
    AsInvoker,
    /// `highestAvailable`: elevates if the user can.
    HighestAvailable,
    /// `requireAdministrator`: always asks for administrator rights.
    RequireAdministrator,
    /// Any other value, as written.
    Other(String),
}

impl ExecutionLevel {
    fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("asInvoker") {
            Self::AsInvoker
        } else if value.eq_ignore_ascii_case("highestAvailable") {
            Self::HighestAvailable
        } else if value.eq_ignore_ascii_case("requireAdministrator") {
            Self::RequireAdministrator
        } else {
            Self::Other(value.to_owned())
        }
    }
}

/// The manifest's `assemblyIdentity`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssemblyIdentity {
    /// `name`.
    pub name: Option<String>,
    /// `version`.
    pub version: Option<String>,
    /// `processorArchitecture`.
    pub processor_architecture: Option<String>,
    /// `publicKeyToken`.
    pub public_key_token: Option<String>,
    /// `type`.
    pub kind: Option<String>,
}

/// What [`parse_manifest`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    /// `requestedExecutionLevel` `level`.
    pub execution_level: Option<ExecutionLevel>,
    /// `requestedExecutionLevel` `uiAccess`, from the same element.
    pub ui_access: Option<bool>,
    /// The `autoElevate` setting.
    pub auto_elevate: Option<bool>,
    /// The `dpiAware` setting as written, or empty if the element is empty.
    pub dpi_aware: Option<String>,
    /// The `dpiAwareness` setting as written, or empty if the element is empty.
    pub dpi_awareness: Option<String>,
    /// The manifest's own `assemblyIdentity` (direct child of root `assembly`).
    pub identity: Option<AssemblyIdentity>,
    /// `supportedOS` `Id` GUIDs in document order, at most [`MAX_SUPPORTED_OS`].
    pub supported_os: Vec<String>,
    /// More than [`MAX_SUPPORTED_OS`] `supportedOS` entries were present.
    pub truncated: bool,
}

/// Why a manifest could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestError {
    /// Larger than [`MAX_MANIFEST_SIZE`].
    TooLarge(usize),
    /// Not valid UTF-8, or UTF-16.
    NotUtf8,
    /// Contains a `<!DOCTYPE>` declaration.
    DocType,
    /// Nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// More than [`MAX_ELEMENTS`] elements.
    TooManyElements,
    /// Malformed XML or undefined entity.
    Xml(String),
}

crate::impl_display_error!(ManifestError => {
    Self::TooLarge(n) => "manifest of {n} bytes is over the limit";
    Self::NotUtf8 => "manifest is not UTF-8";
    Self::DocType => "manifest has a DOCTYPE";
    Self::TooDeep => "manifest is nested too deeply";
    Self::TooManyElements => "manifest has too many elements";
    Self::Xml(e) => "manifest is not well-formed XML: {e}";
});

const fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}
fn xml_trim(s: &str) -> &str {
    s.trim_matches(is_xml_space)
}
fn xml_err(msg: impl Into<String>) -> ManifestError {
    ManifestError::Xml(msg.into())
}

fn cut(s: &str) -> (String, bool) {
    if s.len() <= MAX_VALUE_LEN {
        return (s.to_owned(), false);
    }
    let mut end = MAX_VALUE_LEN;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (s.get(..end).unwrap_or_default().to_owned(), true)
}

struct Value {
    text: String,
    cut: bool,
}

impl Value {
    fn new(s: &str) -> Self {
        let (text, cut) = cut(xml_trim(s));
        Self { text, cut }
    }
    fn as_bool(&self) -> Option<bool> {
        (!self.cut).then(|| parse_bool(&self.text)).flatten()
    }
}

fn is_xml_name(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    let mut parts = name.split(':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), None, _) => is_ncname(local),
        (Some(prefix), Some(local), None) => is_ncname(prefix) && is_ncname(local),
        _ => false,
    }
}

fn is_ncname(name: &str) -> bool {
    let start = |c: char| {
        c.is_ascii_alphabetic()
            || c == '_'
            || matches!(
                c,
                '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}'
                | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}'
                | '\u{2070}'..='\u{218F}' | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}'
                | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..='\u{EFFFF}'
            )
    };
    let rest = |c: char| {
        start(c)
            || c.is_ascii_digit()
            || matches!(c, '-' | '.' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}')
    };
    let mut chars = name.chars();
    chars.next().is_some_and(start) && chars.all(rest)
}

fn next_attr(rest: &str) -> Result<Option<(&str, &str, &str)>, ManifestError> {
    let bad = |what: &str| Err(xml_err(format!("malformed start tag: {what}")));
    let trimmed = rest.trim_start_matches(is_xml_space);
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() == rest.len() {
        return bad("no whitespace before an attribute");
    }
    let eq = trimmed.find('=').unwrap_or(trimmed.len());
    let attr = trimmed
        .get(..eq)
        .unwrap_or_default()
        .trim_end_matches(is_xml_space);
    if !is_xml_name(attr.as_bytes()) {
        return bad("invalid attribute name");
    }
    let Some(after) = trimmed.get(eq..).unwrap_or_default().strip_prefix('=') else {
        return bad("attribute without a value");
    };
    let after = after.trim_start_matches(is_xml_space);
    let Some(quote) = after.chars().next().filter(|q| matches!(q, '"' | '\'')) else {
        return bad("unquoted attribute value");
    };
    let body = after.get(1..).unwrap_or_default();
    let Some(close) = body.find(quote) else {
        return bad("unterminated attribute value");
    };
    let value = body.get(..close).unwrap_or_default();
    if value.contains('<') {
        return bad("`<` in an attribute value");
    }
    check_chars(value)?;
    Ok(Some((
        attr,
        value,
        body.get(close + 1..).unwrap_or_default(),
    )))
}

fn check_tag(raw: &[u8]) -> Result<(), ManifestError> {
    let tag = std::str::from_utf8(raw).map_err(|_| ManifestError::NotUtf8)?;
    let (name, mut rest) = tag.split_at(tag.find(is_xml_space).unwrap_or(tag.len()));
    if !is_xml_name(name.as_bytes()) {
        return Err(xml_err("malformed start tag: invalid element name"));
    }
    while let Some((_, _, next)) = next_attr(rest)? {
        rest = next;
    }
    Ok(())
}

fn check_decl(raw: &[u8]) -> Result<(), ManifestError> {
    let decl = std::str::from_utf8(raw).map_err(|_| ManifestError::NotUtf8)?;
    let bad = || Err(xml_err("malformed XML declaration"));
    let Some(mut rest) = decl.strip_prefix("xml") else {
        return bad();
    };
    let mut order = Vec::new();
    while let Some((name, value, next)) = next_attr(rest)? {
        let ok = match name {
            "version" => {
                if order.is_empty() && value == "1.1" {
                    return Err(xml_err("XML 1.1 is not supported"));
                }
                order.is_empty() && value == "1.0"
            }
            "encoding" => {
                order == ["version"]
                    && (value.eq_ignore_ascii_case("UTF-8") || value.eq_ignore_ascii_case("UTF8"))
            }
            "standalone" => {
                matches!(order.as_slice(), ["version"] | ["version", "encoding"])
                    && matches!(value, "yes" | "no")
            }
            _ => false,
        };
        if !ok {
            return if name == "encoding" && order == ["version"] {
                Err(ManifestError::NotUtf8)
            } else {
                bad()
            };
        }
        order.push(name);
        rest = next;
    }
    if order.first() == Some(&"version") {
        Ok(())
    } else {
        bad()
    }
}

const fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn check_chars(text: &str) -> Result<(), ManifestError> {
    if text.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(xml_err("character not allowed in XML"))
    }
}

fn attrs<const N: usize>(
    e: &BytesStart<'_>,
    wanted: [&str; N],
) -> Result<[Option<Value>; N], ManifestError> {
    check_tag(e.as_bytes())?;
    let mut out: [Option<Value>; N] = std::array::from_fn(|_| None);
    for a in e.attributes() {
        let a = a.map_err(|err| xml_err(err.to_string()))?;
        if !is_xml_name(a.key.as_ref().as_bytes()) {
            return Err(xml_err("invalid attribute name"));
        }
        let value = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|err| xml_err(err.to_string()))?;
        check_chars(&value)?;
        if a.key.prefix().is_some() {
            continue;
        }
        if let Some(slot) = wanted
            .iter()
            .position(|w| a.key.as_ref() == *w)
            .and_then(|i| out.get_mut(i))
        {
            *slot = Some(Value::new(&value));
        }
    }
    Ok(out)
}

fn parse_bool(value: &str) -> Option<bool> {
    let v = xml_trim(value);
    if v.eq_ignore_ascii_case("true") {
        Some(true)
    } else if v.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextField {
    AutoElevate,
    DpiAware,
    DpiAwareness,
}

struct Path(Vec<Vec<u8>>);

impl Path {
    fn is(&self, names: &[&str]) -> bool {
        self.0.len() == names.len() && self.0.iter().zip(names).all(|(a, b)| a == b.as_bytes())
    }

    fn windows_setting(&self) -> Option<TextField> {
        let in_settings = self.0.len() == WINDOWS_SETTINGS.len() + 1
            && self
                .0
                .iter()
                .zip(WINDOWS_SETTINGS)
                .all(|(a, b)| a == b.as_bytes());
        if !in_settings {
            return None;
        }
        match self.0.last().map(Vec::as_slice).unwrap_or_default() {
            b"autoElevate" => Some(TextField::AutoElevate),
            b"dpiAware" => Some(TextField::DpiAware),
            b"dpiAwareness" => Some(TextField::DpiAwareness),
            _ => None,
        }
    }
}

const EXECUTION_LEVEL: [&str; 5] = [
    "assembly",
    "trustInfo",
    "security",
    "requestedPrivileges",
    "requestedExecutionLevel",
];
const IDENTITY: [&str; 2] = ["assembly", "assemblyIdentity"];
const SUPPORTED_OS: [&str; 4] = ["assembly", "compatibility", "application", "supportedOS"];
const WINDOWS_SETTINGS: [&str; 3] = ["assembly", "application", "windowsSettings"];

#[derive(Default)]
struct Text {
    text: String,
    pending: usize,
    pending_text: String,
    cut: bool,
}

impl Text {
    fn clear(&mut self) {
        *self = Self::default();
    }

    fn push(&mut self, piece: &str) {
        for c in piece.chars() {
            if self.cut {
                return;
            }
            if is_xml_space(c) {
                if !self.text.is_empty() {
                    self.pending = self.pending.saturating_add(1);
                    if self.pending_text.len() <= MAX_VALUE_LEN {
                        self.pending_text.push(c);
                    }
                }
                continue;
            }
            if self
                .text
                .len()
                .saturating_add(self.pending)
                .saturating_add(c.len_utf8())
                > MAX_VALUE_LEN
            {
                self.cut = true;
                return;
            }
            self.text.push_str(&self.pending_text);
            self.pending_text.clear();
            self.pending = 0;
            self.text.push(c);
        }
    }

    fn value(&self) -> Value {
        Value {
            text: self.text.clone(),
            cut: self.cut,
        }
    }
}

/// Parses a manifest resource.
pub fn parse_manifest(data: &[u8]) -> Result<Manifest, ManifestError> {
    if data.len() > MAX_MANIFEST_SIZE {
        return Err(ManifestError::TooLarge(data.len()));
    }
    if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        return Err(ManifestError::NotUtf8);
    }
    let mut reader =
        Reader::from_str(std::str::from_utf8(data).map_err(|_| ManifestError::NotUtf8)?);
    let config = reader.config_mut();
    config.check_end_names = true;
    config.check_comments = true;

    let (mut out, mut path, mut scopes) =
        (Manifest::default(), Path(Vec::new()), Scopes::default());
    let (mut elements, mut roots, mut seen_anything, mut seen_exec) =
        (0_usize, 0_usize, false, false);
    let (mut seen_text, mut text_field, mut text) = (
        Vec::with_capacity(3),
        None::<(TextField, usize)>,
        Text::default(),
    );
    loop {
        let event = reader.read_event().map_err(|e| xml_err(e.to_string()))?;
        match event {
            Event::DocType(_) => return Err(ManifestError::DocType),
            Event::Start(ref e) | Event::Empty(ref e) => {
                let empty = matches!(event, Event::Empty(_));
                elements += 1;
                if elements > MAX_ELEMENTS {
                    return Err(ManifestError::TooManyElements);
                }
                if path.0.is_empty() {
                    roots += 1;
                    if roots > 1 {
                        return Err(xml_err("more than one root element"));
                    }
                }
                if path.0.len() >= MAX_DEPTH {
                    return Err(ManifestError::TooDeep);
                }
                bind_prefixes(e, &mut scopes)?;
                path.0.push(e.local_name().as_ref().as_bytes().to_vec());
                element(e, &path, &mut out, &mut seen_exec)?;
                let setting = path.windows_setting().filter(|f| !seen_text.contains(f));
                if !empty {
                    if let Some(f) = setting {
                        text_field = Some((f, path.0.len()));
                        seen_text.push(f);
                        text.clear();
                    }
                } else {
                    if let Some(f) = setting {
                        seen_text.push(f);
                        match f {
                            TextField::AutoElevate => out.auto_elevate = None,
                            TextField::DpiAware => out.dpi_aware = Some(String::new()),
                            TextField::DpiAwareness => out.dpi_awareness = Some(String::new()),
                        }
                    }
                    path.0.pop();
                    scopes.pop();
                }
            }
            Event::Text(t) => {
                let raw = t.xml10_content();
                check_chars(&raw)?;
                if raw.contains("]]>") {
                    return Err(xml_err("`]]>` in character data"));
                }
                if path.0.is_empty() && !raw.chars().all(is_xml_space) {
                    return Err(xml_err("text outside the root element"));
                }
                if text_field.is_some_and(|(_, depth)| path.0.len() == depth) {
                    text.push(&raw);
                }
            }
            Event::CData(t) => {
                let raw = t.xml10_content();
                check_chars(&raw)?;
                if path.0.is_empty() {
                    return Err(xml_err("CDATA outside the root element"));
                }
                if text_field.is_some_and(|(_, depth)| path.0.len() == depth) {
                    text.push(&raw);
                }
            }
            Event::GeneralRef(r) => {
                let resolved = match r.resolve_char_ref() {
                    Ok(Some(c)) if is_xml_char(c) => c.to_string(),
                    Ok(Some(_)) => {
                        return Err(xml_err(
                            "character reference to a character XML does not allow",
                        ));
                    }
                    Ok(None) => {
                        let name: &str = &r;
                        quick_xml::escape::resolve_predefined_entity(name)
                            .ok_or_else(|| xml_err(format!("undefined entity &{name};")))?
                            .to_owned()
                    }
                    Err(e) => return Err(xml_err(e.to_string())),
                };
                if path.0.is_empty() {
                    return Err(xml_err("reference outside the root element"));
                }
                if text_field.is_some_and(|(_, depth)| path.0.len() == depth) {
                    text.push(&resolved);
                }
            }
            Event::End(_) => {
                let closed_depth = path.0.len();
                path.0.pop();
                scopes.pop();
                if let Some((field, _)) = text_field.take_if(|(_, depth)| *depth == closed_depth) {
                    let value = text.value();
                    match field {
                        TextField::AutoElevate => out.auto_elevate = value.as_bool(),
                        TextField::DpiAware => out.dpi_aware = Some(value.text),
                        TextField::DpiAwareness => out.dpi_awareness = Some(value.text),
                    }
                }
            }
            Event::Eof => {
                if !path.0.is_empty() {
                    return Err(xml_err("an element is not closed"));
                }
                if roots == 0 {
                    return Err(xml_err("no root element"));
                }
                break;
            }
            Event::Decl(d) => {
                if seen_anything {
                    return Err(xml_err("misplaced XML declaration"));
                }
                check_decl(d.as_bytes())?;
            }
            Event::PI(pi) => {
                let target = pi.target();
                if target.eq_ignore_ascii_case("xml")
                    || !is_xml_name(target.as_bytes())
                    || target.contains(':')
                {
                    return Err(xml_err("bad processing instruction"));
                }
                check_chars(&pi)?;
            }
            Event::Comment(c) => check_chars(&c)?,
        }
        seen_anything = true;
    }
    Ok(out)
}

#[derive(Default)]
struct Scopes {
    bound: BTreeMap<Vec<u8>, usize>,
    frames: Vec<Vec<Vec<u8>>>,
}

impl Scopes {
    fn push(&mut self, declared: Vec<Vec<u8>>) {
        for prefix in &declared {
            let count = self.bound.entry(prefix.clone()).or_insert(0);
            *count = count.saturating_add(1);
        }
        self.frames.push(declared);
    }

    fn pop(&mut self) {
        for prefix in self.frames.pop().unwrap_or_default() {
            if let Some(count) = self.bound.get_mut(&prefix) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.bound.remove(&prefix);
                }
            }
        }
    }

    fn is_bound(&self, prefix: &[u8]) -> bool {
        self.bound.contains_key(prefix)
    }
}

fn bind_prefixes(e: &BytesStart<'_>, scopes: &mut Scopes) -> Result<(), ManifestError> {
    let bad = |what: &str| Err(xml_err(format!("namespace prefix: {what}")));
    let (mut declared, mut used) = (Vec::new(), Vec::new());
    for a in e.attributes() {
        let a = a.map_err(|err| xml_err(err.to_string()))?;
        if let Some(prefix) = a.key.as_ref().strip_prefix("xmlns:") {
            if a.value.is_empty() || prefix == "xmlns" {
                return bad("bad declaration");
            }
            declared.push(prefix.as_bytes().to_vec());
        } else if let Some(prefix) = a.key.prefix() {
            used.push(prefix.as_ref().as_bytes().to_vec());
        }
    }
    scopes.push(declared);
    if let Some(prefix) = e.name().prefix() {
        used.push(prefix.as_ref().as_bytes().to_vec());
    }
    for prefix in used {
        if prefix == b"xmlns" {
            return bad("`xmlns` used as a prefix");
        }
        if prefix != b"xml" && !scopes.is_bound(&prefix) {
            return bad("undeclared");
        }
    }
    Ok(())
}

fn element(
    e: &BytesStart<'_>,
    path: &Path,
    out: &mut Manifest,
    seen_exec: &mut bool,
) -> Result<(), ManifestError> {
    if path.is(&EXECUTION_LEVEL) {
        let [level, ui_access] = attrs(e, ["level", "uiAccess"])?;
        if !*seen_exec {
            *seen_exec = true;
            out.execution_level = level.map(|v| {
                if v.cut {
                    ExecutionLevel::Other(v.text)
                } else {
                    ExecutionLevel::parse(&v.text)
                }
            });
            out.ui_access = ui_access.and_then(|v| v.as_bool());
        }
    } else if path.is(&IDENTITY) {
        let [name, version, arch, token, kind] = attrs(
            e,
            [
                "name",
                "version",
                "processorArchitecture",
                "publicKeyToken",
                "type",
            ],
        )?;
        if out.identity.is_none() {
            let t = |v: Option<Value>| v.map(|v| v.text);
            out.identity = Some(AssemblyIdentity {
                name: t(name),
                version: t(version),
                processor_architecture: t(arch),
                public_key_token: t(token),
                kind: t(kind),
            });
        }
    } else if path.is(&SUPPORTED_OS) {
        let [id] = attrs(e, ["Id"])?;
        if let Some(id) = id {
            if out.supported_os.len() < MAX_SUPPORTED_OS {
                out.supported_os.push(id.text);
            } else {
                out.truncated = true;
            }
        }
    } else {
        let _ = attrs(e, [])?;
    }
    Ok(())
}

/// Why [`requires_elevation`] decided as it did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElevationReason {
    /// The manifest requests `requireAdministrator`.
    RequireAdministrator,
    /// The manifest requests `highestAvailable` (not counted as requiring elevation).
    HighestAvailable,
    /// The manifest requests `asInvoker`.
    ManifestAsInvoker,
    /// The manifest requests an unrecognised execution level; installer heuristics still apply.
    UnknownLevel(String),
    /// A manifest is present without an execution level.
    ManifestWithoutLevel,
    /// The process manifest (ID 1) is present but unreadable or malformed.
    ManifestUnreadable,
    /// No manifest, and the file name contains this installer word.
    InstallerFileName(&'static str),
    /// No manifest, and this version field mentions installing.
    InstallerVersionInfo(&'static str),
    /// Nothing suggests elevation.
    None,
}

/// The #45 elevation heuristic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elevation {
    /// Whether starting the file is expected to ask for administrator rights.
    pub requires_elevation: bool,
    /// Why.
    pub reason: ElevationReason,
}

const INSTALLER_WORDS: [&str; 4] = ["setup", "install", "update", "patch"];

/// Evaluates whether starting a file is expected to require administrator rights.
#[must_use]
pub fn requires_elevation(
    manifest: Option<&Manifest>,
    file_name: Option<&str>,
    version_fields: &[(&'static str, &str)],
) -> Elevation {
    let elev = |requires_elevation, reason| Elevation {
        requires_elevation,
        reason,
    };
    let Some(manifest) = manifest else {
        return match installer_heuristic(file_name, version_fields) {
            Some(reason) => elev(true, reason),
            None => elev(false, ElevationReason::None),
        };
    };
    match &manifest.execution_level {
        Some(ExecutionLevel::RequireAdministrator) => {
            elev(true, ElevationReason::RequireAdministrator)
        }
        Some(ExecutionLevel::HighestAvailable) => elev(false, ElevationReason::HighestAvailable),
        Some(ExecutionLevel::AsInvoker) => elev(false, ElevationReason::ManifestAsInvoker),
        Some(ExecutionLevel::Other(level)) => {
            let h = installer_heuristic(file_name, version_fields);
            elev(
                h.is_some(),
                h.unwrap_or_else(|| ElevationReason::UnknownLevel(level.clone())),
            )
        }
        None => elev(false, ElevationReason::ManifestWithoutLevel),
    }
}

fn installer_heuristic(
    file_name: Option<&str>,
    version_fields: &[(&'static str, &str)],
) -> Option<ElevationReason> {
    if let Some(name) = file_name {
        let lower = name.to_lowercase();
        if let Some(word) = INSTALLER_WORDS.iter().find(|w| lower.contains(*w)) {
            return Some(ElevationReason::InstallerFileName(word));
        }
    }
    version_fields
        .iter()
        .find(|(_, value)| value.to_lowercase().contains("install"))
        .map(|(field, _)| ElevationReason::InstallerVersionInfo(field))
}

#[cfg(test)]
mod tests {
    use super::{Scopes, parse_manifest};

    #[test]
    fn a_prefix_declared_twice_stays_bound_until_both_close() {
        let mut scopes = Scopes::default();
        scopes.push(vec![b"x".to_vec()]);
        scopes.push(vec![b"x".to_vec(), b"y".to_vec()]);
        assert!(scopes.is_bound(b"x") && scopes.is_bound(b"y"));
        scopes.pop();
        assert!(scopes.is_bound(b"x") && !scopes.is_bound(b"y"));
        scopes.pop();
        assert!(!scopes.is_bound(b"x"));
        scopes.pop();
        assert!(!scopes.is_bound(b"x"));
    }

    #[test]
    fn mixed_child_elements_do_not_hide_direct_windows_settings_text() {
        let wrap = |inner: &str| {
            format!(
                "<assembly><application><windowsSettings>{inner}</windowsSettings></application></assembly>"
            )
        };
        for xml in [
            wrap("<autoElevate>true<x/></autoElevate>"),
            wrap("<autoElevate><x/>true</autoElevate>"),
            wrap("<autoElevate>t<x>ignored</x>rue</autoElevate>"),
        ] {
            let m = parse_manifest(xml.as_bytes()).unwrap();
            assert_eq!(m.auto_elevate, Some(true), "{xml}");
        }
        // Text exclusively inside a nested child element still does not count.
        let nested_only =
            parse_manifest(wrap("<autoElevate><x>true</x></autoElevate>").as_bytes()).unwrap();
        assert_eq!(nested_only.auto_elevate, None);

        let dpi = parse_manifest(wrap("<dpiAware>true<x/></dpiAware>").as_bytes()).unwrap();
        assert_eq!(dpi.dpi_aware.as_deref(), Some("true"));
    }
}
