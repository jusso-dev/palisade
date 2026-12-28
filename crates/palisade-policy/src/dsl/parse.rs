//! Reads YAML/JSON text into a located node tree under the strict rules in [the module docs](super).

use std::cell::Cell;
use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::rc::Rc;

use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::{Marker, ScanError, TScalarStyle};

use super::{Limits, Location, YamlError, YamlErrorKind};

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Node {
    pub(crate) value: Value,
    pub(crate) location: Location,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    UInt(u64),
    NegInt(i64),
    Float(f64),
    OutOfRange(String),
    Str(String),
    Seq(Vec<Node>),
    Map(Map),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Map {
    pub(crate) entries: Vec<Entry>,
    index: HashMap<String, usize>,
}

impl Map {
    pub(crate) fn get(&self, key: &str) -> Option<&Entry> {
        self.index.get(key).and_then(|&i| self.entries.get(i))
    }

    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut Entry> {
        let i = *self.index.get(key)?;
        self.entries.get_mut(i)
    }

    pub(crate) fn remove(&mut self, key: &str) -> Option<Entry> {
        let pos = self.index.remove(key)?;
        let removed = self.entries.remove(pos);
        for (i, entry) in self.entries.iter().enumerate().skip(pos) {
            self.index.insert(entry.key.clone(), i);
        }
        Some(removed)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Entry {
    pub(crate) key: String,
    pub(crate) key_location: Location,
    pub(crate) value: Node,
}

const START: Location = Location { line: 1, column: 1 };

fn err(kind: YamlErrorKind, msg: impl Into<String>, at: Location) -> YamlError {
    YamlError::new(kind, msg).at(at)
}

pub(crate) fn parse(
    input: &str,
    limits: &Limits,
    single: bool,
    on_document: impl FnMut(Node) -> Result<(), YamlError>,
) -> Result<(), YamlError> {
    parse_with_options(input, limits, single, true, false, on_document)
}

/// Parses a bounded YAML configuration document (such as `.palisade-lint.yaml`)
/// with the same strict limits and anchor/alias bans as [`parse`], while
/// resolving YAML 1.2 plain scalars like `off` as strings rather than rejecting
/// them as YAML 1.1 ambiguous scalars. A file with no document, such as one that
/// holds only comments, is valid and calls `on_document` zero times.
pub(crate) fn parse_config(
    input: &str,
    limits: &Limits,
    on_document: impl FnMut(Node) -> Result<(), YamlError>,
) -> Result<(), YamlError> {
    parse_with_options(input, limits, true, true, true, on_document)
}

#[cfg(test)]
pub(crate) fn parse_with(
    input: &str,
    limits: &Limits,
    single: bool,
    json_fast_path: bool,
    on_document: impl FnMut(Node) -> Result<(), YamlError>,
) -> Result<(), YamlError> {
    parse_with_options(input, limits, single, json_fast_path, false, on_document)
}

fn parse_with_options(
    input: &str,
    limits: &Limits,
    single: bool,
    json_fast_path: bool,
    config: bool,
    mut on_document: impl FnMut(Node) -> Result<(), YamlError>,
) -> Result<(), YamlError> {
    if input.len() > limits.max_bytes {
        return Err(YamlError::new(
            YamlErrorKind::LimitExceeded,
            format!(
                "the input is {} bytes; at most {} are allowed",
                input.len(),
                limits.max_bytes
            ),
        ));
    }
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    check_characters(input)?;

    let mut builder = Builder {
        limits,
        stack: Vec::new(),
        roots: Vec::new(),
        nodes: 0,
        allow_ambiguous_scalars: config,
    };
    if json_fast_path && is_json(input, limits.max_depth) {
        json::read(input, &mut builder)?;
        let mut finished = 0usize;
        for root in builder.roots.drain(..) {
            finished += 1;
            on_document(root)?;
        }
        return if finished == 1 {
            Ok(())
        } else {
            Err(internal(START))
        };
    }

    let mut prefix = Prefix {
        lines: Lines(input),
        next_line: 1,
    };
    let budget = Rc::new(Cell::new(0usize));
    let mut parser = Parser::new(Budgeted {
        chars: input.chars(),
        budget: Rc::clone(&budget),
    });
    let (mut documents, mut finished, mut last) = (0usize, 0usize, START);

    loop {
        budget.set(limits.max_lookahead.saturating_add(1));
        let next = parser.next_token();
        if budget.get() == 0 {
            return Err(err(
                YamlErrorKind::LimitExceeded,
                format!(
                    "the parser read more than {} characters to find the next value. A scalar this \
                     long, or a flow collection (`[...]` or `{{...}}`) that starts a line or follows \
                     `[` or `,`, is read whole first; write large collections in block style",
                    limits.max_lookahead
                ),
                last,
            ));
        }
        let (event, mark) = next.map_err(|e| scan_error(&e))?;
        let at = location(mark);
        last = at;
        match event {
            Event::StreamEnd => break,
            Event::DocumentStart => {
                prefix.check(mark.line())?;
                documents += 1;
                if single && documents > 1 {
                    return Err(err(
                        YamlErrorKind::UnsupportedFeature,
                        "a second document starts here; this reads one document (use `from_str_all` for a stream)",
                        at,
                    ));
                }
            }
            Event::DocumentEnd => prefix.skip_to(mark.line()),
            Event::Nothing | Event::StreamStart => {}
            Event::Alias(_) => {
                return Err(err(
                    YamlErrorKind::UnsupportedFeature,
                    "aliases (`*name`) are not supported",
                    at,
                ));
            }
            Event::Scalar(text, style, anchor, tag) => {
                properties(anchor, tag.is_some(), at)?;
                builder.scalar(text, style == TScalarStyle::Plain, at)?;
            }
            Event::SequenceStart(anchor, tag) => {
                properties(anchor, tag.is_some(), at)?;
                builder.open(false, at)?;
            }
            Event::MappingStart(anchor, tag) => {
                let property = properties(anchor, tag.is_some(), at).err();
                builder.open(true, at)?;
                if let (Some(error), Some(Frame::Map { pending, .. })) =
                    (property, builder.stack.last_mut())
                {
                    *pending = Some(error);
                }
            }
            Event::SequenceEnd | Event::MappingEnd => builder.close()?,
        }
        for root in builder.roots.drain(..) {
            finished += 1;
            on_document(root)?;
        }
    }
    if finished == 0 && !config {
        return Err(err(
            YamlErrorKind::Syntax,
            "the input holds no YAML document; expected a policy document",
            START,
        ));
    }
    Ok(())
}

pub(crate) fn is_json(input: &str, max_depth: usize) -> bool {
    matches!(
        input
            .trim_start_matches([' ', '\t', '\n', '\r'])
            .as_bytes()
            .first(),
        Some(b'{' | b'[')
    ) && json_depth_within(input, max_depth)
        && serde_json::from_str::<serde::de::IgnoredAny>(input).is_ok()
}

fn json_depth_within(input: &str, max_depth: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for b in input.bytes() {
        if in_string {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max_depth {
                    return false;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

fn step_char(line: &mut usize, column: &mut usize, after_cr: &mut bool, c: char) {
    match c {
        '\n' if *after_cr => {}
        '\n' | '\r' => {
            *line += 1;
            *column = 1;
        }
        _ => *column += 1,
    }
    *after_cr = c == '\r';
}

mod json {
    use super::{Builder, Location, YamlError, internal, step_char};

    pub(super) fn read(input: &str, builder: &mut Builder<'_>) -> Result<(), YamlError> {
        let mut cur = Cursor {
            rest: input,
            line: 1,
            column: 1,
            after_cr: false,
        };
        loop {
            let ws = cur.rest.len() - cur.rest.trim_start_matches([' ', '\t', '\n', '\r']).len();
            cur.advance(ws);
            let at = Location {
                line: cur.line,
                column: cur.column,
            };
            let Some(c) = cur.rest.chars().next() else {
                return Ok(());
            };
            match c {
                '{' | '[' => {
                    cur.advance(1);
                    builder.open(c == '{', at)?;
                }
                '}' | ']' => {
                    cur.advance(1);
                    builder.close()?;
                }
                ',' | ':' => cur.advance(1),
                '"' => {
                    let len = string_len(cur.rest).ok_or_else(|| internal(at))?;
                    let literal = cur.rest.get(..len).ok_or_else(|| internal(at))?;
                    let text: String = serde_json::from_str(literal).map_err(|_| internal(at))?;
                    cur.advance(len);
                    builder.scalar(text, false, at)?;
                }
                _ => {
                    let len = cur
                        .rest
                        .find([',', ']', '}', ' ', '\t', '\n', '\r'])
                        .unwrap_or(cur.rest.len());
                    let text = cur.rest.get(..len).ok_or_else(|| internal(at))?.to_owned();
                    cur.advance(len);
                    builder.scalar(text, true, at)?;
                }
            }
        }
    }

    fn string_len(s: &str) -> Option<usize> {
        let bytes = s.as_bytes();
        let mut i = 1;
        while let Some(&b) = bytes.get(i) {
            match b {
                b'"' => return Some(i + 1),
                b'\\' => i += 2,
                _ => i += 1,
            }
        }
        None
    }

    struct Cursor<'a> {
        rest: &'a str,
        line: usize,
        column: usize,
        after_cr: bool,
    }

    impl Cursor<'_> {
        fn advance(&mut self, len: usize) {
            let (done, rest) = self.rest.split_at(len.min(self.rest.len()));
            for c in done.chars() {
                step_char(&mut self.line, &mut self.column, &mut self.after_cr, c);
            }
            self.rest = rest;
        }
    }
}

struct Budgeted<'a> {
    chars: core::str::Chars<'a>,
    budget: Rc<Cell<usize>>,
}

impl Iterator for Budgeted<'_> {
    type Item = char;
    fn next(&mut self) -> Option<char> {
        if self.chars.as_str().is_empty() {
            return None;
        }
        match self.budget.get() {
            0 => None,
            1 => {
                self.budget.set(0);
                None
            }
            n => {
                self.budget.set(n - 1);
                self.chars.next()
            }
        }
    }
}

fn location(mark: Marker) -> Location {
    Location {
        line: mark.line(),
        column: mark.col().saturating_add(1),
    }
}

fn scan_error(e: &ScanError) -> YamlError {
    let kind = if e.info() == "recursion limit exceeded" {
        YamlErrorKind::LimitExceeded
    } else {
        YamlErrorKind::Syntax
    };
    err(kind, e.info().to_owned(), location(*e.marker()))
}

fn properties(anchor: usize, tagged: bool, at: Location) -> Result<(), YamlError> {
    if anchor != 0 {
        return Err(err(
            YamlErrorKind::UnsupportedFeature,
            "anchors (`&name`) are not supported",
            at,
        ));
    }
    if tagged {
        return Err(err(
            YamlErrorKind::UnsupportedFeature,
            "tags (`!name`) are not supported; to make a scalar text, quote it instead",
            at,
        ));
    }
    Ok(())
}

const fn is_allowed(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\r' | '\u{20}'..='\u{7e}' | '\u{a0}'..='\u{2027}'
            | '\u{202a}'..='\u{d7ff}' | '\u{e000}'..='\u{fefe}' | '\u{ff00}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}'
    )
}

fn check_characters(input: &str) -> Result<(), YamlError> {
    match input.char_indices().find(|&(_, c)| !is_allowed(c)) {
        None => Ok(()),
        Some((index, c)) => Err(err(
            YamlErrorKind::Syntax,
            format!(
                "character U+{:04X} is not allowed unescaped; write it as an escape in a double-quoted string",
                u32::from(c)
            ),
            location_of(input, index),
        )),
    }
}

fn location_of(input: &str, offset: usize) -> Location {
    let (mut line, mut column, mut after_cr) = (1usize, 1usize, false);
    for c in input.get(..offset).unwrap_or("").chars() {
        step_char(&mut line, &mut column, &mut after_cr, c);
    }
    Location { line, column }
}

struct Prefix<'a> {
    lines: Lines<'a>,
    next_line: usize,
}

impl Prefix<'_> {
    fn skip_to(&mut self, line: usize) {
        while self.next_line < line && self.lines.next().is_some() {
            self.next_line += 1;
        }
    }

    fn check(&mut self, line: usize) -> Result<(), YamlError> {
        while self.next_line < line {
            let Some(text) = self.lines.next() else {
                break;
            };
            let number = self.next_line;
            self.next_line += 1;
            let Some(directive) = text.strip_prefix('%') else {
                continue;
            };
            let mut words = directive
                .split('#')
                .next()
                .unwrap_or("")
                .split_ascii_whitespace();
            let message = match (words.next(), words.next(), words.next()) {
                (Some("YAML"), Some("1.2"), None) => continue,
                (Some("TAG"), ..) => "tag directives (`%TAG`) are not supported".to_owned(),
                _ => format!(
                    "only the `%YAML 1.2` directive is supported; found `%{}`",
                    directive.trim_end()
                ),
            };
            return Err(err(
                YamlErrorKind::UnsupportedFeature,
                message,
                Location {
                    line: number,
                    column: 1,
                },
            ));
        }
        Ok(())
    }
}

struct Lines<'a>(&'a str);

impl<'a> Iterator for Lines<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<&'a str> {
        if self.0.is_empty() {
            return None;
        }
        let (line, rest) = match self.0.find(['\n', '\r']) {
            None => (self.0, ""),
            Some(i) => {
                let rest = self.0.get(i..).unwrap_or("");
                let skip = if rest.starts_with("\r\n") { 2 } else { 1 };
                (
                    self.0.get(..i).unwrap_or(""),
                    rest.get(skip..).unwrap_or(""),
                )
            }
        };
        self.0 = rest;
        Some(line)
    }
}

enum Frame {
    Seq {
        location: Location,
        items: Vec<Node>,
    },
    Map {
        location: Location,
        entries: Vec<Entry>,
        key: Option<(String, Location)>,
        index: HashMap<String, usize>,
        pending: Option<YamlError>,
    },
}

struct Builder<'l> {
    limits: &'l Limits,
    stack: Vec<Frame>,
    roots: Vec<Node>,
    nodes: usize,
    allow_ambiguous_scalars: bool,
}

impl Builder<'_> {
    fn count(&mut self, at: Location) -> Result<(), YamlError> {
        self.nodes += 1;
        if self.nodes > self.limits.max_nodes {
            return Err(err(
                YamlErrorKind::LimitExceeded,
                format!("the document has more than {} nodes", self.limits.max_nodes),
                at,
            ));
        }
        Ok(())
    }

    fn scalar(&mut self, text: String, plain: bool, at: Location) -> Result<(), YamlError> {
        self.count(at)?;
        if let Some(Frame::Map {
            location,
            entries,
            key,
            index,
            pending,
        }) = self.stack.last_mut()
            && key.is_none()
        {
            if entries.is_empty() && at < *location {
                *location = at;
            }
            if let Some(error) = pending.take() {
                return Err(error.relocate(*location));
            }
            check_key(&text, plain, at)?;
            match index.entry(text.clone()) {
                Slot::Occupied(first) => {
                    let first = entries.get(*first.get()).map_or(at, |e| e.key_location);
                    return Err(err(
                        YamlErrorKind::DuplicateKey,
                        format!("duplicate key `{text}`; it is first used at {first}"),
                        at,
                    ));
                }
                Slot::Vacant(slot) => {
                    slot.insert(entries.len());
                }
            }
            *key = Some((text, at));
            return Ok(());
        }
        let value = if plain {
            match resolve_plain(&text) {
                Ok(v) => v,
                Err(e)
                    if self.allow_ambiguous_scalars
                        && e.kind() == YamlErrorKind::AmbiguousScalar =>
                {
                    Value::Str(text)
                }
                Err(e) => return Err(e.at(at)),
            }
        } else {
            Value::Str(text)
        };
        self.attach(Node {
            value,
            location: at,
        })
    }

    fn open(&mut self, map: bool, at: Location) -> Result<(), YamlError> {
        self.count(at)?;
        if let Some(Frame::Map { key: None, .. }) = self.stack.last() {
            return Err(err(
                YamlErrorKind::Mismatch,
                "mapping keys must be text, not a sequence or a map",
                at,
            ));
        }
        if self.stack.len() >= self.limits.max_depth {
            return Err(err(
                YamlErrorKind::LimitExceeded,
                format!(
                    "the document is nested more than {} levels deep",
                    self.limits.max_depth
                ),
                at,
            ));
        }
        self.stack.push(if map {
            Frame::Map {
                location: at,
                entries: Vec::new(),
                key: None,
                index: HashMap::new(),
                pending: None,
            }
        } else {
            Frame::Seq {
                location: at,
                items: Vec::new(),
            }
        });
        Ok(())
    }

    fn close(&mut self) -> Result<(), YamlError> {
        let node = match self.stack.pop() {
            Some(Frame::Seq { location, items }) => Node {
                value: Value::Seq(items),
                location,
            },
            Some(Frame::Map {
                pending: Some(error),
                location,
                ..
            }) => return Err(error.relocate(location)),
            Some(Frame::Map {
                location,
                entries,
                index,
                key: None,
                ..
            }) => Node {
                value: Value::Map(Map { entries, index }),
                location,
            },
            Some(Frame::Map { location, .. }) => return Err(internal(location)),
            None => return Err(internal(START)),
        };
        self.attach(node)
    }

    fn attach(&mut self, node: Node) -> Result<(), YamlError> {
        match self.stack.last_mut() {
            None => self.roots.push(node),
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map { entries, key, .. }) => match key.take() {
                Some((key, key_location)) => entries.push(Entry {
                    key,
                    key_location,
                    value: node,
                }),
                None => return Err(internal(node.location)),
            },
        }
        Ok(())
    }
}

fn internal(at: Location) -> YamlError {
    err(
        YamlErrorKind::Syntax,
        "unexpected event sequence from the YAML parser",
        at,
    )
}

fn check_key(text: &str, plain: bool, at: Location) -> Result<(), YamlError> {
    if !plain {
        return Ok(());
    }
    if text == "<<" {
        return Err(err(
            YamlErrorKind::UnsupportedFeature,
            "merge keys (`<<`) are not supported",
            at,
        ));
    }
    match resolve_plain(text) {
        Ok(Value::Str(_)) => Ok(()),
        Ok(_) => Err(err(
            YamlErrorKind::Mismatch,
            format!("mapping keys must be text; quote `{text}` to use it as a key"),
            at,
        )),
        Err(e) => Err(e.at(at)),
    }
}

pub(crate) fn resolve_plain(text: &str) -> Result<Value, YamlError> {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Ok(Value::Null),
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        "y" | "Y" | "yes" | "Yes" | "YES" | "n" | "N" | "no" | "No" | "NO" | "on" | "On" | "ON"
        | "off" | "Off" | "OFF" => {
            return Err(YamlError::new(
                YamlErrorKind::AmbiguousScalar,
                format!(
                    "`{text}` is a boolean in YAML 1.1 but text in YAML 1.2; quote it (\"{text}\") for text, or write true or false"
                ),
            ));
        }
        _ => {}
    }
    if let Some(number) = json_number(text) {
        return Ok(number);
    }
    if is_number_like(text) {
        return Err(YamlError::new(
            YamlErrorKind::AmbiguousScalar,
            format!(
                "`{text}` is read as a number by some YAML readers and as text by others; quote it for text, or write a decimal number"
            ),
        ));
    }
    Ok(Value::Str(text.to_owned()))
}

fn json_number(text: &str) -> Option<Value> {
    let bytes = text.as_bytes();
    let mut i = usize::from(bytes.first() == Some(&b'-'));
    let digits = |i: &mut usize| {
        let start = *i;
        while bytes.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i - start
    };
    let int_start = i;
    let int_len = digits(&mut i);
    if int_len == 0 || (int_len > 1 && bytes.get(int_start) == Some(&b'0')) {
        return None;
    }
    let mut integer = true;
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if digits(&mut i) == 0 {
            return None;
        }
        integer = false;
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if digits(&mut i) == 0 {
            return None;
        }
        integer = false;
    }
    if i != bytes.len() {
        return None;
    }
    let out_of_range = || Value::OutOfRange(text.to_owned());
    Some(if text == "-0" {
        Value::Float(-0.0)
    } else if integer {
        if text.starts_with('-') {
            text.parse().map_or_else(|_| out_of_range(), Value::NegInt)
        } else {
            text.parse().map_or_else(|_| out_of_range(), Value::UInt)
        }
    } else {
        match text.parse::<f64>() {
            Ok(f) if f.is_finite() => Value::Float(f),
            _ => out_of_range(),
        }
    })
}

fn is_number_like(text: &str) -> bool {
    let rest = text.strip_prefix(['-', '+']).unwrap_or(text);
    if matches!(rest, ".inf" | ".Inf" | ".INF" | ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(digits) = rest
            .get(..2)
            .filter(|p| p.eq_ignore_ascii_case(prefix))
            .and_then(|_| rest.get(2..))
            && !digits.is_empty()
            && digits.chars().all(|c| c == '_' || c.is_digit(radix))
        {
            return true;
        }
    }
    is_sexagesimal(rest) || is_decimal_like(rest)
}

fn is_sexagesimal(s: &str) -> bool {
    let (whole, fraction) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    let mut parts = whole.split(':');
    let first = parts.next().unwrap_or("");
    let first_ok = first.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && first.bytes().all(|b| b.is_ascii_digit() || b == b'_');
    let mut count = 0usize;
    let rest_ok = parts.all(|part| {
        count += 1;
        match part.as_bytes() {
            [d] => d.is_ascii_digit(),
            [t, u] => (b'0'..=b'5').contains(t) && u.is_ascii_digit(),
            _ => false,
        }
    });
    if !(first_ok && rest_ok && count > 0) {
        return false;
    }
    match fraction {
        None => !first.starts_with('0'),
        Some(f) => f.bytes().all(|b| b.is_ascii_digit() || b == b'_'),
    }
}

fn is_decimal_like(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    let run = |i: &mut usize, under: bool| {
        let start = *i;
        while b
            .get(*i)
            .is_some_and(|c| c.is_ascii_digit() || (under && *c == b'_'))
        {
            *i += 1;
        }
        *i - start
    };
    let has_int = run(&mut i, true) > 0;
    if has_int && !b.first().is_some_and(u8::is_ascii_digit) {
        return false;
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if run(&mut i, true) == 0 && !has_int {
            return false;
        }
    } else if !has_int {
        return false;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if run(&mut i, false) == 0 {
            return false;
        }
    }
    i == b.len()
}
