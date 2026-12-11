//! A small, bounded JSONPath subset for reading ITSM responses (#203).
//!
//! Supported syntax:
//!
//! - `$` is the root and must come first.
//! - `.name` selects an object member. Names are ASCII letters, digits,
//!   `_` and `-`.
//! - `['name']` or `["name"]` selects any member name, with `\\` and an
//!   escaped quote allowed inside.
//! - `[n]` selects array element `n` (zero-based); `[-n]` counts from the
//!   end.
//!
//! Wildcards, filters, slices and recursive descent are deliberately not
//! supported: every path selects at most one value, so a connector
//! definition cannot make the server walk a large response. A path is at
//! most [`MAX_PATH_BYTES`] long with at most [`MAX_SEGMENTS`] steps.

#![forbid(unsafe_code)]

use serde_json::Value;

/// The longest path source, in bytes.
pub const MAX_PATH_BYTES: usize = 256;
/// The most steps in one path.
pub const MAX_SEGMENTS: usize = 32;

/// One step of a path.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Member(String),
    Index(i64),
}

/// A compiled path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonPath {
    source: String,
    steps: Vec<Step>,
}

/// Why a path did not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonPathError {
    /// The byte offset of the problem.
    pub at: usize,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for JsonPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JSONPath at byte {}: {}", self.at, self.message)
    }
}

impl std::error::Error for JsonPathError {}

fn err(at: usize, message: impl Into<String>) -> JsonPathError {
    JsonPathError {
        at,
        message: message.into(),
    }
}

impl JsonPath {
    /// Compiles `source`.
    ///
    /// # Errors
    ///
    /// [`JsonPathError`] for anything outside the supported subset or the
    /// size limits.
    pub fn parse(source: &str) -> Result<Self, JsonPathError> {
        if source.len() > MAX_PATH_BYTES {
            return Err(err(MAX_PATH_BYTES, "path is too long"));
        }
        let bytes = source.as_bytes();
        if bytes.first() != Some(&b'$') {
            return Err(err(0, "a path must start with `$`"));
        }
        let mut steps = Vec::new();
        let mut i = 1;
        while i < bytes.len() {
            if steps.len() >= MAX_SEGMENTS {
                return Err(err(i, format!("at most {MAX_SEGMENTS} steps")));
            }
            match bytes[i] {
                b'.' => {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric()
                            || bytes[end] == b'_'
                            || bytes[end] == b'-')
                    {
                        end += 1;
                    }
                    if end == start {
                        return Err(err(start, "expected a member name after `.`"));
                    }
                    steps.push(Step::Member(source[start..end].to_owned()));
                    i = end;
                }
                b'[' => {
                    let (step, next) = parse_bracket(source, i)?;
                    steps.push(step);
                    i = next;
                }
                other => {
                    return Err(err(
                        i,
                        format!("unexpected `{}`; expected `.` or `[`", char::from(other)),
                    ));
                }
            }
        }
        Ok(Self {
            source: source.to_owned(),
            steps,
        })
    }

    /// The source text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// The selected value, if every step matches.
    #[must_use]
    pub fn select<'a>(&self, root: &'a Value) -> Option<&'a Value> {
        let mut cur = root;
        for step in &self.steps {
            cur = match (step, cur) {
                (Step::Member(name), Value::Object(map)) => map.get(name)?,
                (Step::Index(n), Value::Array(items)) => {
                    let idx = if *n < 0 {
                        let back = usize::try_from(n.unsigned_abs()).ok()?;
                        items.len().checked_sub(back)?
                    } else {
                        usize::try_from(*n).ok()?
                    };
                    items.get(idx)?
                }
                _ => return None,
            };
        }
        Some(cur)
    }

    /// The selected value as text: strings as they are, numbers and
    /// booleans in their JSON form. `null`, objects, arrays and blank
    /// strings give `None`.
    #[must_use]
    pub fn select_text(&self, root: &Value) -> Option<String> {
        match self.select(root)? {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }
}

fn parse_bracket(source: &str, open: usize) -> Result<(Step, usize), JsonPathError> {
    let bytes = source.as_bytes();
    let i = open + 1;
    match bytes.get(i) {
        Some(&q @ (b'\'' | b'"')) => {
            let mut name = String::new();
            let mut j = i + 1;
            loop {
                let Some(&b) = bytes.get(j) else {
                    return Err(err(j, "unterminated quoted name"));
                };
                if b == q {
                    break;
                }
                if b == b'\\' {
                    match bytes.get(j + 1) {
                        Some(&e @ (b'\\' | b'\'' | b'"')) => {
                            name.push(char::from(e));
                            j += 2;
                            continue;
                        }
                        _ => return Err(err(j, "only `\\\\` and quote escapes are allowed")),
                    }
                }
                // Copy one whole UTF-8 character.
                let ch = source[j..]
                    .chars()
                    .next()
                    .ok_or_else(|| err(j, "invalid character"))?;
                if ch.is_control() {
                    return Err(err(j, "control characters are not allowed in names"));
                }
                name.push(ch);
                j += ch.len_utf8();
            }
            if bytes.get(j + 1) != Some(&b']') {
                return Err(err(j + 1, "expected `]` after the quoted name"));
            }
            Ok((Step::Member(name), j + 2))
        }
        Some(_) => {
            let close = source[i..]
                .find(']')
                .map(|p| p + i)
                .ok_or_else(|| err(i, "unterminated `[`"))?;
            let raw = &source[i..close];
            let digits = raw.strip_prefix('-').unwrap_or(raw);
            if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(err(
                    i,
                    format!("`[{raw}]` is not an index; wildcards and filters are not supported"),
                ));
            }
            let n: i64 = raw.parse().map_err(|_| err(i, "index out of range"))?;
            Ok((Step::Index(n), close + 1))
        }
        None => Err(err(i, "unterminated `[`")),
    }
}

impl serde::Serialize for JsonPath {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.source)
    }
}

impl<'de> serde::Deserialize<'de> for JsonPath {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for JsonPath {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "JsonPath".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}
