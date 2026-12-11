//! The alert rule expression language (#201).
//!
//! An expression is a boolean test over one canonical event (JSON):
//!
//! ```text
//! expr      := or
//! or        := and ( OR and )*
//! and       := unary ( AND unary )*
//! unary     := NOT unary | primary
//! primary   := '(' expr ')' | TRUE | FALSE | function | predicate
//! function  := exists '(' field ')'
//!            | cidr_match '(' field ',' string ( ',' string )* ')'
//!            | matches '(' field ',' string ')'
//!            | contains | startswith | endswith '(' field ',' string ')'
//! predicate := field ( '=' | '==' | '!=' | '>' | '>=' | '<' | '<=' ) literal
//!            | field [ NOT ] IN ( '[' literals ']' | '(' literals ')' )
//!            | field ( CONTAINS | STARTSWITH | ENDSWITH ) string
//!            | field ( MATCHES | '~' ) string
//!            | field EXISTS
//!            | field CIDR_MATCH ( string | '[' strings ']' )
//! literal   := string | number | TRUE | FALSE | NULL
//! ```
//!
//! Keywords are case-insensitive. Strings are single- or double-quoted with
//! `\\`, `\"`, `\'`, `\n` and `\t` escapes. Fields are dotted paths into the
//! event (`host.id`, `file.hashes.sha256`); a flat key that contains dots
//! (`"host.id": ...`) is found as well. When a path crosses an array, the
//! test holds if it holds for any element.
//!
//! String comparisons (`=`, `!=`, `in`, `contains`, `startswith`,
//! `endswith`) ignore ASCII case; ordering (`<`, `>`, ...) is numeric when
//! both sides are numbers and lexical otherwise. `!=` is the negation of
//! `=`, so `field != "x"` holds when the field is missing.
//!
//! Untrusted expressions cannot exhaust the server: the input length, the
//! nesting depth, the node count, `in` list length and regex size are all
//! bounded, regexes compile to linear-time automata
//! ([`crate::mgmt::pql::compile_bounded_regex`]), and field resolution has a
//! visit budget.
//!
//! The engine provides a few virtual fields that are not in the event:
//! `time.hour` (0-23, UTC) and `time.weekday` (1 = Monday .. 7 = Sunday) of
//! the event timestamp, and `host.threat_score` / `host.threat_level` for
//! the event's host.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use regex_automata::meta::Regex;
use serde_json::Value;

/// Longest expression source, in bytes.
pub const MAX_INPUT_LEN: usize = 8 * 1024;
/// Deepest nesting of parentheses and `NOT`.
pub const MAX_DEPTH: usize = 32;
/// Most nodes (predicates and boolean operators) in one expression.
pub const MAX_NODES: usize = 256;
/// Longest regex pattern, in bytes.
pub const MAX_REGEX_LEN: usize = crate::mgmt::pql::MAX_REGEX_LEN;
/// Most values in one `in` list or `cidr_match`.
pub const MAX_LIST_LEN: usize = 256;
/// Most segments in one dotted field path.
pub const MAX_FIELD_SEGMENTS: usize = 16;
/// Longest field path, in bytes.
pub const MAX_FIELD_LEN: usize = 128;
/// Most JSON nodes visited while resolving one field.
const RESOLVE_BUDGET: usize = 4096;

/// Why an expression was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExprError {
    /// Byte offset in the source where the problem was found.
    pub offset: usize,
    /// What is wrong.
    pub message: String,
}

impl ExprError {
    fn new(offset: usize, message: impl Into<String>) -> Self {
        Self {
            offset,
            message: message.into(),
        }
    }
}

impl fmt::Display for ExprError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (at byte {})", self.message, self.offset)
    }
}

impl std::error::Error for ExprError {}

/// A literal value on the right-hand side of a predicate.
#[derive(Clone, Debug, PartialEq)]
pub enum Literal {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Number(f64),
    /// A string.
    Str(String),
}

/// A comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    /// `=`.
    Eq,
    /// `!=`.
    Ne,
    /// `>`.
    Gt,
    /// `>=`.
    Ge,
    /// `<`.
    Lt,
    /// `<=`.
    Le,
}

/// A string test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrOp {
    /// Substring.
    Contains,
    /// Prefix.
    StartsWith,
    /// Suffix.
    EndsWith,
}

/// A dotted field path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The path as written.
    pub name: String,
    segments: Vec<String>,
}

impl Field {
    /// Parses and checks a dotted path.
    ///
    /// # Errors
    ///
    /// Returns a message if the path is empty, too long or malformed.
    pub fn parse(name: &str) -> Result<Self, String> {
        if name.is_empty() || name.len() > MAX_FIELD_LEN {
            return Err(format!("field names are 1 to {MAX_FIELD_LEN} bytes"));
        }
        let segments: Vec<String> = name.split('.').map(str::to_owned).collect();
        if segments.len() > MAX_FIELD_SEGMENTS {
            return Err(format!(
                "field `{name}` has more than {MAX_FIELD_SEGMENTS} segments"
            ));
        }
        if segments.iter().any(|s| {
            s.is_empty()
                || !s
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '@')
        }) {
            return Err(format!("`{name}` is not a valid field path"));
        }
        Ok(Self {
            name: name.to_owned(),
            segments,
        })
    }
}

/// A compiled regex together with its source.
#[derive(Clone)]
pub struct Pattern {
    /// The pattern as written.
    pub source: String,
    regex: Arc<Regex>,
}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Pattern").field(&self.source).finish()
    }
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

/// A compiled expression tree.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// A constant.
    Const(bool),
    /// All of the children hold.
    And(Vec<Expr>),
    /// Any of the children holds.
    Or(Vec<Expr>),
    /// The child does not hold.
    Not(Box<Expr>),
    /// `field op literal`.
    Cmp {
        /// The field.
        field: Field,
        /// The operator.
        op: CmpOp,
        /// The value compared against.
        value: Literal,
    },
    /// `field in [...]`.
    In {
        /// The field.
        field: Field,
        /// The accepted values.
        values: Vec<Literal>,
    },
    /// `field contains|startswith|endswith "s"`.
    Str {
        /// The field.
        field: Field,
        /// The test.
        op: StrOp,
        /// The needle, lower-cased.
        needle: String,
    },
    /// `field matches "re"`.
    Matches {
        /// The field.
        field: Field,
        /// The pattern.
        pattern: Pattern,
    },
    /// `field exists`.
    Exists {
        /// The field.
        field: Field,
    },
    /// `cidr_match(field, "10.0.0.0/8", ...)`.
    Cidr {
        /// The field.
        field: Field,
        /// The networks, each checked to parse.
        cidrs: Vec<String>,
    },
}

/// Facts about the event that are not in its JSON.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct EvalContext {
    /// The event timestamp, seconds since the epoch.
    pub event_secs: Option<i64>,
    /// The host's current threat score.
    pub threat_score: Option<f64>,
    /// The host's current threat level name.
    pub threat_level: Option<&'static str>,
}

impl EvalContext {
    fn virtual_field(&self, name: &str) -> Option<Value> {
        match name {
            "time.hour" => self
                .event_secs
                .map(|s| Value::from(s.rem_euclid(86_400) / 3_600)),
            "time.weekday" => self
                .event_secs
                .map(|s| Value::from((s.div_euclid(86_400) + 3).rem_euclid(7) + 1)),
            "host.threat_score" => self.threat_score.map(Value::from),
            "host.threat_level" => self.threat_level.map(Value::from),
            _ => None,
        }
    }
}

impl Expr {
    /// Parses and compiles an expression.
    ///
    /// # Errors
    ///
    /// Returns [`ExprError`] for a syntax error, an invalid regex or CIDR,
    /// or any bound exceeded.
    pub fn parse(source: &str) -> Result<Self, ExprError> {
        if source.len() > MAX_INPUT_LEN {
            return Err(ExprError::new(
                MAX_INPUT_LEN,
                format!("expressions are at most {MAX_INPUT_LEN} bytes"),
            ));
        }
        let tokens = lex(source)?;
        let mut parser = Parser {
            tokens,
            pos: 0,
            depth: 0,
            nodes: 0,
            end: source.len(),
        };
        let expr = parser.expr()?;
        if let Some(t) = parser.peek() {
            return Err(ExprError::new(
                t.offset,
                "unexpected input after expression",
            ));
        }
        Ok(expr)
    }

    /// Evaluates the expression against one event.
    #[must_use]
    pub fn eval(&self, event: &Value, ctx: &EvalContext) -> bool {
        match self {
            Self::Const(b) => *b,
            Self::And(children) => children.iter().all(|c| c.eval(event, ctx)),
            Self::Or(children) => children.iter().any(|c| c.eval(event, ctx)),
            Self::Not(child) => !child.eval(event, ctx),
            Self::Cmp { field, op, value } => {
                with_values(event, ctx, field, |vals| eval_cmp(vals, *op, value))
            }
            Self::In { field, values } => with_values(event, ctx, field, |vals| {
                vals.iter()
                    .any(|v| values.iter().any(|lit| value_eq(v, lit)))
            }),
            Self::Str { field, op, needle } => with_values(event, ctx, field, |vals| {
                vals.iter().any(|v| {
                    scalar_string(v).is_some_and(|s| {
                        let s = s.to_ascii_lowercase();
                        match op {
                            StrOp::Contains => s.contains(needle.as_str()),
                            StrOp::StartsWith => s.starts_with(needle.as_str()),
                            StrOp::EndsWith => s.ends_with(needle.as_str()),
                        }
                    })
                })
            }),
            Self::Matches { field, pattern } => with_values(event, ctx, field, |vals| {
                vals.iter()
                    .any(|v| scalar_string(v).is_some_and(|s| pattern.regex.is_match(s.as_str())))
            }),
            Self::Exists { field } => {
                with_values(event, ctx, field, |vals| vals.iter().any(|v| !v.is_null()))
            }
            Self::Cidr { field, cidrs } => with_values(event, ctx, field, |vals| {
                vals.iter().any(|v| {
                    v.as_str()
                        .and_then(|s| s.trim().parse::<IpAddr>().ok())
                        .is_some_and(|ip| {
                            cidrs
                                .iter()
                                .any(|c| crate::mgmt::tenants::ip_in_cidr(ip, c))
                        })
                })
            }),
        }
    }
}

/// Resolves `path` in `event` (honouring flat dotted keys and arrays) and
/// returns every leaf value found.
#[must_use]
pub fn resolve<'a>(event: &'a Value, path: &Field) -> Vec<&'a Value> {
    let segments: Vec<&str> = path.segments.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    let mut budget = RESOLVE_BUDGET;
    collect(event, &segments, &mut out, &mut budget);
    out
}

/// The first scalar value of `path`, rendered as a string.
#[must_use]
pub fn first_string(event: &Value, path: &Field) -> Option<String> {
    resolve(event, path)
        .into_iter()
        .find_map(scalar_string)
        .filter(|s| !s.is_empty())
}

fn collect<'a>(value: &'a Value, segments: &[&str], out: &mut Vec<&'a Value>, budget: &mut usize) {
    if *budget == 0 {
        return;
    }
    *budget -= 1;
    let Some((_, _)) = segments.split_first() else {
        match value {
            Value::Array(items) => {
                for item in items {
                    collect(item, segments, out, budget);
                }
            }
            other => out.push(other),
        }
        return;
    };
    match value {
        Value::Object(map) => {
            for take in (1..=segments.len()).rev() {
                let (head, rest) = segments.split_at(take);
                let key = head.join(".");
                if let Some(child) = map.get(&key) {
                    collect(child, rest, out, budget);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect(item, segments, out, budget);
            }
        }
        _ => {}
    }
}

fn with_values(
    event: &Value,
    ctx: &EvalContext,
    field: &Field,
    test: impl FnOnce(&[&Value]) -> bool,
) -> bool {
    if let Some(v) = ctx.virtual_field(&field.name) {
        return test(&[&v]);
    }
    let values = resolve(event, field);
    test(&values)
}

fn scalar_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn eval_cmp(values: &[&Value], op: CmpOp, lit: &Literal) -> bool {
    match op {
        CmpOp::Eq => {
            if *lit == Literal::Null {
                values.iter().all(|v| v.is_null())
            } else {
                values.iter().any(|v| value_eq(v, lit))
            }
        }
        CmpOp::Ne => !eval_cmp(values, CmpOp::Eq, lit),
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => values.iter().any(|v| {
            value_cmp(v, lit).is_some_and(|ord| match op {
                CmpOp::Gt => ord == Ordering::Greater,
                CmpOp::Ge => ord != Ordering::Less,
                CmpOp::Lt => ord == Ordering::Less,
                _ => ord != Ordering::Greater,
            })
        }),
    }
}

fn as_number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn value_eq(v: &Value, lit: &Literal) -> bool {
    match lit {
        Literal::Null => v.is_null(),
        Literal::Bool(b) => match v {
            Value::Bool(x) => x == b,
            Value::String(s) => s.eq_ignore_ascii_case(if *b { "true" } else { "false" }),
            _ => false,
        },
        Literal::Number(n) => {
            as_number(v).is_some_and(|x| x.partial_cmp(n) == Some(Ordering::Equal))
        }
        Literal::Str(s) => match v {
            Value::String(x) => x.eq_ignore_ascii_case(s),
            Value::Number(_) => {
                as_number(v).is_some_and(|x| s.trim().parse::<f64>().ok() == Some(x))
            }
            Value::Bool(x) => s.eq_ignore_ascii_case(if *x { "true" } else { "false" }),
            _ => false,
        },
    }
}

fn value_cmp(v: &Value, lit: &Literal) -> Option<Ordering> {
    match lit {
        Literal::Number(n) => as_number(v)?.partial_cmp(n),
        Literal::Str(s) => {
            if let (Some(a), Ok(b)) = (as_number(v), s.trim().parse::<f64>()) {
                return a.partial_cmp(&b);
            }
            v.as_str().map(|x| x.cmp(s.as_str()))
        }
        Literal::Bool(_) | Literal::Null => None,
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Op(CmpOp),
    Tilde,
    Str(String),
    Num(f64),
    Word(String),
}

#[derive(Clone, Debug)]
struct Token {
    tok: Tok,
    offset: usize,
}

fn lex(src: &str) -> Result<Vec<Token>, ExprError> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let start = i;
        let simple = match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
                continue;
            }
            b'(' => Some((Tok::LParen, 1)),
            b')' => Some((Tok::RParen, 1)),
            b'[' => Some((Tok::LBracket, 1)),
            b']' => Some((Tok::RBracket, 1)),
            b',' => Some((Tok::Comma, 1)),
            b'~' => Some((Tok::Tilde, 1)),
            b'=' => Some(if bytes.get(i + 1) == Some(&b'=') {
                (Tok::Op(CmpOp::Eq), 2)
            } else {
                (Tok::Op(CmpOp::Eq), 1)
            }),
            b'!' if bytes.get(i + 1) == Some(&b'=') => Some((Tok::Op(CmpOp::Ne), 2)),
            b'>' => Some(if bytes.get(i + 1) == Some(&b'=') {
                (Tok::Op(CmpOp::Ge), 2)
            } else {
                (Tok::Op(CmpOp::Gt), 1)
            }),
            b'<' => Some(match bytes.get(i + 1) {
                Some(b'=') => (Tok::Op(CmpOp::Le), 2),
                Some(b'>') => (Tok::Op(CmpOp::Ne), 2),
                _ => (Tok::Op(CmpOp::Lt), 1),
            }),
            _ => None,
        };
        if let Some((tok, len)) = simple {
            out.push(Token { tok, offset: start });
            i += len;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let (s, next) = lex_string(src, i, b)?;
            out.push(Token {
                tok: Tok::Str(s),
                offset: start,
            });
            i = next;
            continue;
        }
        if b.is_ascii_digit() || (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            i += 1;
            while bytes
                .get(i)
                .is_some_and(|c| c.is_ascii_digit() || *c == b'.')
            {
                i += 1;
            }
            let text = src.get(start..i).unwrap_or_default();
            let n: f64 = text
                .parse()
                .map_err(|_| ExprError::new(start, format!("`{text}` is not a number")))?;
            if !n.is_finite() {
                return Err(ExprError::new(start, "numbers must be finite"));
            }
            out.push(Token {
                tok: Tok::Num(n),
                offset: start,
            });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'@' {
            i += 1;
            while bytes
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'@'))
            {
                i += 1;
            }
            out.push(Token {
                tok: Tok::Word(src.get(start..i).unwrap_or_default().to_owned()),
                offset: start,
            });
            continue;
        }
        let ch = src.get(i..).and_then(|s| s.chars().next()).unwrap_or('?');
        return Err(ExprError::new(i, format!("unexpected character `{ch}`")));
    }
    Ok(out)
}

fn lex_string(src: &str, start: usize, quote: u8) -> Result<(String, usize), ExprError> {
    let mut out = String::new();
    let rest = src.get(start + 1..).unwrap_or_default();
    let mut chars = rest.char_indices();
    while let Some((off, c)) = chars.next() {
        if c == char::from(quote) {
            return Ok((out, start + 1 + off + 1));
        }
        if c == '\\' {
            let Some((_, e)) = chars.next() else {
                break;
            };
            match e {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '\\' | '"' | '\'' => out.push(e),
                other => {
                    // Unknown escapes are kept verbatim so regexes such as
                    // `\d` survive.
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(c);
        }
    }
    Err(ExprError::new(start, "unterminated string"))
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    nodes: usize,
    end: usize,
}

fn kw(word: &str, expected: &str) -> bool {
    word.eq_ignore_ascii_case(expected)
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn offset(&self) -> usize {
        self.peek().map_or(self.end, |t| t.offset)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn peek_word(&self, expected: &str) -> bool {
        matches!(self.peek(), Some(Token { tok: Tok::Word(w), .. }) if kw(w, expected))
    }

    fn expect(&mut self, tok: &Tok, what: &str) -> Result<(), ExprError> {
        let offset = self.offset();
        match self.next() {
            Some(t) if t.tok == *tok => Ok(()),
            _ => Err(ExprError::new(offset, format!("expected {what}"))),
        }
    }

    fn node(&mut self) -> Result<(), ExprError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(ExprError::new(
                self.offset(),
                format!("expressions have at most {MAX_NODES} nodes"),
            ));
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<(), ExprError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(ExprError::new(
                self.offset(),
                format!("expressions nest at most {MAX_DEPTH} deep"),
            ));
        }
        Ok(())
    }

    fn expr(&mut self) -> Result<Expr, ExprError> {
        let mut parts = vec![self.and()?];
        while self.peek_word("or") {
            self.pos += 1;
            self.node()?;
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 {
            parts.pop().unwrap_or(Expr::Const(false))
        } else {
            Expr::Or(parts)
        })
    }

    fn and(&mut self) -> Result<Expr, ExprError> {
        let mut parts = vec![self.unary()?];
        while self.peek_word("and") {
            self.pos += 1;
            self.node()?;
            parts.push(self.unary()?);
        }
        Ok(if parts.len() == 1 {
            parts.pop().unwrap_or(Expr::Const(false))
        } else {
            Expr::And(parts)
        })
    }

    fn unary(&mut self) -> Result<Expr, ExprError> {
        if self.peek_word("not") {
            self.pos += 1;
            self.node()?;
            self.enter()?;
            let inner = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, ExprError> {
        let offset = self.offset();
        let Some(token) = self.next() else {
            return Err(ExprError::new(offset, "expected an expression"));
        };
        match token.tok {
            Tok::LParen => {
                self.enter()?;
                let inner = self.expr()?;
                self.expect(&Tok::RParen, "`)`")?;
                self.depth -= 1;
                Ok(inner)
            }
            Tok::Word(word) => {
                self.node()?;
                let is_call = matches!(
                    self.peek(),
                    Some(Token {
                        tok: Tok::LParen,
                        ..
                    })
                );
                if is_call {
                    return self.function(&word, token.offset);
                }
                if kw(&word, "true") || kw(&word, "false") {
                    return Ok(Expr::Const(kw(&word, "true")));
                }
                let field = Field::parse(&word).map_err(|m| ExprError::new(token.offset, m))?;
                self.predicate(field)
            }
            _ => Err(ExprError::new(token.offset, "expected a field or `(`")),
        }
    }

    fn field_arg(&mut self) -> Result<Field, ExprError> {
        let offset = self.offset();
        match self.next() {
            Some(Token {
                tok: Tok::Word(w), ..
            }) => Field::parse(&w).map_err(|m| ExprError::new(offset, m)),
            _ => Err(ExprError::new(offset, "expected a field name")),
        }
    }

    fn string_arg(&mut self) -> Result<String, ExprError> {
        let offset = self.offset();
        match self.next() {
            Some(Token {
                tok: Tok::Str(s), ..
            }) => Ok(s),
            _ => Err(ExprError::new(offset, "expected a quoted string")),
        }
    }

    fn function(&mut self, name: &str, offset: usize) -> Result<Expr, ExprError> {
        self.expect(&Tok::LParen, "`(`")?;
        let lower = name.to_ascii_lowercase();
        let expr = match lower.as_str() {
            "exists" => Expr::Exists {
                field: self.field_arg()?,
            },
            "cidr_match" => {
                let field = self.field_arg()?;
                let mut cidrs = Vec::new();
                while matches!(
                    self.peek(),
                    Some(Token {
                        tok: Tok::Comma,
                        ..
                    })
                ) {
                    self.pos += 1;
                    let at = self.offset();
                    cidrs.push(check_cidr(self.string_arg()?, at)?);
                    if cidrs.len() > MAX_LIST_LEN {
                        return Err(ExprError::new(at, "too many networks"));
                    }
                }
                if cidrs.is_empty() {
                    return Err(ExprError::new(offset, "cidr_match needs a network"));
                }
                Expr::Cidr { field, cidrs }
            }
            "matches" | "contains" | "startswith" | "endswith" => {
                let field = self.field_arg()?;
                self.expect(&Tok::Comma, "`,`")?;
                let at = self.offset();
                let arg = self.string_arg()?;
                match lower.as_str() {
                    "matches" => Expr::Matches {
                        field,
                        pattern: compile_pattern(arg, at)?,
                    },
                    "contains" => str_expr(field, StrOp::Contains, &arg),
                    "startswith" => str_expr(field, StrOp::StartsWith, &arg),
                    _ => str_expr(field, StrOp::EndsWith, &arg),
                }
            }
            _ => {
                return Err(ExprError::new(offset, format!("unknown function `{name}`")));
            }
        };
        self.expect(&Tok::RParen, "`)`")?;
        Ok(expr)
    }

    fn literal(&mut self) -> Result<Literal, ExprError> {
        let offset = self.offset();
        match self.next().map(|t| t.tok) {
            Some(Tok::Str(s)) => Ok(Literal::Str(s)),
            Some(Tok::Num(n)) => Ok(Literal::Number(n)),
            Some(Tok::Word(w)) if kw(&w, "true") => Ok(Literal::Bool(true)),
            Some(Tok::Word(w)) if kw(&w, "false") => Ok(Literal::Bool(false)),
            Some(Tok::Word(w)) if kw(&w, "null") => Ok(Literal::Null),
            _ => Err(ExprError::new(offset, "expected a literal value")),
        }
    }

    fn list<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, ExprError>,
    ) -> Result<Vec<T>, ExprError> {
        let offset = self.offset();
        let close = match self.next().map(|t| t.tok) {
            Some(Tok::LBracket) => Tok::RBracket,
            Some(Tok::LParen) => Tok::RParen,
            _ => return Err(ExprError::new(offset, "expected `[` or `(`")),
        };
        let mut out = Vec::new();
        loop {
            out.push(item(self)?);
            if out.len() > MAX_LIST_LEN {
                return Err(ExprError::new(
                    self.offset(),
                    format!("lists have at most {MAX_LIST_LEN} values"),
                ));
            }
            let at = self.offset();
            match self.next().map(|t| t.tok) {
                Some(Tok::Comma) => {}
                Some(t) if t == close => return Ok(out),
                _ => return Err(ExprError::new(at, "expected `,` or the end of the list")),
            }
        }
    }

    fn predicate(&mut self, field: Field) -> Result<Expr, ExprError> {
        let offset = self.offset();
        let Some(token) = self.next() else {
            return Err(ExprError::new(offset, "expected an operator"));
        };
        match token.tok {
            Tok::Op(op) => Ok(Expr::Cmp {
                field,
                op,
                value: self.literal()?,
            }),
            Tok::Tilde => {
                let at = self.offset();
                let p = self.string_arg()?;
                Ok(Expr::Matches {
                    field,
                    pattern: compile_pattern(p, at)?,
                })
            }
            Tok::Word(w) => {
                let lower = w.to_ascii_lowercase();
                match lower.as_str() {
                    "in" => Ok(Expr::In {
                        field,
                        values: self.list(Self::literal)?,
                    }),
                    "not" => {
                        if !self.peek_word("in") {
                            return Err(ExprError::new(self.offset(), "expected `in` after `not`"));
                        }
                        self.pos += 1;
                        Ok(Expr::Not(Box::new(Expr::In {
                            field,
                            values: self.list(Self::literal)?,
                        })))
                    }
                    "contains" => Ok(str_expr(field, StrOp::Contains, &self.string_arg()?)),
                    "startswith" => Ok(str_expr(field, StrOp::StartsWith, &self.string_arg()?)),
                    "endswith" => Ok(str_expr(field, StrOp::EndsWith, &self.string_arg()?)),
                    "matches" => {
                        let at = self.offset();
                        let p = self.string_arg()?;
                        Ok(Expr::Matches {
                            field,
                            pattern: compile_pattern(p, at)?,
                        })
                    }
                    "exists" => Ok(Expr::Exists { field }),
                    "cidr_match" => {
                        let at = self.offset();
                        let cidrs = if matches!(
                            self.peek(),
                            Some(Token {
                                tok: Tok::Str(_),
                                ..
                            })
                        ) {
                            vec![self.string_arg()?]
                        } else {
                            self.list(Self::string_arg)?
                        };
                        let cidrs = cidrs
                            .into_iter()
                            .map(|c| check_cidr(c, at))
                            .collect::<Result<Vec<_>, _>>()?;
                        Ok(Expr::Cidr { field, cidrs })
                    }
                    _ => Err(ExprError::new(
                        token.offset,
                        format!("unknown operator `{w}`"),
                    )),
                }
            }
            _ => Err(ExprError::new(token.offset, "expected an operator")),
        }
    }
}

fn str_expr(field: Field, op: StrOp, needle: &str) -> Expr {
    Expr::Str {
        field,
        op,
        needle: needle.to_ascii_lowercase(),
    }
}

fn compile_pattern(source: String, offset: usize) -> Result<Pattern, ExprError> {
    if source.len() > MAX_REGEX_LEN {
        return Err(ExprError::new(
            offset,
            format!("regexes are at most {MAX_REGEX_LEN} bytes"),
        ));
    }
    let regex = crate::mgmt::pql::compile_bounded_regex(&source)
        .map_err(|e| ExprError::new(offset, format!("{e:?}")))?;
    Ok(Pattern {
        source,
        regex: Arc::new(regex),
    })
}

fn check_cidr(cidr: String, offset: usize) -> Result<String, ExprError> {
    let trimmed = cidr.trim();
    let ok = trimmed.parse::<IpAddr>().is_ok()
        || trimmed.split_once('/').is_some_and(|(net, prefix)| {
            match (net.parse::<IpAddr>(), prefix.parse::<u32>()) {
                (Ok(IpAddr::V4(_)), Ok(p)) => p <= 32,
                (Ok(IpAddr::V6(_)), Ok(p)) => p <= 128,
                _ => false,
            }
        });
    if ok {
        Ok(trimmed.to_owned())
    } else {
        Err(ExprError::new(
            offset,
            format!("`{cidr}` is not an IP network"),
        ))
    }
}
