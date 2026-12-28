//! Palisade Query Language (PQL): hand-written Pratt parser, type & permission
//! checker, in-memory evaluator + stats aggregator, and injection-proof
//! parameterised SQL compiler (#132, #185, #202).
//!
//! Grammar:
//! - Precedence: `NOT` > `AND` > `OR`, parentheses `(...)`
//! - Operators: `=`, `!=`, `<`, `<=`, `>`, `>=`, `~` / `MATCHES` (linear-time
//!   `regex-automata`), `CONTAINS`, `STARTSWITH`, `ENDSWITH`, `LIKE`, `IN [...]`
//!   / `IN (...)`, `BETWEEN a AND b`, `EXISTS`
//! - Relative times: `-7d`, `-24h`, `-30m`, `-3w`, `now-7d`, `now()`
//! - Pipes: `| stats count by <field>`, `| top <n> <field>`, `| sort [-]<field>`,
//!   `| limit <n>`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use regex_automata::meta::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::rbac::PermSet;

/// Maximum PQL query input length in bytes (16 KiB).
pub const MAX_QUERY_BYTES: usize = 16 * 1024;
/// Maximum number of lexer tokens allowed in one PQL query.
pub const MAX_TOKENS: usize = 2048;
/// Maximum number of atomic predicates allowed in one PQL query.
pub const MAX_PREDICATES: usize = 50;
/// Maximum number of values allowed in a single `IN [...]` list.
pub const MAX_IN_VALUES: usize = 100;
/// Maximum number of pipe stages allowed in one PQL query.
pub const MAX_PIPE_STAGES: usize = 10;
/// Maximum total SQL bind parameters emitted by [`compile_sql`].
pub const MAX_SQL_PARAMS: usize = 500;
/// Maximum expression nesting depth.
pub const MAX_DEPTH: usize = 10;
/// Maximum regex pattern length for `~` / `MATCHES`.
pub const MAX_REGEX_LEN: usize = 256;
/// Default mandatory lookback window for `event` queries (7 days).
pub const DEFAULT_EVENT_LOOKBACK_SECS: i64 = 7 * 86_400;
/// Maximum allowed lookback window for `event` queries (90 days).
pub const MAX_EVENT_LOOKBACK_SECS: i64 = 90 * 86_400;

/// Supported queryable PQL domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PqlDomain {
    /// Admin audit log (`admin_audit`).
    Audit,
    /// Execution and agent events (`exec_event`).
    Event,
    /// Managed endpoints (`computer`).
    Computer,
    /// Observed files (`file`).
    File,
    /// Policy rules (`rule`).
    Rule,
}

impl PqlDomain {
    /// Parses a domain name from string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "audit" => Some(Self::Audit),
            "event" | "events" => Some(Self::Event),
            "computer" | "computers" => Some(Self::Computer),
            "file" | "files" => Some(Self::File),
            "rule" | "rules" => Some(Self::Rule),
            _ => None,
        }
    }

    /// Static field registry for this domain.
    #[must_use]
    pub const fn fields(self) -> &'static [FieldSpec] {
        match self {
            Self::Audit => AUDIT_FIELDS,
            Self::Event => EVENT_FIELDS,
            Self::Computer => COMPUTER_FIELDS,
            Self::File => FILE_FIELDS,
            Self::Rule => RULE_FIELDS,
        }
    }

    /// Looks up an allowlisted field specification.
    #[must_use]
    pub fn lookup_field(self, name: &str) -> Option<&'static FieldSpec> {
        let lower = name.to_ascii_lowercase();
        self.fields().iter().find(|f| f.name == lower)
    }
}

/// Logical type of a PQL field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    /// UTF-8 string or enum label.
    String,
    /// 64-bit signed integer.
    Int,
    /// Boolean flag.
    Bool,
    /// UTC timestamp (RFC 3339 or relative time).
    Timestamp,
}

/// Static column allowlist entry for one domain field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    /// Canonical PQL field name.
    pub name: &'static str,
    /// Static SQL column identifier (never user-supplied).
    pub sql_column: &'static str,
    /// Field data type.
    pub field_type: FieldType,
    /// Permission required to filter or group on this field, if sensitive.
    pub required_permission: Option<&'static str>,
}

const AUDIT_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "time",
        sql_column: "occurred_at",
        field_type: FieldType::Timestamp,
        required_permission: None,
    },
    FieldSpec {
        name: "occurred_at",
        sql_column: "occurred_at",
        field_type: FieldType::Timestamp,
        required_permission: None,
    },
    FieldSpec {
        name: "seq",
        sql_column: "seq",
        field_type: FieldType::Int,
        required_permission: None,
    },
    FieldSpec {
        name: "actor",
        sql_column: "actor_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "actor_id",
        sql_column: "actor_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "actor_kind",
        sql_column: "actor_kind",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "channel",
        sql_column: "channel",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "action",
        sql_column: "action",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "category",
        sql_column: "category",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "outcome",
        sql_column: "outcome",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "severity",
        sql_column: "severity",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "target_type",
        sql_column: "target_type",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "target_id",
        sql_column: "target_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "ip",
        sql_column: "source_ip",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "reason",
        sql_column: "reason",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "ticket",
        sql_column: "ticket_ref",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "tenant",
        sql_column: "tenant_id",
        field_type: FieldType::String,
        required_permission: None,
    },
];

const EVENT_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "time",
        sql_column: "occurred_at",
        field_type: FieldType::Timestamp,
        required_permission: None,
    },
    FieldSpec {
        name: "occurred_at",
        sql_column: "occurred_at",
        field_type: FieldType::Timestamp,
        required_permission: None,
    },
    FieldSpec {
        name: "computer",
        sql_column: "computer_name",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "computer_group",
        sql_column: "computer_group",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "tenant",
        sql_column: "tenant_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "user",
        sql_column: "user_name",
        field_type: FieldType::String,
        required_permission: Some("event.view_user_identity"),
    },
    FieldSpec {
        name: "user_name",
        sql_column: "user_name",
        field_type: FieldType::String,
        required_permission: Some("event.view_user_identity"),
    },
    FieldSpec {
        name: "user_sid",
        sql_column: "user_sid",
        field_type: FieldType::String,
        required_permission: Some("event.view_user_identity"),
    },
    FieldSpec {
        name: "decision",
        sql_column: "decision",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "outcome",
        sql_column: "decision",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "mode",
        sql_column: "mode",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "event_type",
        sql_column: "event_type",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "file.path",
        sql_column: "file_path",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "file.name",
        sql_column: "file_name",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "file.sha256",
        sql_column: "file_sha256",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "file.publisher",
        sql_column: "file_publisher",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "file.signed",
        sql_column: "file_signed",
        field_type: FieldType::Bool,
        required_permission: None,
    },
    FieldSpec {
        name: "file.size",
        sql_column: "file_size",
        field_type: FieldType::Int,
        required_permission: None,
    },
    FieldSpec {
        name: "parent.path",
        sql_column: "parent_path",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "command_line",
        sql_column: "command_line",
        field_type: FieldType::String,
        required_permission: Some("event.view_command_line"),
    },
    FieldSpec {
        name: "rule.id",
        sql_column: "rule_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "policy.id",
        sql_column: "policy_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "policy.revision",
        sql_column: "policy_revision",
        field_type: FieldType::Int,
        required_permission: None,
    },
    FieldSpec {
        name: "elevated",
        sql_column: "elevated",
        field_type: FieldType::Bool,
        required_permission: None,
    },
];

const COMPUTER_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "name",
        sql_column: "hostname",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "computer.name",
        sql_column: "hostname",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "fqdn",
        sql_column: "fqdn",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "domain",
        sql_column: "domain",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "computer.domain",
        sql_column: "domain",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "ou",
        sql_column: "ou",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "computer.ou",
        sql_column: "ou",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "group",
        sql_column: "group_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "tenant",
        sql_column: "tenant_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "os.build",
        sql_column: "os_build",
        field_type: FieldType::Int,
        required_permission: None,
    },
    FieldSpec {
        name: "os.edition",
        sql_column: "os_edition",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "arch",
        sql_column: "arch",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "machine_type",
        sql_column: "machine_type",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "computer.machine_type",
        sql_column: "machine_type",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "agent.version",
        sql_column: "agent_version",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "mode",
        sql_column: "mode",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "last_checkin",
        sql_column: "last_checkin_at",
        field_type: FieldType::Timestamp,
        required_permission: None,
    },
    FieldSpec {
        name: "ip",
        sql_column: "ip_address",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "computer.ip",
        sql_column: "ip_address",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "computer.tag",
        sql_column: "tags",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "tags",
        sql_column: "tags",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "stale_state",
        sql_column: "stale_state",
        field_type: FieldType::String,
        required_permission: None,
    },
];

const FILE_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sha256",
        sql_column: "sha256",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "name",
        sql_column: "name",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "publisher",
        sql_column: "publisher",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "product",
        sql_column: "product",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "version",
        sql_column: "version",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "signed",
        sql_column: "signed",
        field_type: FieldType::Bool,
        required_permission: None,
    },
    FieldSpec {
        name: "prevalence",
        sql_column: "prevalence",
        field_type: FieldType::Int,
        required_permission: None,
    },
    FieldSpec {
        name: "state",
        sql_column: "state",
        field_type: FieldType::String,
        required_permission: None,
    },
];

const RULE_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "id",
        sql_column: "rule_id",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "name",
        sql_column: "name",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "action",
        sql_column: "action",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "rule_type",
        sql_column: "rule_type",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "enabled",
        sql_column: "enabled",
        field_type: FieldType::Bool,
        required_permission: None,
    },
    FieldSpec {
        name: "owner",
        sql_column: "owner",
        field_type: FieldType::String,
        required_permission: None,
    },
    FieldSpec {
        name: "tag",
        sql_column: "tags",
        field_type: FieldType::String,
        required_permission: None,
    },
];

/// PQL parsing, validation, or permission errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqlError {
    /// Syntax error at byte offset.
    Syntax {
        /// Byte offset in input.
        pos: usize,
        /// Explanation.
        message: String,
    },
    /// Unknown field for the target domain.
    UnknownField {
        /// Field name supplied by caller.
        field: String,
        /// Allowed field names for this domain.
        allowed: Vec<&'static str>,
    },
    /// Field requires a permission the caller does not hold.
    ForbiddenField {
        /// Sensitive field name.
        field: String,
        /// Missing permission ID.
        permission: &'static str,
    },
    /// Query exceeds predicate count, nesting depth, or regex length limits.
    ComplexityExceeded(String),
    /// Invalid regex pattern in `~` or `MATCHES`.
    InvalidRegex(String),
    /// Value incompatible with field type or operator.
    TypeMismatch(String),
}

impl std::fmt::Display for PqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax { pos, message } => {
                write!(f, "PQL syntax error at offset {pos}: {message}")
            }
            Self::UnknownField { field, allowed } => {
                write!(
                    f,
                    "unknown field '{field}'; allowed fields: {}",
                    allowed.join(", ")
                )
            }
            Self::ForbiddenField { field, permission } => {
                write!(
                    f,
                    "filtering or grouping on '{field}' requires permission '{permission}'"
                )
            }
            Self::ComplexityExceeded(msg) | Self::InvalidRegex(msg) | Self::TypeMismatch(msg) => {
                f.write_str(msg)
            }
        }
    }
}

/// Comparison operator in a PQL predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    /// `=`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `~` or `MATCHES` (bounded linear-time regex)
    Matches,
    /// `CONTAINS` (case-insensitive substring)
    Contains,
    /// `STARTSWITH`
    StartsWith,
    /// `ENDSWITH`
    EndsWith,
    /// `LIKE` (`*` and `?` glob)
    Like,
}

/// Literal value in a PQL expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Literal {
    /// String value.
    String(String),
    /// 64-bit integer.
    Int(i64),
    /// Boolean.
    Bool(bool),
    /// Relative duration offset in seconds from `now` (e.g., `-7d` -> `-604800`).
    RelativeTimeSecs(i64),
    /// Null literal.
    Null,
}

/// Parsed PQL boolean expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// `lhs AND rhs`
    And(Box<Expr>, Box<Expr>),
    /// `lhs OR rhs`
    Or(Box<Expr>, Box<Expr>),
    /// `NOT inner`
    Not(Box<Expr>),
    /// `field <op> value`
    Compare {
        /// Field name.
        field: String,
        /// Operator.
        op: CompareOp,
        /// Right-hand value.
        value: Literal,
    },
    /// `field IN [v1, v2, ...]`
    In {
        /// Field name.
        field: String,
        /// Candidate values.
        values: Vec<Literal>,
    },
    /// `field BETWEEN low AND high`
    Between {
        /// Field name.
        field: String,
        /// Inclusive lower bound.
        low: Literal,
        /// Inclusive upper bound.
        high: Literal,
    },
    /// `field EXISTS`
    Exists {
        /// Field name.
        field: String,
    },
}

/// Optional pipe aggregation / projection clause after `|`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeStage {
    /// `| stats count by <field>` or `| group by <field>`
    StatsCountBy {
        /// Field to group by.
        field: String,
    },
    /// `| top <limit> <field>`
    Top {
        /// Number of buckets.
        limit: usize,
        /// Field to group by.
        field: String,
    },
    /// `| sort [-]<field>`
    Sort {
        /// Field to sort by.
        field: String,
        /// Descending order if prefixed with `-`.
        desc: bool,
    },
    /// `| limit <n>`
    Limit(usize),
}

/// Complete parsed PQL query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqlQuery {
    /// Filter expression (`None` matches all records).
    pub filter: Option<Expr>,
    /// Pipe stages in order.
    pub pipes: Vec<PipeStage>,
    /// Whether the mandatory default time bound was automatically injected.
    pub default_time_bound_applied: bool,
}

/// Bound parameter for parameterised SQL execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlParam {
    /// Text parameter.
    Text(String),
    /// Integer parameter.
    Int(i64),
    /// Boolean parameter.
    Bool(bool),
    /// Epoch seconds timestamp parameter.
    TimestampSecs(i64),
}

/// Compiled parameterised SQL query fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSql {
    /// Safe SQL boolean predicate using ONLY static column names and `$1..$N`.
    pub where_clause: String,
    /// Ordered bound parameters matching `$1..$N`.
    pub params: Vec<SqlParam>,
    /// Optional `GROUP BY` static column for `| stats count by` / `| top`.
    pub group_by_column: Option<&'static str>,
    /// Optional `ORDER BY` static column and descending flag.
    pub order_by: Option<(&'static str, bool)>,
    /// Optional `LIMIT`.
    pub limit: Option<usize>,
    /// Whether the mandatory default 7-day time bound was injected.
    pub default_time_bound_applied: bool,
}

/// Bucket produced by `| stats count by <field>` or `| top N <field>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StatsBucket {
    /// Field value (as string).
    pub key: String,
    /// Number of matching records.
    pub count: u64,
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Pipe,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Tilde,
    Quoted(String),
    Word(String),
}

#[derive(Debug, Clone)]
struct Token {
    pos: usize,
    kind: TokenKind,
}

fn tokenize(input: &str) -> Result<Vec<Token>, PqlError> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(PqlError::ComplexityExceeded(format!(
            "query length exceeds maximum of {MAX_QUERY_BYTES} bytes"
        )));
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= MAX_TOKENS {
            return Err(PqlError::ComplexityExceeded(format!(
                "query exceeds maximum of {MAX_TOKENS} tokens"
            )));
        }
        let start = i;
        match b {
            b'(' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::LParen,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::RParen,
                });
                i += 1;
            }
            b'[' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::LBracket,
                });
                i += 1;
            }
            b']' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::RBracket,
                });
                i += 1;
            }
            b',' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::Comma,
                });
                i += 1;
            }
            b'|' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::Pipe,
                });
                i += 1;
            }
            b'~' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::Tilde,
                });
                i += 1;
            }
            b'=' => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::Eq,
                });
                i += 1;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::Ne,
                });
                i += 2;
            }
            b'<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token {
                        pos: start,
                        kind: TokenKind::Le,
                    });
                    i += 2;
                } else {
                    tokens.push(Token {
                        pos: start,
                        kind: TokenKind::Lt,
                    });
                    i += 1;
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token {
                        pos: start,
                        kind: TokenKind::Ge,
                    });
                    i += 2;
                } else {
                    tokens.push(Token {
                        pos: start,
                        kind: TokenKind::Gt,
                    });
                    i += 1;
                }
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        let ch = input[i..].chars().next().ok_or_else(|| PqlError::Syntax {
                            pos: i,
                            message: "invalid UTF-8 after escape".to_owned(),
                        })?;
                        match ch {
                            'n' => val.push('\n'),
                            't' => val.push('\t'),
                            'r' => val.push('\r'),
                            other => val.push(other),
                        }
                        i += ch.len_utf8();
                    } else if c == quote {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        let ch = input[i..].chars().next().ok_or_else(|| PqlError::Syntax {
                            pos: i,
                            message: "invalid UTF-8".to_owned(),
                        })?;
                        val.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(PqlError::Syntax {
                        pos: start,
                        message: "unterminated quoted string".to_owned(),
                    });
                }
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::Quoted(val),
                });
            }
            _ => {
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(
                        bytes[i],
                        b'(' | b')' | b'[' | b']' | b',' | b'|' | b'=' | b'!' | b'<' | b'>' | b'~'
                    )
                {
                    i += 1;
                }
                if i == start {
                    return Err(PqlError::Syntax {
                        pos: start,
                        message: format!("unexpected token '{}'", char::from(bytes[start])),
                    });
                }
                let word = input[start..i].to_owned();
                if word.eq_ignore_ascii_case("now")
                    && bytes.get(i) == Some(&b'(')
                    && bytes.get(i + 1) == Some(&b')')
                {
                    i += 2;
                    tokens.push(Token {
                        pos: start,
                        kind: TokenKind::Word("now()".to_owned()),
                    });
                } else {
                    tokens.push(Token {
                        pos: start,
                        kind: TokenKind::Word(word),
                    });
                }
            }
        }
    }
    Ok(tokens)
}

// ============================================================================
// Pratt Parser
// ============================================================================

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    predicate_count: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            predicate_count: 0,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned()?;
        self.pos += 1;
        Some(tok)
    }

    fn peek_word_eq(&self, kw: &str) -> bool {
        matches!(
            self.peek().map(|t| &t.kind),
            Some(TokenKind::Word(w)) if w.eq_ignore_ascii_case(kw)
        )
    }

    fn parse_query(&mut self) -> Result<PqlQuery, PqlError> {
        let filter = if self.peek().is_none()
            || matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Pipe))
        {
            None
        } else {
            Some(self.parse_or(0)?)
        };

        let mut pipes = Vec::new();
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Pipe)) {
            if pipes.len() >= MAX_PIPE_STAGES {
                return Err(PqlError::ComplexityExceeded(format!(
                    "query exceeds maximum of {MAX_PIPE_STAGES} pipe stages"
                )));
            }
            self.next();
            pipes.push(self.parse_pipe()?);
        }

        if let Some(extra) = self.peek() {
            return Err(PqlError::Syntax {
                pos: extra.pos,
                message: format!("unexpected trailing token {:?}", extra.kind),
            });
        }

        Ok(PqlQuery {
            filter,
            pipes,
            default_time_bound_applied: false,
        })
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, PqlError> {
        let mut lhs = self.parse_and(depth)?;
        while self.peek_word_eq("OR") {
            self.next();
            let rhs = self.parse_and(depth)?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, PqlError> {
        let mut lhs = self.parse_not(depth)?;
        while self.peek_word_eq("AND") {
            self.next();
            let rhs = self.parse_not(depth)?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self, depth: usize) -> Result<Expr, PqlError> {
        if depth > MAX_DEPTH {
            return Err(PqlError::ComplexityExceeded(format!(
                "query nesting depth exceeds maximum of {MAX_DEPTH}"
            )));
        }
        if self.peek_word_eq("NOT") {
            self.next();
            let inner = self.parse_not(depth + 1)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, PqlError> {
        if depth > MAX_DEPTH {
            return Err(PqlError::ComplexityExceeded(format!(
                "query nesting depth exceeds maximum of {MAX_DEPTH}"
            )));
        }
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
            self.next();
            let expr = self.parse_or(depth + 1)?;
            match self.next() {
                Some(Token {
                    kind: TokenKind::RParen,
                    ..
                }) => return Ok(expr),
                other => {
                    return Err(PqlError::Syntax {
                        pos: other.map_or(0, |t| t.pos),
                        message: "expected closing ')'".to_owned(),
                    });
                }
            }
        }
        self.parse_predicate()
    }

    fn parse_predicate(&mut self) -> Result<Expr, PqlError> {
        self.predicate_count += 1;
        if self.predicate_count > MAX_PREDICATES {
            return Err(PqlError::ComplexityExceeded(format!(
                "query exceeds maximum of {MAX_PREDICATES} predicates"
            )));
        }

        let field_tok = self.next().ok_or_else(|| PqlError::Syntax {
            pos: 0,
            message: "expected field name".to_owned(),
        })?;
        let field = match field_tok.kind {
            TokenKind::Word(w) => w,
            _ => {
                return Err(PqlError::Syntax {
                    pos: field_tok.pos,
                    message: "expected field identifier".to_owned(),
                });
            }
        };

        let op_tok = self.next().ok_or_else(|| PqlError::Syntax {
            pos: field_tok.pos,
            message: format!("expected operator after '{field}'"),
        })?;

        match op_tok.kind {
            TokenKind::Eq => Ok(Expr::Compare {
                field,
                op: CompareOp::Eq,
                value: self.parse_literal()?,
            }),
            TokenKind::Ne => Ok(Expr::Compare {
                field,
                op: CompareOp::Ne,
                value: self.parse_literal()?,
            }),
            TokenKind::Lt => Ok(Expr::Compare {
                field,
                op: CompareOp::Lt,
                value: self.parse_literal()?,
            }),
            TokenKind::Le => Ok(Expr::Compare {
                field,
                op: CompareOp::Le,
                value: self.parse_literal()?,
            }),
            TokenKind::Gt => Ok(Expr::Compare {
                field,
                op: CompareOp::Gt,
                value: self.parse_literal()?,
            }),
            TokenKind::Ge => Ok(Expr::Compare {
                field,
                op: CompareOp::Ge,
                value: self.parse_literal()?,
            }),
            TokenKind::Tilde => Ok(Expr::Compare {
                field,
                op: CompareOp::Matches,
                value: self.parse_literal()?,
            }),
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("EXISTS") => {
                Ok(Expr::Exists { field })
            }
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("MATCHES") => Ok(Expr::Compare {
                field,
                op: CompareOp::Matches,
                value: self.parse_literal()?,
            }),
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("CONTAINS") => Ok(Expr::Compare {
                field,
                op: CompareOp::Contains,
                value: self.parse_literal()?,
            }),
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("STARTSWITH") => Ok(Expr::Compare {
                field,
                op: CompareOp::StartsWith,
                value: self.parse_literal()?,
            }),
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("ENDSWITH") => Ok(Expr::Compare {
                field,
                op: CompareOp::EndsWith,
                value: self.parse_literal()?,
            }),
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("LIKE") => Ok(Expr::Compare {
                field,
                op: CompareOp::Like,
                value: self.parse_literal()?,
            }),
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("IN") => {
                let open = self.next().ok_or_else(|| PqlError::Syntax {
                    pos: op_tok.pos,
                    message: "expected '[' or '(' after IN".to_owned(),
                })?;
                let close_kind = match open.kind {
                    TokenKind::LBracket => TokenKind::RBracket,
                    TokenKind::LParen => TokenKind::RParen,
                    _ => {
                        return Err(PqlError::Syntax {
                            pos: open.pos,
                            message: "expected '[' or '(' after IN".to_owned(),
                        });
                    }
                };
                let mut values = Vec::new();
                while self.peek().is_some_and(|t| t.kind != close_kind) {
                    if values.len() >= MAX_IN_VALUES {
                        return Err(PqlError::ComplexityExceeded(format!(
                            "IN list exceeds maximum of {MAX_IN_VALUES} values"
                        )));
                    }
                    values.push(self.parse_literal()?);
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                        self.next();
                    } else {
                        break;
                    }
                }
                match self.next() {
                    Some(t) if t.kind == close_kind => {}
                    other => {
                        return Err(PqlError::Syntax {
                            pos: other.map_or(op_tok.pos, |t| t.pos),
                            message: "unclosed IN list".to_owned(),
                        });
                    }
                }
                if values.is_empty() {
                    return Err(PqlError::Syntax {
                        pos: op_tok.pos,
                        message: "IN list must contain at least one value".to_owned(),
                    });
                }
                Ok(Expr::In { field, values })
            }
            TokenKind::Word(ref w) if w.eq_ignore_ascii_case("BETWEEN") => {
                let low = self.parse_literal()?;
                if !self.peek_word_eq("AND") {
                    return Err(PqlError::Syntax {
                        pos: op_tok.pos,
                        message: "expected AND in BETWEEN clause".to_owned(),
                    });
                }
                self.next();
                let high = self.parse_literal()?;
                Ok(Expr::Between { field, low, high })
            }
            _ => Err(PqlError::Syntax {
                pos: op_tok.pos,
                message: format!("unexpected operator {:?}", op_tok.kind),
            }),
        }
    }

    fn parse_literal(&mut self) -> Result<Literal, PqlError> {
        let tok = self.next().ok_or_else(|| PqlError::Syntax {
            pos: 0,
            message: "expected value literal".to_owned(),
        })?;
        match tok.kind {
            TokenKind::Quoted(s) => Ok(Literal::String(s)),
            TokenKind::Word(w) => Ok(classify_bare_literal(&w)),
            other => Err(PqlError::Syntax {
                pos: tok.pos,
                message: format!("expected literal, got {other:?}"),
            }),
        }
    }

    fn parse_pipe(&mut self) -> Result<PipeStage, PqlError> {
        let head = self.next().ok_or_else(|| PqlError::Syntax {
            pos: 0,
            message: "expected pipe command after '|'".to_owned(),
        })?;
        let TokenKind::Word(cmd) = head.kind else {
            return Err(PqlError::Syntax {
                pos: head.pos,
                message: "expected pipe command name".to_owned(),
            });
        };
        if cmd.eq_ignore_ascii_case("stats") {
            // Accept: `stats count by <field>` or `stats count() by <field>`
            if self.peek_word_eq("count") {
                self.next();
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
                    self.next();
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                        self.next();
                    }
                }
            }
            if !self.peek_word_eq("by") {
                return Err(PqlError::Syntax {
                    pos: head.pos,
                    message: "expected 'by <field>' in stats stage".to_owned(),
                });
            }
            self.next();
            let field = self.expect_word(head.pos, "expected field name after 'by'")?;
            Ok(PipeStage::StatsCountBy { field })
        } else if cmd.eq_ignore_ascii_case("group") {
            if !self.peek_word_eq("by") {
                return Err(PqlError::Syntax {
                    pos: head.pos,
                    message: "expected 'by <field>' after 'group'".to_owned(),
                });
            }
            self.next();
            let field = self.expect_word(head.pos, "expected field name after 'group by'")?;
            Ok(PipeStage::StatsCountBy { field })
        } else if cmd.eq_ignore_ascii_case("top") {
            let n_str = self.expect_word(head.pos, "expected count after 'top'")?;
            let limit = n_str.parse::<usize>().map_err(|_| PqlError::Syntax {
                pos: head.pos,
                message: format!("invalid top limit '{n_str}'"),
            })?;
            let field = self.expect_word(head.pos, "expected field name after 'top <n>'")?;
            Ok(PipeStage::Top {
                limit: limit.clamp(1, 500),
                field,
            })
        } else if cmd.eq_ignore_ascii_case("sort") {
            let spec = self.expect_word(head.pos, "expected field name after 'sort'")?;
            let (desc, field) = if let Some(stripped) = spec.strip_prefix('-') {
                (true, stripped.to_owned())
            } else {
                (false, spec)
            };
            Ok(PipeStage::Sort { field, desc })
        } else if cmd.eq_ignore_ascii_case("limit") {
            let n_str = self.expect_word(head.pos, "expected number after 'limit'")?;
            let limit = n_str.parse::<usize>().map_err(|_| PqlError::Syntax {
                pos: head.pos,
                message: format!("invalid limit '{n_str}'"),
            })?;
            Ok(PipeStage::Limit(limit.clamp(1, 10_000)))
        } else {
            Err(PqlError::Syntax {
                pos: head.pos,
                message: format!("unsupported pipe stage '{cmd}'"),
            })
        }
    }

    fn expect_word(&mut self, fallback_pos: usize, msg: &str) -> Result<String, PqlError> {
        match self.next() {
            Some(Token {
                kind: TokenKind::Word(w),
                ..
            }) => Ok(w),
            other => Err(PqlError::Syntax {
                pos: other.map_or(fallback_pos, |t| t.pos),
                message: msg.to_owned(),
            }),
        }
    }
}

fn classify_bare_literal(word: &str) -> Literal {
    if word.eq_ignore_ascii_case("true") {
        return Literal::Bool(true);
    }
    if word.eq_ignore_ascii_case("false") {
        return Literal::Bool(false);
    }
    if word.eq_ignore_ascii_case("null") {
        return Literal::Null;
    }
    if word.eq_ignore_ascii_case("now()") || word.eq_ignore_ascii_case("now") {
        return Literal::RelativeTimeSecs(0);
    }
    if let Some(rel) = parse_relative_time_secs(word) {
        return Literal::RelativeTimeSecs(rel);
    }
    if let Ok(n) = word.parse::<i64>() {
        return Literal::Int(n);
    }
    Literal::String(word.to_owned())
}

/// Parses relative time literals such as `-7d`, `-24h`, `-30m`, `-3w`, `now-7d`,
/// `-1mo`, `-1y`. Returns signed offset in seconds from `now`.
#[must_use]
pub fn parse_relative_time_secs(raw: &str) -> Option<i64> {
    let s = raw
        .strip_prefix("now")
        .or_else(|| raw.strip_prefix("NOW"))
        .unwrap_or(raw);
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        (-1_i64, r)
    } else {
        let r = s.strip_prefix('+')?;
        (1_i64, r)
    };
    let (num_str, mult): (&str, i64) = if let Some(n) = rest.strip_suffix("mo") {
        (n, 30 * 86_400)
    } else if let Some(n) = rest.strip_suffix('s') {
        (n, 1)
    } else if let Some(n) = rest.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = rest.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = rest.strip_suffix('d') {
        (n, 86_400)
    } else if let Some(n) = rest.strip_suffix('w') {
        (n, 7 * 86_400)
    } else {
        let n = rest.strip_suffix('y')?;
        (n, 365 * 86_400)
    };
    let count = num_str.parse::<i64>().ok()?;
    count.checked_mul(mult)?.checked_mul(sign)
}

/// Parses a PQL query string into a raw [`PqlQuery`] AST.
pub fn parse(input: &str) -> Result<PqlQuery, PqlError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_query()
}

/// Parses, validates against `domain`'s strict column allowlist & caller
/// permissions, enforces bounded regexes and mandatory `event` time bounds.
pub fn parse_and_validate(
    input: &str,
    domain: PqlDomain,
    caller_perms: &PermSet,
) -> Result<PqlQuery, PqlError> {
    let mut query = parse(input)?;
    if query.pipes.len() > MAX_PIPE_STAGES {
        return Err(PqlError::ComplexityExceeded(format!(
            "query exceeds maximum of {MAX_PIPE_STAGES} pipe stages"
        )));
    }
    let mut param_count = 0usize;
    if let Some(expr) = &query.filter {
        validate_expr(expr, domain, caller_perms, &mut param_count)?;
    }
    let mut grouped_by: Option<String> = None;
    for stage in &query.pipes {
        match stage {
            PipeStage::StatsCountBy { field } | PipeStage::Top { field, .. } => {
                let spec = resolve_field(field, domain, caller_perms)?;
                grouped_by = Some(spec.name.to_owned());
            }
            PipeStage::Sort { field, .. } => {
                let allowed_bucket_sort = grouped_by.as_deref().is_some_and(|group_field| {
                    field.eq_ignore_ascii_case("count") || field.eq_ignore_ascii_case(group_field)
                });
                if !allowed_bucket_sort {
                    let _ = resolve_field(field, domain, caller_perms)?;
                }
            }
            PipeStage::Limit(_) => {}
        }
    }

    // Mandatory time bound on event queries (#132, #202).
    if domain == PqlDomain::Event && !query.filter.as_ref().is_some_and(has_time_predicate) {
        let bound = Expr::Compare {
            field: "time".to_owned(),
            op: CompareOp::Ge,
            value: Literal::RelativeTimeSecs(-DEFAULT_EVENT_LOOKBACK_SECS),
        };
        query.filter = Some(match query.filter.take() {
            Some(existing) => Expr::And(Box::new(bound), Box::new(existing)),
            None => bound,
        });
        query.default_time_bound_applied = true;
    }

    Ok(query)
}

fn resolve_field(
    name: &str,
    domain: PqlDomain,
    caller_perms: &PermSet,
) -> Result<&'static FieldSpec, PqlError> {
    let Some(spec) = domain.lookup_field(name) else {
        return Err(PqlError::UnknownField {
            field: name.to_owned(),
            allowed: domain.fields().iter().map(|f| f.name).collect(),
        });
    };
    if let Some(perm) = spec.required_permission
        && !caller_perms.contains(perm)
    {
        return Err(PqlError::ForbiddenField {
            field: name.to_owned(),
            permission: perm,
        });
    }
    Ok(spec)
}

fn account_bind_params(param_count: &mut usize, add: usize) -> Result<(), PqlError> {
    *param_count = param_count.saturating_add(add);
    if *param_count > MAX_SQL_PARAMS {
        return Err(PqlError::ComplexityExceeded(format!(
            "query exceeds maximum of {MAX_SQL_PARAMS} bind parameters"
        )));
    }
    Ok(())
}

fn validate_expr(
    expr: &Expr,
    domain: PqlDomain,
    perms: &PermSet,
    param_count: &mut usize,
) -> Result<(), PqlError> {
    match expr {
        Expr::And(a, b) | Expr::Or(a, b) => {
            validate_expr(a, domain, perms, param_count)?;
            validate_expr(b, domain, perms, param_count)
        }
        Expr::Not(inner) => validate_expr(inner, domain, perms, param_count),
        Expr::Exists { field } => {
            let _ = resolve_field(field, domain, perms)?;
            Ok(())
        }
        Expr::Compare { field, op, value } => {
            let spec = resolve_field(field, domain, perms)?;
            validate_operator_for_type(spec, *op)?;
            if *op == CompareOp::Matches {
                let pattern = literal_as_str(value).ok_or_else(|| {
                    PqlError::TypeMismatch("MATCHES / ~ requires a string regex pattern".to_owned())
                })?;
                compile_bounded_regex(&pattern)?;
            }
            if *value != Literal::Null {
                account_bind_params(param_count, 1)?;
            }
            validate_literal_for_type(spec, value)
        }
        Expr::In { field, values } => {
            if values.len() > MAX_IN_VALUES {
                return Err(PqlError::ComplexityExceeded(format!(
                    "IN list exceeds maximum of {MAX_IN_VALUES} values"
                )));
            }
            let spec = resolve_field(field, domain, perms)?;
            account_bind_params(param_count, values.len())?;
            for v in values {
                validate_literal_for_type(spec, v)?;
            }
            Ok(())
        }
        Expr::Between { field, low, high } => {
            let spec = resolve_field(field, domain, perms)?;
            account_bind_params(param_count, 2)?;
            validate_literal_for_type(spec, low)?;
            validate_literal_for_type(spec, high)
        }
    }
}

fn validate_operator_for_type(spec: &FieldSpec, op: CompareOp) -> Result<(), PqlError> {
    let ok = match spec.field_type {
        FieldType::String => true,
        FieldType::Int | FieldType::Timestamp => matches!(
            op,
            CompareOp::Eq
                | CompareOp::Ne
                | CompareOp::Lt
                | CompareOp::Le
                | CompareOp::Gt
                | CompareOp::Ge
        ),
        FieldType::Bool => matches!(op, CompareOp::Eq | CompareOp::Ne),
    };
    if !ok {
        return Err(PqlError::TypeMismatch(format!(
            "operator '{op:?}' is not supported for field '{}' of type {:?}",
            spec.name, spec.field_type
        )));
    }
    Ok(())
}

fn validate_literal_for_type(spec: &FieldSpec, lit: &Literal) -> Result<(), PqlError> {
    match (spec.field_type, lit) {
        (_, Literal::Null) => Ok(()),
        (FieldType::String, Literal::String(_) | Literal::Int(_) | Literal::Bool(_)) => Ok(()),
        (FieldType::Int, Literal::Int(_)) => Ok(()),
        (FieldType::Bool, Literal::Bool(_)) => Ok(()),
        (FieldType::Timestamp, Literal::RelativeTimeSecs(_) | Literal::Int(_)) => Ok(()),
        (FieldType::Timestamp, Literal::String(s)) => {
            parse_timestamp_secs(s).map(|_| ()).ok_or_else(|| {
                PqlError::TypeMismatch(format!(
                    "field '{}' expects an RFC 3339 timestamp or relative time (e.g. -7d), got '{s}'",
                    spec.name
                ))
            })
        }
        _ => Err(PqlError::TypeMismatch(format!(
            "incompatible literal for field '{}'",
            spec.name
        ))),
    }
}

/// Returns `true` only when every match path in `expr` enforces a qualifying
/// lower time bound within [`MAX_EVENT_LOOKBACK_SECS`] (e.g. `time >= -24h`,
/// `time > ...`, `time = ...`, `time BETWEEN ...`, or non-empty `time IN [...]`).
/// Negated conditions, upper-only comparisons (`<`, `<=`, `!=`), and overly wide
/// bounds such as `time >= 0` or `time >= -100y` do NOT qualify.
fn has_time_predicate(expr: &Expr) -> bool {
    let now_secs = jiff::Timestamp::now().as_second();
    has_bounded_time_predicate(expr, now_secs)
}

fn is_bounded_time_lower_bound(lit: &Literal, now_secs: i64) -> bool {
    match lit {
        Literal::RelativeTimeSecs(offset) => *offset >= -MAX_EVENT_LOOKBACK_SECS,
        Literal::Int(secs) => {
            *secs > 0 && now_secs.saturating_sub(*secs) <= MAX_EVENT_LOOKBACK_SECS
        }
        Literal::String(s) => parse_timestamp_secs(s).is_some_and(|secs| {
            secs > 0 && now_secs.saturating_sub(secs) <= MAX_EVENT_LOOKBACK_SECS
        }),
        Literal::Bool(_) | Literal::Null => false,
    }
}

fn has_bounded_time_predicate(expr: &Expr, now_secs: i64) -> bool {
    fn is_time_field(field: &str) -> bool {
        field.eq_ignore_ascii_case("time") || field.eq_ignore_ascii_case("occurred_at")
    }
    match expr {
        Expr::And(a, b) => {
            has_bounded_time_predicate(a, now_secs) || has_bounded_time_predicate(b, now_secs)
        }
        Expr::Or(a, b) => {
            has_bounded_time_predicate(a, now_secs) && has_bounded_time_predicate(b, now_secs)
        }
        Expr::Not(_) | Expr::Exists { .. } => false,
        Expr::Compare { field, op, value } => {
            is_time_field(field)
                && matches!(op, CompareOp::Eq | CompareOp::Gt | CompareOp::Ge)
                && is_bounded_time_lower_bound(value, now_secs)
        }
        Expr::Between { field, low, .. } => {
            is_time_field(field) && is_bounded_time_lower_bound(low, now_secs)
        }
        Expr::In { field, values } => {
            is_time_field(field)
                && !values.is_empty()
                && values
                    .iter()
                    .all(|v| is_bounded_time_lower_bound(v, now_secs))
        }
    }
}

/// Compiles a linear-time bounded regex using `regex-automata` (no backtracking,
/// bounded length and NFA/DFA size).
pub fn compile_bounded_regex(pattern: &str) -> Result<Regex, PqlError> {
    if pattern.len() > MAX_REGEX_LEN {
        return Err(PqlError::ComplexityExceeded(format!(
            "regex pattern exceeds maximum length of {MAX_REGEX_LEN} bytes"
        )));
    }
    Regex::builder()
        .configure(
            Regex::config()
                .nfa_size_limit(Some(256 * 1024))
                .dfa_size_limit(Some(256 * 1024)),
        )
        .build(pattern)
        .map_err(|e| PqlError::InvalidRegex(format!("invalid regex pattern: {e}")))
}

/// Parses an RFC 3339 timestamp string into UTC epoch seconds using `jiff`.
#[must_use]
pub fn parse_timestamp_secs(s: &str) -> Option<i64> {
    if let Ok(ts) = s.parse::<jiff::Timestamp>() {
        return Some(ts.as_second());
    }
    s.parse::<i64>().ok()
}

// ============================================================================
// Injection-Proof Parameterised SQL Compiler
// ============================================================================

/// Compiles a validated [`PqlQuery`] into a parameterised SQL `WHERE` clause
/// and ordered bind parameters (`$1..$N`). Only static column names from
/// [`PqlDomain::fields`] are ever emitted into SQL text.
pub fn compile_sql(
    query: &PqlQuery,
    domain: PqlDomain,
    now_secs: i64,
    start_param_index: usize,
) -> Result<CompiledSql, PqlError> {
    let mut params = Vec::new();
    let where_clause = match &query.filter {
        Some(expr) => compile_expr_sql(expr, domain, now_secs, start_param_index, &mut params)?,
        None => "TRUE".to_owned(),
    };

    let mut group_by_column = None;
    let mut order_by = None;
    let mut limit = None;

    for stage in &query.pipes {
        match stage {
            PipeStage::StatsCountBy { field } => {
                if let Some(spec) = domain.lookup_field(field) {
                    group_by_column = Some(spec.sql_column);
                }
            }
            PipeStage::Top { limit: n, field } => {
                if let Some(spec) = domain.lookup_field(field) {
                    group_by_column = Some(spec.sql_column);
                }
                limit = Some(*n);
            }
            PipeStage::Sort { field, desc } => {
                if group_by_column.is_some() && field.eq_ignore_ascii_case("count") {
                    order_by = Some(("COUNT(*)", *desc));
                } else if let Some(spec) = domain.lookup_field(field) {
                    order_by = Some((spec.sql_column, *desc));
                }
            }
            PipeStage::Limit(n) => {
                limit = Some(*n);
            }
        }
    }

    Ok(CompiledSql {
        where_clause,
        params,
        group_by_column,
        order_by,
        limit,
        default_time_bound_applied: query.default_time_bound_applied,
    })
}

fn push_param(
    params: &mut Vec<SqlParam>,
    start_index: usize,
    p: SqlParam,
) -> Result<String, PqlError> {
    if params.len() >= MAX_SQL_PARAMS {
        return Err(PqlError::ComplexityExceeded(format!(
            "compiled query exceeds maximum of {MAX_SQL_PARAMS} SQL bind parameters"
        )));
    }
    params.push(p);
    Ok(format!("${}", start_index + params.len() - 1))
}

fn literal_to_sql_param(
    spec: &FieldSpec,
    lit: &Literal,
    now_secs: i64,
) -> Result<SqlParam, PqlError> {
    match spec.field_type {
        FieldType::Timestamp => {
            let secs = resolve_timestamp_literal(lit, now_secs).ok_or_else(|| {
                PqlError::TypeMismatch(format!("invalid timestamp for '{}'", spec.name))
            })?;
            Ok(SqlParam::TimestampSecs(secs))
        }
        FieldType::Int => match lit {
            Literal::Int(n) => Ok(SqlParam::Int(*n)),
            _ => Err(PqlError::TypeMismatch(format!(
                "expected integer for '{}'",
                spec.name
            ))),
        },
        FieldType::Bool => match lit {
            Literal::Bool(b) => Ok(SqlParam::Bool(*b)),
            _ => Err(PqlError::TypeMismatch(format!(
                "expected boolean for '{}'",
                spec.name
            ))),
        },
        FieldType::String => Ok(SqlParam::Text(literal_as_str(lit).unwrap_or_default())),
    }
}

/// `col` with `/` for `\`: a path matches however its separators are written,
/// as it does in memory.
fn slashed(col: &str) -> String {
    format!("REPLACE({col}, '\\', '/')")
}

/// `col` in the form that comparisons use: text ignores case and the kind of
/// path separator.
fn comparable(spec: &FieldSpec, col: &str) -> String {
    match spec.field_type {
        FieldType::String => format!("LOWER({})", slashed(col)),
        _ => col.to_owned(),
    }
}

fn comparable_param(spec: &FieldSpec, placeholder: &str) -> String {
    match spec.field_type {
        FieldType::Timestamp => format!("to_timestamp({placeholder})"),
        _ => comparable(spec, placeholder),
    }
}

fn compile_expr_sql(
    expr: &Expr,
    domain: PqlDomain,
    now_secs: i64,
    start_idx: usize,
    params: &mut Vec<SqlParam>,
) -> Result<String, PqlError> {
    match expr {
        Expr::And(a, b) => {
            let lhs = compile_expr_sql(a, domain, now_secs, start_idx, params)?;
            let rhs = compile_expr_sql(b, domain, now_secs, start_idx, params)?;
            Ok(format!("({lhs} AND {rhs})"))
        }
        Expr::Or(a, b) => {
            let lhs = compile_expr_sql(a, domain, now_secs, start_idx, params)?;
            let rhs = compile_expr_sql(b, domain, now_secs, start_idx, params)?;
            Ok(format!("({lhs} OR {rhs})"))
        }
        Expr::Not(inner) => {
            let sub = compile_expr_sql(inner, domain, now_secs, start_idx, params)?;
            Ok(format!("(NOT {sub})"))
        }
        Expr::Exists { field } => {
            let spec = domain
                .lookup_field(field)
                .ok_or_else(|| PqlError::UnknownField {
                    field: field.clone(),
                    allowed: domain.fields().iter().map(|f| f.name).collect(),
                })?;
            Ok(format!("({} IS NOT NULL)", spec.sql_column))
        }
        Expr::Compare { field, op, value } => {
            let spec = domain
                .lookup_field(field)
                .ok_or_else(|| PqlError::UnknownField {
                    field: field.clone(),
                    allowed: domain.fields().iter().map(|f| f.name).collect(),
                })?;
            let col = spec.sql_column;
            if *value == Literal::Null {
                return match op {
                    CompareOp::Eq => Ok(format!("({col} IS NULL)")),
                    CompareOp::Ne => Ok(format!("({col} IS NOT NULL)")),
                    _ => Err(PqlError::TypeMismatch(
                        "null only supports = and !=".to_owned(),
                    )),
                };
            }
            let text = || normalize_path_slashes(&literal_as_str(value).unwrap_or_default());
            match op {
                CompareOp::Eq
                | CompareOp::Ne
                | CompareOp::Lt
                | CompareOp::Le
                | CompareOp::Gt
                | CompareOp::Ge => {
                    let sym = match op {
                        CompareOp::Eq => "=",
                        CompareOp::Ne => "<>",
                        CompareOp::Lt => "<",
                        CompareOp::Le => "<=",
                        CompareOp::Gt => ">",
                        CompareOp::Ge => ">=",
                        _ => "=",
                    };
                    let ph = push_param(
                        params,
                        start_idx,
                        literal_to_sql_param(spec, value, now_secs)?,
                    )?;
                    Ok(format!(
                        "({} {sym} {})",
                        comparable(spec, col),
                        comparable_param(spec, &ph)
                    ))
                }
                CompareOp::Matches => {
                    let pat = literal_as_str(value).unwrap_or_default();
                    let ph = push_param(params, start_idx, SqlParam::Text(pat))?;
                    Ok(format!("({} ~ {ph})", slashed(col)))
                }
                CompareOp::Contains => {
                    let s = escape_sql_like(&text());
                    let ph = push_param(params, start_idx, SqlParam::Text(format!("%{s}%")))?;
                    Ok(format!("({} ILIKE {ph} ESCAPE '\\')", slashed(col)))
                }
                CompareOp::StartsWith => {
                    let s = escape_sql_like(&text());
                    let ph = push_param(params, start_idx, SqlParam::Text(format!("{s}%")))?;
                    Ok(format!("({} ILIKE {ph} ESCAPE '\\')", slashed(col)))
                }
                CompareOp::EndsWith => {
                    let s = escape_sql_like(&text());
                    let ph = push_param(params, start_idx, SqlParam::Text(format!("%{s}")))?;
                    Ok(format!("({} ILIKE {ph} ESCAPE '\\')", slashed(col)))
                }
                CompareOp::Like => {
                    let sql_like = glob_to_sql_like(&text());
                    let ph = push_param(params, start_idx, SqlParam::Text(sql_like))?;
                    Ok(format!("({} ILIKE {ph} ESCAPE '\\')", slashed(col)))
                }
            }
        }
        Expr::In { field, values } => {
            if values.len() > MAX_IN_VALUES {
                return Err(PqlError::ComplexityExceeded(format!(
                    "IN list exceeds maximum of {MAX_IN_VALUES} values"
                )));
            }
            let spec = domain
                .lookup_field(field)
                .ok_or_else(|| PqlError::UnknownField {
                    field: field.clone(),
                    allowed: domain.fields().iter().map(|f| f.name).collect(),
                })?;
            let mut phs = Vec::with_capacity(values.len());
            for v in values {
                let ph = push_param(params, start_idx, literal_to_sql_param(spec, v, now_secs)?)?;
                phs.push(comparable_param(spec, &ph));
            }
            Ok(format!(
                "({} IN ({}))",
                comparable(spec, spec.sql_column),
                phs.join(", ")
            ))
        }
        Expr::Between { field, low, high } => {
            let spec = domain
                .lookup_field(field)
                .ok_or_else(|| PqlError::UnknownField {
                    field: field.clone(),
                    allowed: domain.fields().iter().map(|f| f.name).collect(),
                })?;
            let p1 = push_param(
                params,
                start_idx,
                literal_to_sql_param(spec, low, now_secs)?,
            )?;
            let p2 = push_param(
                params,
                start_idx,
                literal_to_sql_param(spec, high, now_secs)?,
            )?;
            Ok(format!(
                "({} BETWEEN {} AND {})",
                comparable(spec, spec.sql_column),
                comparable_param(spec, &p1),
                comparable_param(spec, &p2)
            ))
        }
    }
}

/// Applies a stage that follows a count to the count's buckets.
pub(crate) fn apply_to_buckets(stage: &PipeStage, buckets: &mut Vec<StatsBucket>) {
    match stage {
        PipeStage::Sort { field, desc } => buckets.sort_by(|a, b| {
            let ord = if field.eq_ignore_ascii_case("count") {
                a.count.cmp(&b.count)
            } else {
                a.key.cmp(&b.key)
            };
            if *desc { ord.reverse() } else { ord }
        }),
        PipeStage::Limit(n) => buckets.truncate(*n),
        PipeStage::StatsCountBy { .. } | PipeStage::Top { .. } => {}
    }
}

/// The `ORDER BY` terms, over the output columns `n` and `key`, that read a
/// count's buckets in the order `stages` first put them in. A cap on how many
/// are read then drops only the last ones. Always one of a few fixed texts.
pub(crate) fn bucket_order_sql(stages: &[&PipeStage]) -> &'static str {
    let (mut by_key, mut count_desc, mut key_desc) = (false, true, false);
    // As in `apply_to_buckets`, sorts are stable: the last one leads, and the
    // ones before it break its ties. After a limit the order chooses nothing.
    for stage in stages {
        let PipeStage::Sort { field, desc } = stage else {
            break;
        };
        by_key = !field.eq_ignore_ascii_case("count");
        if by_key {
            key_desc = *desc;
        } else {
            count_desc = *desc;
        }
    }
    match (by_key, count_desc, key_desc) {
        (true, _, false) => "key ASC",
        (true, _, true) => "key DESC",
        (false, true, false) => "n DESC, key ASC",
        (false, true, true) => "n DESC, key DESC",
        (false, false, false) => "n ASC, key ASC",
        (false, false, true) => "n ASC, key DESC",
    }
}

fn escape_sql_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn glob_to_sql_like(glob: &str) -> String {
    let mut out = String::with_capacity(glob.len());
    for ch in glob.chars() {
        match ch {
            '*' => out.push('%'),
            '?' => out.push('_'),
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

// ============================================================================
// In-Memory Evaluator & Pipe Aggregator
// ============================================================================

/// Evaluates `expr` against a JSON object record (supports dotted keys and
fn collect_compiled_regexes(expr: &Expr, cache: &mut BTreeMap<String, Regex>) {
    match expr {
        Expr::And(a, b) | Expr::Or(a, b) => {
            collect_compiled_regexes(a, cache);
            collect_compiled_regexes(b, cache);
        }
        Expr::Not(inner) => collect_compiled_regexes(inner, cache),
        Expr::Compare {
            op: CompareOp::Matches,
            value,
            ..
        } => {
            if let Some(pat) = literal_as_str(value)
                && !cache.contains_key(&pat)
                && let Ok(re) = compile_bounded_regex(&pat)
            {
                cache.insert(pat, re);
            }
        }
        _ => {}
    }
}

/// Evaluates `expr` against an in-memory JSON object (supporting flat keys and
/// nested objects).
#[must_use]
pub fn eval_expr(expr: &Expr, record: &Map<String, Value>, now_secs: i64) -> bool {
    let mut regexes = BTreeMap::new();
    collect_compiled_regexes(expr, &mut regexes);
    eval_expr_with_regexes(expr, record, now_secs, &regexes)
}

fn eval_expr_with_regexes(
    expr: &Expr,
    record: &Map<String, Value>,
    now_secs: i64,
    regexes: &BTreeMap<String, Regex>,
) -> bool {
    match expr {
        Expr::And(a, b) => {
            eval_expr_with_regexes(a, record, now_secs, regexes)
                && eval_expr_with_regexes(b, record, now_secs, regexes)
        }
        Expr::Or(a, b) => {
            eval_expr_with_regexes(a, record, now_secs, regexes)
                || eval_expr_with_regexes(b, record, now_secs, regexes)
        }
        Expr::Not(inner) => !eval_expr_with_regexes(inner, record, now_secs, regexes),
        Expr::Exists { field } => lookup_record_value(record, field).is_some_and(|v| !v.is_null()),
        Expr::Compare { field, op, value } => {
            let actual = lookup_record_value(record, field);
            eval_compare(actual, *op, value, now_secs, regexes)
        }
        Expr::In { field, values } => {
            let actual = lookup_record_value(record, field);
            values
                .iter()
                .any(|v| eval_compare(actual, CompareOp::Eq, v, now_secs, regexes))
        }
        Expr::Between { field, low, high } => {
            let actual = lookup_record_value(record, field);
            eval_compare(actual, CompareOp::Ge, low, now_secs, regexes)
                && eval_compare(actual, CompareOp::Le, high, now_secs, regexes)
        }
    }
}

/// Output of executing a [`PqlQuery`] against in-memory JSON records.
#[derive(Debug, Clone)]
pub enum PqlExecResult {
    /// Matching records (after optional sort/limit).
    Records(Vec<Map<String, Value>>),
    /// Aggregated stats buckets (`| stats count by <field>` or `| top N <field>`).
    Stats {
        /// Grouped field name.
        field: String,
        /// Buckets sorted descending by count.
        buckets: Vec<StatsBucket>,
    },
}

/// Executes a full [`PqlQuery`] (filter + pipe stages in pipeline order) over
/// `records`, reusing pre-compiled bounded regexes across every record.
#[must_use]
pub fn execute_in_memory(
    query: &PqlQuery,
    records: &[Map<String, Value>],
    now_secs: i64,
) -> PqlExecResult {
    let mut regexes = BTreeMap::new();
    if let Some(filter) = &query.filter {
        collect_compiled_regexes(filter, &mut regexes);
    }

    let mut matched: Vec<Map<String, Value>> = records
        .iter()
        .filter(|r| {
            query
                .filter
                .as_ref()
                .is_none_or(|e| eval_expr_with_regexes(e, r, now_secs, &regexes))
        })
        .cloned()
        .collect();

    let mut stats_result: Option<(String, Vec<StatsBucket>)> = None;

    for stage in &query.pipes {
        match stage {
            PipeStage::StatsCountBy { field } => {
                let buckets = aggregate_buckets(&matched, field);
                stats_result = Some((field.clone(), buckets));
            }
            PipeStage::Top { limit, field } => {
                let mut buckets = aggregate_buckets(&matched, field);
                buckets.truncate(*limit);
                stats_result = Some((field.clone(), buckets));
            }
            PipeStage::Sort { field, desc } => {
                if let Some((_, buckets)) = &mut stats_result {
                    apply_to_buckets(stage, buckets);
                } else {
                    matched.sort_by(|a, b| {
                        let av = lookup_record_value(a, field)
                            .map(value_to_sort_key)
                            .unwrap_or(SortKey::Null);
                        let bv = lookup_record_value(b, field)
                            .map(value_to_sort_key)
                            .unwrap_or(SortKey::Null);
                        if *desc { bv.cmp(&av) } else { av.cmp(&bv) }
                    });
                }
            }
            PipeStage::Limit(n) => {
                if let Some((_, buckets)) = &mut stats_result {
                    buckets.truncate(*n);
                } else {
                    matched.truncate(*n);
                }
            }
        }
    }

    if let Some((field, buckets)) = stats_result {
        return PqlExecResult::Stats { field, buckets };
    }

    PqlExecResult::Records(matched)
}

fn aggregate_buckets(matched: &[Map<String, Value>], field: &str) -> Vec<StatsBucket> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for rec in matched {
        let key = lookup_record_value(rec, field)
            .map_or_else(|| "<null>".to_owned(), value_to_display_string);
        *counts.entry(key).or_insert(0) += 1;
    }
    let mut buckets: Vec<StatsBucket> = counts
        .into_iter()
        .map(|(key, count)| StatsBucket { key, count })
        .collect();
    buckets.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    buckets
}

fn lookup_record_value<'a>(record: &'a Map<String, Value>, field: &str) -> Option<&'a Value> {
    if let Some(v) = record.get(field) {
        return Some(v);
    }
    let lower = field.to_ascii_lowercase();
    if let Some(v) = record.get(&lower) {
        return Some(v);
    }
    // Check common aliases (e.g., `time` <-> `occurred_at`, `actor` <-> `actor_id`, `ip` <-> `source_ip`).
    let alias = match lower.as_str() {
        "time" => Some("occurred_at"),
        "actor" => Some("actor_id"),
        "ip" | "computer.ip" => Some("source_ip"),
        "ticket" => Some("ticket_ref"),
        "tenant" => Some("tenant_id"),
        "outcome" => Some("decision"),
        "computer.name" => Some("hostname"),
        "computer.ou" => Some("ou"),
        "computer.domain" => Some("domain"),
        "computer.machine_type" => Some("machine_type"),
        "computer.tag" => Some("tags"),
        "user" => Some("user_name"),
        _ => None,
    };
    if let Some(a) = alias
        && let Some(v) = record.get(a)
    {
        return Some(v);
    }
    // Support underscore form of dotted paths (e.g., `file.name` -> `file_name`).
    if lower.contains('.') {
        let flat = lower.replace('.', "_");
        if let Some(v) = record.get(&flat) {
            return Some(v);
        }
        // Traverse nested JSON object (case-insensitive key match fallback).
        let mut cur: Option<&Value> = None;
        for (idx, seg) in lower.split('.').enumerate() {
            cur = if idx == 0 {
                record.get(seg).or_else(|| {
                    record
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(seg))
                        .map(|(_, v)| v)
                })
            } else {
                cur.and_then(Value::as_object).and_then(|o| {
                    o.get(seg).or_else(|| {
                        o.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(seg))
                            .map(|(_, v)| v)
                    })
                })
            };
        }
        return cur;
    }
    record
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
        .map(|(_, v)| v)
}

fn eval_compare(
    actual: Option<&Value>,
    op: CompareOp,
    expected: &Literal,
    now_secs: i64,
    regexes: &BTreeMap<String, Regex>,
) -> bool {
    if *expected == Literal::Null {
        let is_null = actual.is_none_or(Value::is_null);
        return match op {
            CompareOp::Eq => is_null,
            CompareOp::Ne => !is_null,
            _ => false,
        };
    }
    let Some(val) = actual else {
        return false;
    };

    // Array membership support for tag fields.
    if let Value::Array(items) = val {
        return match op {
            CompareOp::Ne => items
                .iter()
                .all(|item| eval_compare(Some(item), CompareOp::Ne, expected, now_secs, regexes)),
            _ => items
                .iter()
                .any(|item| eval_compare(Some(item), op, expected, now_secs, regexes)),
        };
    }

    // Timestamp comparisons when expected is RelativeTimeSecs or ISO timestamp.
    let is_ts_cmp = matches!(expected, Literal::RelativeTimeSecs(_))
        || (matches!(
            op,
            CompareOp::Lt | CompareOp::Le | CompareOp::Gt | CompareOp::Ge
        ) && val.as_str().and_then(parse_timestamp_secs).is_some());
    if is_ts_cmp
        && let (Some(a_ts), Some(e_ts)) = (
            value_to_timestamp_secs(val),
            resolve_timestamp_literal(expected, now_secs),
        )
    {
        return cmp_ord(a_ts.cmp(&e_ts), op);
    }

    // Integer comparisons.
    if let (Some(a_int), Literal::Int(e_int)) = (val.as_i64(), expected) {
        return cmp_ord(a_int.cmp(e_int), op);
    }

    // Boolean comparisons.
    if let (Some(a_bool), Literal::Bool(e_bool)) = (val.as_bool(), expected) {
        return match op {
            CompareOp::Eq => a_bool == *e_bool,
            CompareOp::Ne => a_bool != *e_bool,
            _ => false,
        };
    }

    let a_str = normalize_path_slashes(&value_to_display_string(val));
    let raw_e = literal_as_str(expected).unwrap_or_default();
    if op == CompareOp::Matches {
        if let Some(re) = regexes.get(&raw_e) {
            return re.is_match(&a_str);
        }
        return compile_bounded_regex(&raw_e)
            .map(|re| re.is_match(&a_str))
            .unwrap_or(false);
    }
    let e_str = normalize_path_slashes(&raw_e);

    match op {
        CompareOp::Eq => a_str.eq_ignore_ascii_case(&e_str),
        CompareOp::Ne => !a_str.eq_ignore_ascii_case(&e_str),
        CompareOp::Lt => a_str.to_ascii_lowercase() < e_str.to_ascii_lowercase(),
        CompareOp::Le => a_str.to_ascii_lowercase() <= e_str.to_ascii_lowercase(),
        CompareOp::Gt => a_str.to_ascii_lowercase() > e_str.to_ascii_lowercase(),
        CompareOp::Ge => a_str.to_ascii_lowercase() >= e_str.to_ascii_lowercase(),
        CompareOp::Contains => a_str
            .to_ascii_lowercase()
            .contains(&e_str.to_ascii_lowercase()),
        CompareOp::StartsWith => a_str
            .to_ascii_lowercase()
            .starts_with(&e_str.to_ascii_lowercase()),
        CompareOp::EndsWith => a_str
            .to_ascii_lowercase()
            .ends_with(&e_str.to_ascii_lowercase()),
        CompareOp::Like => glob_match_ci(&e_str, &a_str),
        CompareOp::Matches => false,
    }
}

fn cmp_ord(ord: std::cmp::Ordering, op: CompareOp) -> bool {
    match op {
        CompareOp::Eq => ord.is_eq(),
        CompareOp::Ne => ord.is_ne(),
        CompareOp::Lt => ord.is_lt(),
        CompareOp::Le => ord.is_le(),
        CompareOp::Gt => ord.is_gt(),
        CompareOp::Ge => ord.is_ge(),
        _ => false,
    }
}

fn normalize_path_slashes(s: &str) -> String {
    if s.contains('\\') {
        s.replace('\\', "/")
    } else {
        s.to_owned()
    }
}

/// Case-insensitive glob matching (`*` = any sequence, `?` = single char).
fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub(crate) fn resolve_timestamp_literal(lit: &Literal, now_secs: i64) -> Option<i64> {
    match lit {
        Literal::RelativeTimeSecs(offset) => Some(now_secs.saturating_add(*offset)),
        Literal::Int(secs) => Some(*secs),
        Literal::String(s) => parse_timestamp_secs(s),
        _ => None,
    }
}

fn value_to_timestamp_secs(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => parse_timestamp_secs(s),
        _ => None,
    }
}

fn literal_as_str(lit: &Literal) -> Option<String> {
    match lit {
        Literal::String(s) => Some(s.clone()),
        Literal::Int(n) => Some(n.to_string()),
        Literal::Bool(b) => Some(b.to_string()),
        Literal::RelativeTimeSecs(s) => Some(s.to_string()),
        Literal::Null => None,
    }
}

fn value_to_display_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_owned(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SortKey {
    Null,
    Int(i64),
    Str(String),
}

fn value_to_sort_key(v: &Value) -> SortKey {
    match v {
        Value::Null => SortKey::Null,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SortKey::Int(i)
            } else {
                SortKey::Str(n.to_string())
            }
        }
        other => SortKey::Str(value_to_display_string(other).to_ascii_lowercase()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn all_perms() -> PermSet {
        PermSet::all()
    }

    #[test]
    fn precedence_not_gt_and_gt_or() {
        let q = parse("action = a OR action = b AND NOT outcome = failed").unwrap();
        let Expr::Or(lhs, rhs) = q.filter.unwrap() else {
            panic!("expected OR at top level");
        };
        assert!(matches!(*lhs, Expr::Compare { .. }));
        let Expr::And(_, r_rhs) = *rhs else {
            panic!("expected AND tighter than OR");
        };
        assert!(matches!(*r_rhs, Expr::Not(_)));
    }

    #[test]
    fn event_query_injects_mandatory_time_bound_and_checks_sensitive_fields() {
        let mut ro = PermSet::empty();
        ro.insert("event.view");

        // Querying command_line without event.view_command_line fails clearly.
        let err =
            parse_and_validate(r#"command_line ~ "secret""#, PqlDomain::Event, &ro).unwrap_err();
        assert_eq!(
            err,
            PqlError::ForbiddenField {
                field: "command_line".to_owned(),
                permission: "event.view_command_line",
            }
        );

        // Query without time bound automatically gets default -7d bound.
        let q = parse_and_validate("decision = block", PqlDomain::Event, &ro).unwrap();
        assert!(q.default_time_bound_applied);
    }

    #[test]
    fn sql_compiler_is_injection_proof() {
        let q = parse_and_validate(
            r#"actor = "alice'; DROP TABLE palisade.admin_audit; --" AND action IN ["policy.publish", "policy.rollback"] AND time >= -24h"#,
            PqlDomain::Audit,
            &all_perms(),
        )
        .unwrap();
        let compiled = compile_sql(&q, PqlDomain::Audit, 1_700_000_000, 2).unwrap();
        assert!(!compiled.where_clause.contains("DROP TABLE"));
        // Compared as in memory: in any case, with either path separator.
        let text = |s: &str| format!("LOWER(REPLACE({s}, '\\', '/'))");
        let actor = format!("{} = {}", text("actor_id"), text("$2"));
        assert!(compiled.where_clause.contains(&actor));
        let action = format!("{} IN ({}, {})", text("action"), text("$3"), text("$4"));
        assert!(compiled.where_clause.contains(&action));
        assert!(
            compiled
                .where_clause
                .contains("occurred_at >= to_timestamp($5)")
        );
        assert_eq!(compiled.params.len(), 4);
    }

    #[test]
    fn complexity_and_regex_caps_enforced() {
        let many = (0..=MAX_PREDICATES)
            .map(|i| format!("action = a{i}"))
            .collect::<Vec<_>>()
            .join(" OR ");
        assert!(matches!(parse(&many), Err(PqlError::ComplexityExceeded(_))));

        let long_re = format!(r#"action ~ "{}""#, "a".repeat(MAX_REGEX_LEN + 1));
        assert!(matches!(
            parse_and_validate(&long_re, PqlDomain::Audit, &all_perms()),
            Err(PqlError::ComplexityExceeded(_))
        ));
    }

    #[test]
    fn in_memory_eval_and_stats_aggregation() {
        let now = 1_700_000_000_i64;
        let recs: Vec<Map<String, Value>> = vec![
            serde_json::from_value(json!({
                "occurred_at": now - 60,
                "decision": "block",
                "file_name": "evil.exe",
                "file_path": r"C:\Users\alice\AppData\evil.exe"
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "occurred_at": now - 120,
                "decision": "block",
                "file_name": "evil.exe",
                "file_path": r"C:\Users\bob\Temp\evil.exe"
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "occurred_at": now - 180,
                "decision": "allow",
                "file_name": "notepad.exe",
                "file_path": r"C:\Windows\System32\notepad.exe"
            }))
            .unwrap(),
        ];

        let q = parse_and_validate(
            r#"decision IN [block, allow] AND file.path ~ "Users/.+/evil\\.exe" | stats count by file.name"#,
            PqlDomain::Event,
            &all_perms(),
        )
        .unwrap();
        let PqlExecResult::Stats { buckets, .. } = execute_in_memory(&q, &recs, now) else {
            panic!("expected stats result");
        };
        assert_eq!(
            buckets,
            vec![StatsBucket {
                key: "evil.exe".to_owned(),
                count: 2
            }]
        );
    }

    #[test]
    fn a_capped_read_in_bucket_order_keeps_what_the_pipeline_wants_first() {
        let bucket = |key: &str, count| StatsBucket {
            key: key.to_owned(),
            count,
        };
        // As a count makes them: most first, then by key.
        let all = vec![
            bucket("b", 3),
            bucket("d", 3),
            bucket("a", 2),
            bucket("c", 1),
            bucket("e", 1),
        ];
        for (sorts, order) in [
            ("", "n DESC, key ASC"),
            ("| sort count", "n ASC, key ASC"),
            ("| sort COUNT", "n ASC, key ASC"),
            ("| sort -count", "n DESC, key ASC"),
            ("| sort action", "key ASC"),
            ("| sort -action", "key DESC"),
            ("| sort -action | sort count", "n ASC, key DESC"),
            ("| sort -action | sort -count", "n DESC, key DESC"),
            ("| sort count | sort -action", "key DESC"),
        ] {
            let q = parse_and_validate(
                &format!("| stats count by action {sorts} | limit 2 | sort -count"),
                PqlDomain::Audit,
                &all_perms(),
            )
            .unwrap();
            let stages: Vec<&PipeStage> = q.pipes[1..].iter().collect();
            assert_eq!(bucket_order_sql(&stages), order, "{sorts}");

            // What the database does with that order and a cap.
            let mut read = all.clone();
            read.sort_by(|a, b| {
                order
                    .split(", ")
                    .map(|term| {
                        let ord = if term.starts_with("n ") {
                            a.count.cmp(&b.count)
                        } else {
                            a.key.cmp(&b.key)
                        };
                        if term.ends_with(" DESC") {
                            ord.reverse()
                        } else {
                            ord
                        }
                    })
                    .fold(std::cmp::Ordering::Equal, std::cmp::Ordering::then)
            });
            read.truncate(2);
            let mut whole = all.clone();
            for stage in stages {
                apply_to_buckets(stage, &mut read);
                apply_to_buckets(stage, &mut whole);
            }
            assert_eq!(read, whole, "{sorts}");
        }
    }

    #[test]
    fn pql_regression_utf8_escapes_delimiters_types_time_bounds_and_pipeline_order() {
        let now = 1_700_000_000_i64;
        // 1. Multi-byte UTF-8 after backslash escape does not panic.
        let utf8_q = parse_and_validate(r#"file.path = "C:\é""#, PqlDomain::Event, &all_perms())
            .expect("utf-8 escape should parse");
        assert!(utf8_q.default_time_bound_applied);

        // 2. Unrecognized operator delimiter returns a Syntax error without looping.
        let err = parse_and_validate("decision ! block", PqlDomain::Event, &all_perms())
            .expect_err("bare '!' should fail");
        assert!(matches!(err, PqlError::Syntax { .. }));

        // 3. Type-invalid operator on integer column is rejected.
        let bad_op = parse_and_validate("seq CONTAINS 1", PqlDomain::Audit, &all_perms())
            .expect_err("CONTAINS on integer must fail");
        assert!(matches!(bad_op, PqlError::TypeMismatch(_)));

        // 4. OR with only one time-bounded branch still injects a mandatory lower time bound.
        let or_q = parse_and_validate(
            "time >= -24h OR decision = block",
            PqlDomain::Event,
            &all_perms(),
        )
        .unwrap();
        assert!(or_q.default_time_bound_applied);

        // 5. SQL IN on timestamp column casts params with to_timestamp().
        let ts_in = parse_and_validate(
            "time IN [-24h, -1h] AND time >= -7d",
            PqlDomain::Event,
            &all_perms(),
        )
        .unwrap();
        let sql = compile_sql(&ts_in, PqlDomain::Event, now, 1).unwrap();
        assert!(
            sql.where_clause.contains("to_timestamp($"),
            "timestamp IN must use to_timestamp: {}",
            sql.where_clause
        );

        // 6. Pipeline order (`| limit 1 | stats count by`), integer sort, and uppercase field names.
        let recs: Vec<Map<String, Value>> = vec![
            serde_json::from_value(json!({ "seq": 10, "action": "a", "occurred_at": now - 10 }))
                .unwrap(),
            serde_json::from_value(json!({ "seq": 2, "action": "b", "occurred_at": now - 20 }))
                .unwrap(),
            serde_json::from_value(json!({ "seq": 3, "action": "a", "occurred_at": now - 30 }))
                .unwrap(),
        ];
        let q_sort =
            parse_and_validate("ACTION = a | sort seq", PqlDomain::Audit, &all_perms()).unwrap();
        let PqlExecResult::Records(sorted) = execute_in_memory(&q_sort, &recs, now) else {
            panic!("expected records");
        };
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0]["seq"], 3);
        assert_eq!(sorted[1]["seq"], 10);

        let q_pipe = parse_and_validate(
            "| sort seq | limit 1 | stats count by action",
            PqlDomain::Audit,
            &all_perms(),
        )
        .unwrap();
        let PqlExecResult::Stats { buckets, .. } = execute_in_memory(&q_pipe, &recs, now) else {
            panic!("expected stats");
        };
        assert_eq!(
            buckets,
            vec![StatsBucket {
                key: "b".to_owned(),
                count: 1
            }]
        );

        // 7. `| stats count by <field> | sort -count` validates, compiles SQL, and sorts buckets.
        let q_stats_sort = parse_and_validate(
            "| stats count by action | sort -count",
            PqlDomain::Audit,
            &all_perms(),
        )
        .unwrap();
        let sql_stats = compile_sql(&q_stats_sort, PqlDomain::Audit, now, 1).unwrap();
        assert_eq!(sql_stats.order_by, Some(("COUNT(*)", true)));
        let PqlExecResult::Stats { buckets, .. } = execute_in_memory(&q_stats_sort, &recs, now)
        else {
            panic!("expected stats");
        };
        assert_eq!(
            buckets,
            vec![
                StatsBucket {
                    key: "a".to_owned(),
                    count: 2
                },
                StatsBucket {
                    key: "b".to_owned(),
                    count: 1
                },
            ]
        );
    }

    #[test]
    fn pql_input_token_in_pipe_param_and_event_lookback_caps_enforced() {
        let perms = all_perms();

        // 1. Input byte length cap (16 KiB).
        let huge = format!("action = \"{}\"", "a".repeat(MAX_QUERY_BYTES));
        assert!(matches!(parse(&huge), Err(PqlError::ComplexityExceeded(_))));

        // 2. Token count cap.
        let many_tokens = "(".repeat(MAX_TOKENS + 1);
        assert!(matches!(
            parse(&many_tokens),
            Err(PqlError::ComplexityExceeded(_))
        ));

        // 3. IN list size cap (100).
        let over_in = format!(
            "decision IN [{}]",
            (0..=MAX_IN_VALUES)
                .map(|i| format!("v{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert!(matches!(
            parse(&over_in),
            Err(PqlError::ComplexityExceeded(_))
        ));

        // 4. Total SQL bind params cap (e.g. 6 IN clauses of 100 values = 600 > MAX_SQL_PARAMS).
        let hundred: String = (0..MAX_IN_VALUES)
            .map(|i| format!("v{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let over_params = (0..6)
            .map(|_| format!("action IN [{hundred}]"))
            .collect::<Vec<_>>()
            .join(" OR ");
        assert!(matches!(
            parse_and_validate(&over_params, PqlDomain::Audit, &perms),
            Err(PqlError::ComplexityExceeded(_))
        ));

        // 5. Pipe stage count cap (10).
        let over_pipes = format!("action = a {}", "| limit 10 ".repeat(MAX_PIPE_STAGES + 1));
        assert!(matches!(
            parse(&over_pipes),
            Err(PqlError::ComplexityExceeded(_))
        ));

        // 6. Bounded max event lookback: time >= 0, time >= -100y, and epoch RFC3339 cannot bypass default bound.
        for wide in [
            "time >= 0",
            "time >= -100y",
            "time >= \"1970-01-01T00:00:00Z\"",
            "time BETWEEN -100y AND now()",
            "time IN [-100y, -1h]",
        ] {
            let q = parse_and_validate(wide, PqlDomain::Event, &perms).unwrap();
            assert!(
                q.default_time_bound_applied,
                "wide bound `{wide}` must not bypass mandatory event lookback"
            );
        }

        // Bounded lookback within 90 days is accepted without injecting the 7-day default.
        let bounded = parse_and_validate("time >= -30d", PqlDomain::Event, &perms).unwrap();
        assert!(!bounded.default_time_bound_applied);
    }
}
