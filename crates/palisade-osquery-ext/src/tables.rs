//! The four read-only Palisade tables and their row generators (#371).
//!
//! Rows are `column -> text` maps, as osquery's extension API carries them.
//! Every cell comes from [`cell`]: strings lose their control characters and
//! are cut to [`MAX_CELL_BYTES`], numbers and booleans are written in decimal,
//! and anything else becomes an empty cell. No table returns more than
//! [`MAX_ROWS`] rows.

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::local::MAX_EVENTS_TAIL_LIMIT;
use serde_json::Value;

use crate::Error;
use crate::ipc::{Answer, ReadRequest, Transport, query};

/// The longest cell, in bytes.
pub const MAX_CELL_BYTES: usize = 4096;
/// The most rows one table returns.
pub const MAX_ROWS: usize = 10_000;
/// The most `path` constraints `palisade_inventory` accepts in one query.
pub const MAX_INVENTORY_PATHS: usize = 64;

/// One generated row.
pub type Row = BTreeMap<&'static str, String>;

/// An osquery column type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    /// `TEXT`.
    Text,
    /// `INTEGER` (32-bit, used for flags).
    Integer,
    /// `BIGINT`.
    BigInt,
}

impl ColumnType {
    /// The osquery type name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "TEXT",
            Self::Integer => "INTEGER",
            Self::BigInt => "BIGINT",
        }
    }
}

/// One column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    /// Column name.
    pub name: &'static str,
    /// Column type.
    pub kind: ColumnType,
    /// What the column holds.
    pub description: &'static str,
}

/// One table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Table {
    /// Table name.
    pub name: &'static str,
    /// What the table holds.
    pub description: &'static str,
    /// Its columns.
    pub columns: &'static [Column],
    /// A column the query must constrain with `=`, if any.
    pub required: Option<&'static str>,
}

const fn col(name: &'static str, kind: ColumnType, description: &'static str) -> Column {
    Column {
        name,
        kind,
        description,
    }
}

use ColumnType::{BigInt, Integer, Text};

/// `palisade_status`.
pub const STATUS: Table = Table {
    name: "palisade_status",
    description: "Palisade agent state, enforcement mode, policy version and health.",
    columns: &[
        col(
            "state",
            Text,
            "Coarse agent state, such as running or degraded.",
        ),
        col(
            "health",
            Text,
            "healthy, degraded or unhealthy from the subsystem checks; empty if unavailable.",
        ),
        col(
            "mode",
            Text,
            "Effective mode: Disabled, Monitor, Audit, Learning or Enforce.",
        ),
        col(
            "policy_version",
            BigInt,
            "Active policy version (0 for the built-in policy).",
        ),
        col(
            "bundle_sha256",
            Text,
            "SHA-256 of the active policy bundle.",
        ),
        col("stale", Integer, "1 if the active policy is stale."),
        col(
            "pending_version",
            BigInt,
            "A newer policy version waiting to activate.",
        ),
    ],
    required: None,
};

/// `palisade_decisions`.
pub const DECISIONS: Table = Table {
    name: "palisade_decisions",
    description: "Recent Palisade allow, block and audit decisions, newest first.",
    columns: &[
        col(
            "recorded_at",
            Text,
            "When the decision was made (RFC 3339 UTC).",
        ),
        col(
            "outcome",
            Text,
            "Decision outcome, such as allow, block or audit.",
        ),
        col("path", Text, "The file the decision was about."),
        col("sha256", Text, "SHA-256 of the file, if computed."),
        col("policy_version", BigInt, "Policy version that decided."),
        col(
            "policy_hash",
            Text,
            "SHA-256 of the policy bundle that decided.",
        ),
        col("rule_id", Text, "The winning rule, if a rule decided."),
        col("rule_name", Text, "The winning rule's name."),
        col(
            "event_id",
            Text,
            "The event ID, if the decision emitted an event.",
        ),
    ],
    required: None,
};

/// `palisade_inventory`.
pub const INVENTORY: Table = Table {
    name: "palisade_inventory",
    description: "Palisade file identity for each path given with `path = '...'`.",
    columns: &[
        col("path", Text, "The file path (required constraint)."),
        col("file_name", Text, "File name."),
        col("extension", Text, "Lowercase extension without the dot."),
        col("size", BigInt, "File size in bytes."),
        col("sha256", Text, "Flat SHA-256 of the content."),
        col(
            "signing_state",
            Text,
            "Overall signing verdict, such as trusted or unsigned.",
        ),
        col("kind", Text, "Content-based file classification."),
    ],
    required: Some("path"),
};

/// `palisade_rules`.
pub const RULES: Table = Table {
    name: "palisade_rules",
    description: "The effective Palisade policy summary, with one row per rule that has hits.",
    columns: &[
        col("policy_version", BigInt, "Active policy version."),
        col("mode", Text, "Effective mode."),
        col(
            "bundle_sha256",
            Text,
            "SHA-256 of the active policy bundle.",
        ),
        col("rule_set_count", BigInt, "Rule sets in the active policy."),
        col("rule_count", BigInt, "Rules in the active policy."),
        col(
            "rule_id",
            Text,
            "A rule with hits; empty on the summary-only row.",
        ),
        col("hits_total", BigInt, "Hits since the counters started."),
        col("last_matched_at", Text, "Last match (RFC 3339 UTC)."),
        col(
            "distinct_objects",
            BigInt,
            "Estimated distinct objects matched.",
        ),
    ],
    required: None,
};

/// Every table the extension registers.
pub const TABLES: &[Table] = &[STATUS, DECISIONS, INVENTORY, RULES];

/// The table called `name`.
#[must_use]
pub fn find(name: &str) -> Option<&'static Table> {
    TABLES.iter().find(|t| t.name == name)
}

/// Equality constraints from the query's `WHERE` clause, `(column, value)`.
pub type Constraints = [(String, String)];

/// Generates the rows of `table`.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for a missing required constraint or too many
/// paths, and any error from the agent query that the table cannot do without.
pub fn generate(
    transport: &mut impl Transport,
    table: &Table,
    constraints: &Constraints,
) -> Result<Vec<Row>, Error> {
    let mut rows = match table.name {
        "palisade_status" => vec![status(transport)?],
        "palisade_decisions" => decisions(transport, constraints)?,
        "palisade_inventory" => inventory(transport, constraints)?,
        "palisade_rules" => rules(transport)?,
        _ => return Err(Error::InvalidArgument("unknown table")),
    };
    rows.truncate(MAX_ROWS);
    Ok(rows)
}

fn json(answer: Answer) -> Result<Value, Error> {
    match answer {
        Answer::Json(v) => Ok(v),
        Answer::State(_) | Answer::Checks(_) => Err(Error::Malformed),
    }
}

/// An optional query: the row still has value without it.
fn optional(result: Result<Answer, Error>) -> Result<Option<Answer>, Error> {
    match result {
        Ok(a) => Ok(Some(a)),
        Err(Error::Denied | Error::Unavailable | Error::Rejected) => Ok(None),
        Err(e) => Err(e),
    }
}

fn status(t: &mut impl Transport) -> Result<Row, Error> {
    let Answer::State(state) = query(t, &ReadRequest::Status)? else {
        return Err(Error::Malformed);
    };
    let health = match optional(query(t, &ReadRequest::Subsystems))? {
        Some(Answer::Checks(checks)) if !checks.is_empty() => {
            if checks.iter().any(|c| c == "fail") {
                "unhealthy"
            } else if checks.iter().any(|c| c == "warn") {
                "degraded"
            } else {
                "healthy"
            }
        }
        _ => "",
    };
    let policy = optional(query(t, &ReadRequest::PolicyShow { rules: false }))?
        .map(json)
        .transpose()?
        .unwrap_or(Value::Null);
    let mut row = Row::new();
    row.insert("state", text(&state));
    row.insert("health", health.to_owned());
    row.insert("mode", cell(&policy["mode"]));
    row.insert("policy_version", cell(&policy["version"]));
    row.insert("bundle_sha256", cell(&policy["bundle_sha256"]));
    row.insert("stale", cell(&policy["stale"]));
    row.insert("pending_version", cell(&policy["pending_version"]));
    Ok(row)
}

/// The single equality value for `column`, if exactly one is given.
fn single<'a>(constraints: &'a Constraints, column: &str) -> Option<&'a str> {
    let mut values = constraints
        .iter()
        .filter(|(c, _)| c == column)
        .map(|(_, v)| v.as_str());
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

fn decisions(t: &mut impl Transport, constraints: &Constraints) -> Result<Vec<Row>, Error> {
    // Push one outcome down to the agent when it is a valid filter; osquery
    // applies every constraint again to the rows it gets back.
    let outcome = single(constraints, "outcome")
        .filter(|o| {
            (1..=64).contains(&o.len())
                && o.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        })
        .unwrap_or_default()
        .to_owned();
    let payload = json(query(
        t,
        &ReadRequest::EventsTail {
            outcome,
            limit: MAX_EVENTS_TAIL_LIMIT,
        },
    )?)?;
    let events = payload["events"].as_array().ok_or(Error::Malformed)?;
    Ok(events
        .iter()
        .take(MAX_ROWS)
        .map(|e| {
            let mut row = Row::new();
            for name in DECISIONS.columns.iter().map(|c| c.name) {
                row.insert(name, cell(&e[name]));
            }
            row
        })
        .collect())
}

fn inventory(t: &mut impl Transport, constraints: &Constraints) -> Result<Vec<Row>, Error> {
    let mut paths: BTreeSet<&str> = BTreeSet::new();
    for (col, val) in constraints {
        if col != "path" {
            continue;
        }
        paths.insert(val.as_str());
        if paths.len() > MAX_INVENTORY_PATHS {
            return Err(Error::InvalidArgument(
                "palisade_inventory accepts at most 64 paths per query",
            ));
        }
    }
    if paths.is_empty() {
        return Err(Error::InvalidArgument(
            "palisade_inventory needs a `path = '...'` constraint",
        ));
    }
    let mut rows = Vec::with_capacity(paths.len());
    for path in paths {
        let request = ReadRequest::Identity {
            path: path.to_owned(),
        };
        // A path the agent cannot read has no row, as in osquery's `hash`.
        let id = match optional(query(t, &request))? {
            Some(answer) => json(answer)?,
            None => continue,
        };
        let computed = |field: &str| -> &Value {
            let f = &id[field];
            if f["status"] == "computed" {
                &f["value"]
            } else {
                &Value::Null
            }
        };
        let mut row = Row::new();
        row.insert("path", text(path));
        row.insert("file_name", cell(&id["name"]["file_name"]));
        row.insert("extension", cell(&id["name"]["extension"]));
        row.insert("size", cell(computed("size")));
        row.insert("sha256", cell(&computed("hashes")["sha256"]));
        row.insert("signing_state", cell(&computed("signing_state")["state"]));
        row.insert("kind", cell(&computed("kind")["kind"]));
        rows.push(row);
    }
    Ok(rows)
}

fn rules(t: &mut impl Transport) -> Result<Vec<Row>, Error> {
    let policy = json(query(t, &ReadRequest::PolicyShow { rules: true })?)?;
    let counters = optional(query(t, &ReadRequest::RulesCounters))?
        .map(json)
        .transpose()?
        .unwrap_or(Value::Null);
    let mut summary = Row::new();
    summary.insert("policy_version", cell(&policy["version"]));
    summary.insert("mode", cell(&policy["mode"]));
    summary.insert("bundle_sha256", cell(&policy["bundle_sha256"]));
    summary.insert("rule_set_count", cell(&policy["rule_set_count"]));
    summary.insert("rule_count", cell(&policy["rule_count"]));
    let hits = counters["counters"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    if hits.is_empty() {
        for name in [
            "rule_id",
            "hits_total",
            "last_matched_at",
            "distinct_objects",
        ] {
            summary.insert(name, String::new());
        }
        return Ok(vec![summary]);
    }
    Ok(hits
        .iter()
        .take(MAX_ROWS)
        .map(|h| {
            let mut row = summary.clone();
            for name in [
                "rule_id",
                "hits_total",
                "last_matched_at",
                "distinct_objects",
            ] {
                row.insert(name, cell(&h[name]));
            }
            row
        })
        .collect())
}

/// `s` without control characters, cut to [`MAX_CELL_BYTES`] on a
/// character boundary.
#[must_use]
pub fn text(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_CELL_BYTES));
    for ch in s.chars().filter(|c| !c.is_control()) {
        if out.len() + ch.len_utf8() > MAX_CELL_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// One JSON value as a cell: strings through [`text`], numbers in decimal,
/// booleans as `1` or `0`, and anything else empty.
#[must_use]
pub fn cell(v: &Value) -> String {
    match v {
        Value::String(s) => text(s),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => u8::from(*b).to_string(),
        Value::Null | Value::Array(_) | Value::Object(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::local::{Outcome, Reply, Request, Row as WireRow};

    /// Answers each verb from a fixed table and records what was asked.
    #[derive(Default)]
    struct Agent {
        replies: BTreeMap<&'static str, Reply>,
        asked: Vec<Request>,
    }

    impl Agent {
        fn with(mut self, verb: &'static str, reply: Reply) -> Self {
            self.replies.insert(verb, reply);
            self
        }
    }

    impl Transport for Agent {
        fn round_trip(&mut self, frame: &[u8]) -> std::io::Result<Vec<u8>> {
            let req = Request::decode_frame(frame).unwrap();
            assert!(!req.is_mutating());
            let reply = self
                .replies
                .get(req.verb_name())
                .cloned()
                .unwrap_or_else(|| Reply::empty(Outcome::Unavailable));
            self.asked.push(req);
            Ok(reply.encode_frame().unwrap())
        }
    }

    fn state(s: &str) -> Reply {
        Reply {
            state: s.into(),
            ..Reply::empty(Outcome::Ok)
        }
    }

    fn checks(statuses: &[&str]) -> Reply {
        Reply {
            subsystems: statuses
                .iter()
                .enumerate()
                .map(|(i, s)| WireRow {
                    name: format!("sub{i}"),
                    status: (*s).into(),
                    restarts: 0,
                })
                .collect(),
            ..state("running")
        }
    }

    fn json_reply(v: &Value) -> Reply {
        Reply::json_ok(v.to_string())
    }

    fn policy() -> Value {
        serde_json::json!({
            "version": 42,
            "bundle_sha256": "ab".repeat(32),
            "mode": "Enforce",
            "stale": false,
            "pending_version": null,
            "rule_set_count": 2,
            "rule_count": 7,
        })
    }

    #[test]
    fn every_table_has_unique_columns_and_a_known_required_column() {
        for t in TABLES {
            let mut names: Vec<_> = t.columns.iter().map(|c| c.name).collect();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), t.columns.len(), "{}", t.name);
            if let Some(r) = t.required {
                assert!(names.contains(&r), "{}", t.name);
            }
            assert!(t.name.starts_with("palisade_"));
            assert_eq!(find(t.name), Some(t));
        }
        assert_eq!(find("processes"), None);
    }

    #[test]
    fn status_combines_state_health_and_policy() {
        let mut agent = Agent::default()
            .with("status", state("running"))
            .with("subsystems", checks(&["ok", "warn"]))
            .with("policy_show", json_reply(&policy()));
        let rows = generate(&mut agent, &STATUS, &[]).unwrap();
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r["state"], "running");
        assert_eq!(r["health"], "degraded");
        assert_eq!(r["mode"], "Enforce");
        assert_eq!(r["policy_version"], "42");
        assert_eq!(r["stale"], "0");
        assert_eq!(r["pending_version"], "");
        for c in STATUS.columns {
            assert!(r.contains_key(c.name), "{}", c.name);
        }
    }

    #[test]
    fn status_survives_privileged_queries_being_denied() {
        let mut agent = Agent::default()
            .with("status", state("degraded"))
            .with("subsystems", Reply::empty(Outcome::Denied))
            .with("policy_show", Reply::empty(Outcome::Denied));
        let rows = generate(&mut agent, &STATUS, &[]).unwrap();
        assert_eq!(rows[0]["state"], "degraded");
        assert_eq!(rows[0]["health"], "");
        assert_eq!(rows[0]["mode"], "");
        let mut agent = Agent::default()
            .with("status", state("running"))
            .with("subsystems", checks(&["ok", "fail"]));
        assert_eq!(
            generate(&mut agent, &STATUS, &[]).unwrap()[0]["health"],
            "unhealthy"
        );
        // Empty subsystem check list must report unavailable (""), not "healthy".
        let mut agent = Agent::default()
            .with("status", state("running"))
            .with("subsystems", checks(&[]));
        assert_eq!(generate(&mut agent, &STATUS, &[]).unwrap()[0]["health"], "");
    }

    #[test]
    fn status_fails_cleanly_without_the_agent_state() {
        let mut agent = Agent::default().with("status", Reply::empty(Outcome::Denied));
        assert!(matches!(
            generate(&mut agent, &STATUS, &[]),
            Err(Error::Denied)
        ));
    }

    #[test]
    fn decisions_map_trace_records_and_push_down_one_outcome() {
        let events = serde_json::json!({
            "filter": "block",
            "count": 1,
            "events": [{
                "event_id": "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
                "recorded_at": "2026-12-01T10:00:00.000000Z",
                "path": "C:\\Tools\\lab\u{0007}.exe",
                "path_normalised": "c:/tools/lab.exe",
                "sha256": "cd".repeat(32),
                "policy_version": 42,
                "policy_hash": null,
                "outcome": "block",
                "rule_id": "r-1",
                "rule_name": "Block lab tools",
                "trace": {"steps": []},
            }],
        });
        let mut agent = Agent::default().with("events_tail", json_reply(&events));
        let rows = generate(
            &mut agent,
            &DECISIONS,
            &[("outcome".into(), "block".into())],
        )
        .unwrap();
        assert_eq!(
            agent.asked,
            [Request::EventsTail {
                event_type: "block".into(),
                limit: MAX_EVENTS_TAIL_LIMIT
            }]
        );
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(
            r["path"], "C:\\Tools\\lab.exe",
            "control characters dropped"
        );
        assert_eq!(r["outcome"], "block");
        assert_eq!(r["policy_version"], "42");
        assert_eq!(r["policy_hash"], "");
        assert_eq!(r["rule_name"], "Block lab tools");
        assert!(!r.contains_key("trace"));

        // Two outcomes, or one the protocol refuses, are left to osquery.
        for constraints in [
            vec![
                ("outcome".to_owned(), "allow".to_owned()),
                ("outcome".to_owned(), "block".to_owned()),
            ],
            vec![("outcome".to_owned(), "x y".to_owned())],
        ] {
            let mut agent = Agent::default().with(
                "events_tail",
                json_reply(&serde_json::json!({"events": []})),
            );
            assert!(
                generate(&mut agent, &DECISIONS, &constraints)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                agent.asked,
                [Request::EventsTail {
                    event_type: String::new(),
                    limit: MAX_EVENTS_TAIL_LIMIT
                }]
            );
        }
    }

    #[test]
    fn decisions_refuse_a_payload_without_events() {
        let mut agent =
            Agent::default().with("events_tail", json_reply(&serde_json::json!({"count": 0})));
        assert!(matches!(
            generate(&mut agent, &DECISIONS, &[]),
            Err(Error::Malformed)
        ));
    }

    fn identity() -> Value {
        serde_json::json!({
            "schema": "fileid.v1",
            "path": "C:\\Windows\\notepad.exe",
            "name": {"file_name": "notepad.exe", "extension": "exe", "stream": null},
            "size": {"status": "computed", "value": 4096},
            "hashes": {"status": "computed", "value": {"sha256": "ef".repeat(32)}},
            "signing_state": {"status": "computed", "value": {"state": "trusted"}},
            "kind": {"status": "not_requested"},
        })
    }

    #[test]
    fn inventory_needs_a_path_and_bounds_the_paths() {
        let mut agent = Agent::default();
        assert!(matches!(
            generate(&mut agent, &INVENTORY, &[]),
            Err(Error::InvalidArgument(_))
        ));
        let many: Vec<_> = (0..=MAX_INVENTORY_PATHS)
            .map(|i| ("path".to_owned(), format!("C:\\f{i}")))
            .collect();
        assert!(matches!(
            generate(&mut agent, &INVENTORY, &many),
            Err(Error::InvalidArgument(_))
        ));
        assert!(agent.asked.is_empty());
    }

    #[test]
    fn inventory_reads_identity_fields_and_skips_unreadable_paths() {
        let mut agent = Agent::default().with("identity", json_reply(&identity()));
        let constraints = [
            ("path".to_owned(), "C:\\Windows\\notepad.exe".to_owned()),
            ("path".to_owned(), "C:\\Windows\\notepad.exe".to_owned()),
        ];
        let rows = generate(&mut agent, &INVENTORY, &constraints).unwrap();
        assert_eq!(agent.asked.len(), 1, "duplicate paths are asked once");
        let r = &rows[0];
        assert_eq!(r["file_name"], "notepad.exe");
        assert_eq!(r["size"], "4096");
        assert_eq!(r["sha256"], "ef".repeat(32));
        assert_eq!(r["signing_state"], "trusted");
        assert_eq!(r["kind"], "", "not computed");

        let mut agent = Agent::default().with("identity", Reply::empty(Outcome::Unavailable));
        assert!(
            generate(&mut agent, &INVENTORY, &constraints[..1])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rules_has_a_summary_row_or_one_row_per_rule_with_hits() {
        let counters = serde_json::json!({
            "policy_version": 42,
            "counters": [
                {"rule_id": "r-1", "hits_total": 5, "last_matched_at": "2026-12-01T10:00:00.000000Z", "distinct_objects": 2, "sketch": "00"},
                {"rule_id": "r-2", "hits_total": 1, "last_matched_at": null, "distinct_objects": 1, "sketch": "00"},
            ],
        });
        let mut agent = Agent::default()
            .with("policy_show", json_reply(&policy()))
            .with("rules_counters", json_reply(&counters));
        let rows = generate(&mut agent, &RULES, &[]).unwrap();
        assert_eq!(
            agent.asked[0],
            Request::PolicyShow {
                rules: true,
                version_only: false
            }
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["rule_id"], "r-1");
        assert_eq!(rows[0]["hits_total"], "5");
        assert_eq!(rows[0]["rule_count"], "7");
        assert_eq!(rows[1]["last_matched_at"], "");
        for c in RULES.columns {
            assert!(rows[1].contains_key(c.name), "{}", c.name);
        }

        let mut agent = Agent::default().with("policy_show", json_reply(&policy()));
        let rows = generate(&mut agent, &RULES, &[]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["rule_id"], "");
        assert_eq!(rows[0]["mode"], "Enforce");
    }

    #[test]
    fn cells_are_bounded_and_clean() {
        let long = "é".repeat(MAX_CELL_BYTES);
        let t = text(&long);
        assert!(t.len() <= MAX_CELL_BYTES);
        assert!(long.starts_with(&t));
        assert_eq!(text("a\r\nb\u{1b}[31mc"), "ab[31mc");
        assert_eq!(cell(&serde_json::json!(true)), "1");
        assert_eq!(cell(&serde_json::json!(-3)), "-3");
        assert_eq!(cell(&serde_json::json!({"a": 1})), "");
        assert_eq!(cell(&serde_json::json!([1])), "");
    }
}
