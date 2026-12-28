//! The events agents uploaded, as the console searches them.
//!
//! Searches run in Postgres over `palisade.agent_event`. Dashboards and
//! reports, which look at many events for every page, use a window of recent
//! events in memory (`Window`).

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use sqlx::types::Uuid;

use super::FleetLink;
use crate::db::{Database, DbError, TenantScope};
use crate::mgmt::MgmtState;
use crate::mgmt::api::EventSearchResponse;
use crate::mgmt::pql::{
    self, CompareOp, Expr, Literal, PipeStage, PqlDomain, PqlError, SqlParam, StatsBucket,
};
use crate::mgmt::rbac::{PermSet, redact_record_fields};

/// The most events one search returns.
pub const MAX_ROWS: usize = 10_000;
/// How long a search may run in the database.
const SEARCH_TIMEOUT: &str = "15s";
/// Events that the windows of all tenants hold together.
const WINDOW_EVENTS: usize = 40_000;
/// How far back a window goes.
const WINDOW_SECS: i64 = 30 * 86_400;
/// How old a window may be.
const WINDOW_FRESH_FOR: Duration = Duration::from_secs(3);

/// The event columns that [`pql`] names. `$1` is the tenant, and `$2` the
/// earliest time in microseconds, which the index needs.
const COLUMNS: &str = "
    SELECT a.tenant_id::text AS tenant_id, a.device_id, a.group_id, a.envelope, a.event_micros,
        to_timestamp(a.event_micros / 1000000.0) AS occurred_at,
        d.hostname AS computer_name, g.name AS computer_group,
        j #>> '{user,name}' AS user_name, j #>> '{user,sid}' AS user_sid,
        CASE j ->> 'outcome' WHEN 'blocked' THEN 'block' WHEN 'allowed' THEN 'allow'
            WHEN 'audited' THEN 'would_block' ELSE j ->> 'outcome' END AS decision,
        j ->> 'mode' AS mode, j ->> 'event_type' AS event_type,
        f.path AS file_path, regexp_replace(f.path, '^.*[\\\\/]', '') AS file_name,
        j #>> '{file,hashes,sha256}' AS file_sha256,
        j #>> '{file,signers,0,publisher}' AS file_publisher,
        CASE WHEN jsonb_array_length(j #> '{file,signers}') > 0 THEN true END AS file_signed,
        (j #>> '{file,size}')::bigint AS file_size,
        CASE WHEN j #>> '{source,kind}' = 'os_code_integrity'
            THEN COALESCE(j #>> '{process,image_path_normalised}', j #>> '{process,image_path}')
            ELSE COALESCE(j #>> '{process,parent,image_path_normalised}',
                j #>> '{process,parent,image_path}') END AS parent_path,
        j #>> '{process,cmdline}' AS command_line,
        j #>> '{policy,rule_id}' AS rule_id, j #>> '{policy,id}' AS policy_id,
        (j #>> '{policy,version}')::bigint AS policy_revision,
        (j #>> '{user,elevated}')::boolean AS elevated
    FROM palisade.agent_event a
    JOIN palisade.device d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
    LEFT JOIN palisade.computer_group g ON g.tenant_id = a.tenant_id AND g.id = a.group_id
    CROSS JOIN LATERAL (SELECT a.envelope::jsonb AS j) e
    CROSS JOIN LATERAL (SELECT COALESCE(j #>> '{file,path_normalised}', j #>> '{file,path}',
        j #>> '{script,path}', CASE j ->> 'event_type' WHEN 'process.created' THEN
            COALESCE(j #>> '{process,image_path_normalised}', j #>> '{process,image_path}') END) AS path) f
    WHERE a.tenant_id = $1 AND a.event_micros >= $2";

/// Why a search failed.
#[derive(Debug)]
pub enum SearchError {
    /// The query is not valid, or not allowed.
    Query(PqlError),
    /// The database could not answer.
    Db(DbError),
}

impl std::fmt::Display for SearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Query(e) => e.fmt(f),
            Self::Db(_) => f.write_str(
                "The events could not be searched in time. Narrow the time range or the query.",
            ),
        }
    }
}

impl From<PqlError> for SearchError {
    fn from(e: PqlError) -> Self {
        Self::Query(e)
    }
}

impl From<sqlx::Error> for SearchError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e.into())
    }
}

impl From<DbError> for SearchError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

/// The earliest second that can satisfy `expr`, if it sets one.
fn earliest(expr: &Expr, now: i64) -> Option<i64> {
    let secs = |field: &str, value: &Literal| {
        (field.eq_ignore_ascii_case("time") || field.eq_ignore_ascii_case("occurred_at"))
            .then(|| pql::resolve_timestamp_literal(value, now))
            .flatten()
    };
    match expr {
        Expr::And(a, b) => earliest(a, now).max(earliest(b, now)),
        Expr::Or(a, b) => Some(earliest(a, now)?.min(earliest(b, now)?)),
        Expr::Compare {
            field,
            op: CompareOp::Ge | CompareOp::Gt | CompareOp::Eq,
            value,
        }
        | Expr::Between {
            field, low: value, ..
        } => secs(field, value),
        Expr::In { field, values } if !values.is_empty() => {
            let mut min_ts = i64::MAX;
            for value in values {
                min_ts = min_ts.min(secs(field, value)?);
            }
            Some(min_ts)
        }
        _ => None,
    }
}

fn str_at<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    v.pointer(path)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// An uploaded event with the field names the console and its queries use.
pub(crate) fn record(
    event: &Value,
    device: &str,
    hostname: &str,
    group: Option<(&str, &str)>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let mut put = |keys: &[&str], value: Option<Value>| {
        if let Some(value) = value {
            for key in keys {
                out.insert((*key).to_owned(), value.clone());
            }
        }
    };
    let text = |path: &str| str_at(event, path).map(|s| json!(s));
    put(&["id"], text("/event_id"));
    put(&["occurred_at", "time"], text("/ts"));
    put(&["computer", "hostname"], Some(json!(hostname)));
    put(&["computer_id", "device_id"], Some(json!(device)));
    if let Some((id, name)) = group {
        put(&["group_id"], Some(json!(id)));
        put(&["computer_group"], Some(json!(name)));
    }
    put(&["tenant"], text("/tenant_id"));
    put(&["user", "user_name"], text("/user/name"));
    put(&["user_sid"], text("/user/sid"));
    let decision = str_at(event, "/outcome").map(|o| match o {
        "blocked" => "block",
        "allowed" => "allow",
        "audited" => "would_block",
        other => other,
    });
    put(&["decision", "outcome"], decision.map(|d| json!(d)));
    put(&["mode"], text("/mode"));
    put(&["event_type"], text("/event_type"));
    put(&["description"], text("/description"));
    let path = str_at(event, "/file/path_normalised")
        .or_else(|| str_at(event, "/file/path"))
        .or_else(|| str_at(event, "/script/path"))
        // Without a policy nothing is decided about the file, but it did start.
        .or_else(|| {
            (str_at(event, "/event_type") == Some("process.created")).then_some(())?;
            str_at(event, "/process/image_path_normalised")
                .or_else(|| str_at(event, "/process/image_path"))
        });
    put(&["file", "file.path", "file_path"], path.map(|p| json!(p)));
    put(
        &["file.name", "file_name"],
        path.and_then(|p| p.rsplit(['\\', '/']).next())
            .map(|n| json!(n)),
    );
    put(
        &["sha256", "file.sha256", "file_sha256"],
        text("/file/hashes/sha256"),
    );
    put(
        &["publisher", "file.publisher"],
        text("/file/signers/0/publisher"),
    );
    // An event without signers does not say that the file has none.
    let signed = event
        .pointer("/file/signers")
        .and_then(Value::as_array)
        .is_some_and(|s| !s.is_empty());
    put(&["file.signed"], signed.then_some(json!(true)));
    put(&["file.size"], event.pointer("/file/size").cloned());
    // When the OS stops a program, the process it names is the one that tried
    // to start it.
    let parent = if str_at(event, "/source/kind") == Some("os_code_integrity") {
        text("/process/image_path_normalised").or_else(|| text("/process/image_path"))
    } else {
        text("/process/parent/image_path_normalised").or_else(|| text("/process/parent/image_path"))
    };
    put(&["parent", "parent.path"], parent);
    put(&["command_line"], text("/process/cmdline"));
    put(&["rule.id", "rule_id"], text("/policy/rule_id"));
    put(
        &["rule"],
        text("/policy/rule_name").or_else(|| text("/policy/rule_id")),
    );
    put(&["policy.id"], text("/policy/id"));
    put(
        &["policy_revision", "policy.revision"],
        event.pointer("/policy/version").cloned(),
    );
    put(&["elevated"], event.pointer("/user/elevated").cloned());
    out
}

#[derive(sqlx::FromRow)]
struct Row {
    device_id: Uuid,
    group_id: Option<Uuid>,
    computer_name: String,
    computer_group: Option<String>,
    envelope: String,
}

impl Row {
    fn record(&self) -> Option<Map<String, Value>> {
        let event: Value = serde_json::from_str(&self.envelope).ok()?;
        let group = self.group_id.map(|g| g.to_string());
        Some(record(
            &event,
            &self.device_id.to_string(),
            &self.computer_name,
            group.as_deref().zip(self.computer_group.as_deref()),
        ))
    }
}

async fn begin(db: &Database, tenant: Uuid) -> Result<crate::db::TenantTx, DbError> {
    let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
    sqlx::query("SELECT pg_catalog.set_config('statement_timeout', $1, true)")
        .bind(SEARCH_TIMEOUT)
        .execute(tx.conn())
        .await?;
    Ok(tx)
}

macro_rules! bind_all {
    ($query:expr, $params:expr) => {{
        let mut query = $query;
        for p in $params {
            query = match p {
                SqlParam::Text(s) => query.bind(s),
                SqlParam::Int(n) => query.bind(n),
                SqlParam::Bool(b) => query.bind(b),
                #[allow(clippy::cast_precision_loss)]
                SqlParam::TimestampSecs(s) => query.bind(s as f64),
            };
        }
        query
    }};
}

/// The query for the buckets of a count, one more than `keep` so that the
/// caller can tell if there are others. `top` chooses its buckets before the
/// `stages` after it sort them; without it the cap must respect their order.
///
/// `column` comes from the static field table and `where_clause` from
/// [`pql::compile_sql`], so no text of the query is in it.
fn bucket_sql(
    column: &'static str,
    where_clause: &str,
    top: bool,
    stages: &[&PipeStage],
    keep: usize,
) -> String {
    let order = pql::bucket_order_sql(if top { &[] } else { stages });
    // "C" compares bytes, as sorting the buckets in memory does.
    format!(
        "SELECT COALESCE({column}::text, '') COLLATE \"C\" AS key, count(*) AS n
         FROM ({COLUMNS}) ev
         WHERE {where_clause} GROUP BY 1 ORDER BY {order} LIMIT {}",
        keep.saturating_add(1)
    )
}

async fn search(
    db: &Database,
    tenant: Uuid,
    text: &str,
    perms: &PermSet,
    now: i64,
    max_rows: usize,
) -> Result<EventSearchResponse, SearchError> {
    let parsed = pql::parse_and_validate(text, PqlDomain::Event, perms)?;
    let compiled = pql::compile_sql(&parsed, PqlDomain::Event, now, 3)?;
    let since = parsed
        .filter
        .as_ref()
        .and_then(|f| earliest(f, now))
        .unwrap_or(0)
        .saturating_mul(1_000_000);
    let limit = compiled.limit.unwrap_or(max_rows).min(max_rows);
    let mut tx = begin(db, tenant).await?;
    let response = if let Some(column) = compiled.group_by_column {
        // The stages after the count apply to its buckets.
        let (mut field, mut top, mut stages) = (None, None, Vec::new());
        for stage in &parsed.pipes {
            match stage {
                PipeStage::StatsCountBy { field: f } => {
                    (field, top) = (Some(f.clone()), None);
                    stages.clear();
                }
                PipeStage::Top { field: f, limit } => {
                    (field, top) = (Some(f.clone()), Some(*limit));
                    stages.clear();
                }
                other if field.is_some() => stages.push(other),
                _ => {}
            }
        }
        let keep = top.unwrap_or(max_rows).min(max_rows);
        let sql = bucket_sql(column, &compiled.where_clause, top.is_some(), &stages, keep);
        let query = sqlx::query_as::<_, (String, i64)>(sqlx::AssertSqlSafe(sql))
            .bind(tenant)
            .bind(since);
        let rows = bind_all!(query, compiled.params)
            .fetch_all(tx.conn())
            .await?;
        let truncated = top.is_none() && rows.len() > keep;
        let mut buckets: Vec<StatsBucket> = rows
            .into_iter()
            .take(keep)
            .map(|(key, n)| StatsBucket {
                key,
                count: u64::try_from(n).unwrap_or(0),
            })
            .collect();
        for stage in stages {
            pql::apply_to_buckets(stage, &mut buckets);
        }
        EventSearchResponse {
            items: Vec::new(),
            total: buckets.len(),
            stats: Some(buckets),
            stats_field: field,
            default_time_bound_applied: compiled.default_time_bound_applied,
            truncated,
        }
    } else {
        let (column, desc) = compiled.order_by.unwrap_or(("occurred_at", true));
        let direction = if desc { "DESC" } else { "ASC" };
        let sql = format!(
            "SELECT device_id, group_id, computer_name, computer_group, envelope
             FROM ({COLUMNS}) ev WHERE {} ORDER BY {column} {direction} NULLS LAST LIMIT {}",
            compiled.where_clause,
            limit.saturating_add(1)
        );
        let query = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(sql))
            .bind(tenant)
            .bind(since);
        let mut rows = bind_all!(query, compiled.params)
            .fetch_all(tx.conn())
            .await?;
        let truncated = compiled.limit.is_none() && rows.len() > limit;
        rows.truncate(limit);
        let items: Vec<Value> = rows
            .iter()
            .filter_map(Row::record)
            .map(|mut r| {
                redact_record_fields(&mut r, perms);
                Value::Object(r)
            })
            .collect();
        EventSearchResponse {
            total: items.len(),
            items,
            stats: None,
            stats_field: None,
            default_time_bound_applied: compiled.default_time_bound_applied,
            truncated,
        }
    };
    tx.commit().await?;
    Ok(response)
}

async fn by_id(
    db: &Database,
    tenant: Uuid,
    id: &str,
) -> Result<Option<Map<String, Value>>, DbError> {
    // The ID holds the time it was made, near the event's own.
    let Ok(uuid) = id.parse::<palisade_proto::events::Uuid7>() else {
        return Ok(None);
    };
    let millis = uuid.as_bytes()[..6]
        .iter()
        .fold(0_i64, |acc, b| (acc << 8) | i64::from(*b));
    let around = 2 * 86_400 * 1_000_000_i64;
    let at = millis.saturating_mul(1000);
    let mut tx = begin(db, tenant).await?;
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT device_id, group_id, computer_name, computer_group, envelope FROM ({COLUMNS}) ev
         WHERE event_micros <= $3 AND envelope::jsonb ->> 'event_id' = $4 LIMIT 1"
    )))
    .bind(tenant)
    .bind(at.saturating_sub(around))
    .bind(at.saturating_add(around))
    .bind(id)
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(row.and_then(|r| r.record()))
}

/// Recent events in memory, for pages that summarise them.
#[derive(Debug, Default)]
pub(super) struct Window {
    refreshed: Option<Instant>,
    /// Per tenant: the latest receipt time read, and what was read near it.
    read: BTreeMap<Uuid, (i64, HashSet<(Uuid, String)>)>,
}

#[derive(sqlx::FromRow)]
struct WindowRow {
    device_id: Uuid,
    seq: String,
    received_micros: i64,
    group_id: Option<Uuid>,
    computer_name: String,
    computer_group: Option<String>,
    envelope: String,
}

/// Batches commit out of order, so a refresh reads this far back again.
const OVERLAP_MICROS: i64 = 120 * 1_000_000;

impl FleetLink {
    /// Adds the events that arrived since the last call to the windows.
    pub(in crate::mgmt) async fn refresh_events(&self, state: &MgmtState) -> Result<(), DbError> {
        let Some(pg) = self.service.postgres() else {
            return Ok(());
        };
        let mut window = self.window.lock().await;
        if window
            .refreshed
            .is_some_and(|at| at.elapsed() < WINDOW_FRESH_FOR)
        {
            return Ok(());
        }
        let tenants: Vec<Uuid> = state
            .tenants
            .list_all()
            .iter()
            .filter_map(|t| t.id.parse().ok())
            .collect();
        let cap = (WINDOW_EVENTS / tenants.len().max(1)).max(500);
        let now = self.service.now().unix_micros();
        let oldest = now.saturating_sub(WINDOW_SECS * 1_000_000);
        for tenant in tenants {
            let (last, seen) = window.read.entry(tenant).or_default();
            let from = last.saturating_sub(OVERLAP_MICROS);
            let mut tx = begin(pg.db(), tenant).await?;
            let rows: Vec<WindowRow> = sqlx::query_as(
                "SELECT a.device_id, a.seq::text AS seq, a.received_micros, a.group_id,
                        d.hostname AS computer_name, g.name AS computer_group, a.envelope
                 FROM palisade.agent_event a
                 JOIN palisade.device d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
                 LEFT JOIN palisade.computer_group g
                     ON g.tenant_id = a.tenant_id AND g.id = a.group_id
                 WHERE a.tenant_id = $1 AND a.event_micros >= $2 AND a.received_micros > $3
                 ORDER BY a.event_micros DESC LIMIT $4",
            )
            .bind(tenant)
            .bind(oldest)
            .bind(from)
            .bind(i64::try_from(cap).unwrap_or(i64::MAX))
            .fetch_all(tx.conn())
            .await?;
            tx.commit().await?;
            let mut fresh = Vec::new();
            let mut near = HashSet::new();
            for row in rows {
                *last = (*last).max(row.received_micros);
                let key = (row.device_id, row.seq.clone());
                let known = seen.contains(&key);
                near.insert(key);
                if known {
                    continue;
                }
                let row = Row {
                    device_id: row.device_id,
                    group_id: row.group_id,
                    computer_name: row.computer_name,
                    computer_group: row.computer_group,
                    envelope: row.envelope,
                };
                fresh.extend(row.record());
            }
            *seen = near;
            fresh.reverse();
            state.events.extend_window(&tenant.to_string(), fresh, cap);
        }
        window.refreshed = Some(Instant::now());
        Ok(())
    }
}

impl MgmtState {
    pub(super) fn event_db(&self) -> Option<Database> {
        Some(self.fleet.get()?.service.postgres()?.db().clone())
    }

    /// Searches a tenant's events: in the database once devices are
    /// connected, otherwise in memory.
    ///
    /// # Errors
    ///
    /// If the query is not valid, or the database cannot answer in time.
    pub async fn search_events(
        &self,
        tenant: &str,
        query: &str,
        perms: &PermSet,
    ) -> Result<EventSearchResponse, SearchError> {
        self.search_events_up_to(tenant, query, perms, MAX_ROWS)
            .await
    }

    /// As [`Self::search_events`], for an export that takes up to `max_rows`
    /// events. The answer says if there are more.
    ///
    /// # Errors
    ///
    /// As [`Self::search_events`].
    pub async fn search_events_up_to(
        &self,
        tenant: &str,
        query: &str,
        perms: &PermSet,
        max_rows: usize,
    ) -> Result<EventSearchResponse, SearchError> {
        let now = self.now_secs();
        match (self.event_db(), tenant.parse()) {
            (Some(db), Ok(tenant)) => search(&db, tenant, query, perms, now, max_rows).await,
            _ => {
                let mut found = self.events.search(tenant, query, perms, now)?;
                found.truncated |= found.items.len() > max_rows;
                found.items.truncate(max_rows);
                Ok(found)
            }
        }
    }

    /// Whether any uploaded event names a user or device, by name or ID.
    ///
    /// # Errors
    ///
    /// If the database cannot answer.
    #[doc(hidden)]
    pub async fn fleet_events_match(
        &self,
        tenant: &str,
        kind: &str,
        subject: &str,
    ) -> Result<bool, DbError> {
        let (Some(db), Ok(tenant)) = (self.event_db(), tenant.parse()) else {
            return Ok(false);
        };
        let filter = if kind == "device" {
            "lower(computer_name) = lower($3) OR device_id::text = lower($3)"
        } else {
            "lower(user_name) = lower($3) OR lower(user_sid) = lower($3)"
        };
        let mut tx = begin(&db, tenant).await?;
        let (found,): (bool,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM ({COLUMNS}) ev WHERE {filter})"
        )))
        .bind(tenant)
        .bind(0_i64)
        .bind(subject)
        .fetch_one(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(found)
    }

    /// One event by its ID.
    ///
    /// # Errors
    ///
    /// If the database cannot answer.
    pub async fn event_by_id(
        &self,
        tenant: &str,
        id: &str,
        perms: &PermSet,
    ) -> Result<Option<Map<String, Value>>, DbError> {
        let (Some(db), Ok(tenant)) = (self.event_db(), tenant.parse()) else {
            return Ok(self.events.get(tenant, id, perms));
        };
        Ok(by_id(&db, tenant, id).await?.map(|mut r| {
            redact_record_fields(&mut r, perms);
            r
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_bound_is_found_only_where_every_match_obeys_it() {
        let now = 1_000_000;
        let since = |q: &str| {
            let q = pql::parse_and_validate(q, PqlDomain::Event, &PermSet::all()).unwrap();
            earliest(q.filter.as_ref().unwrap(), now)
        };
        assert_eq!(since("time >= -1h"), Some(now - 3600));
        assert_eq!(
            since("decision = block AND (time >= -1h OR time >= -2h)"),
            Some(now - 7200)
        );
        assert_eq!(
            since("time >= -2h AND time >= -1h AND NOT decision = allow"),
            Some(now - 3600)
        );
        assert_eq!(since("TIME >= -1h"), Some(now - 3600));
        assert_eq!(since("OCCURRED_AT >= -2h"), Some(now - 7200));
        assert_eq!(since("time IN [-2h, -1h]"), Some(now - 7200));
    }

    #[test]
    fn the_bucket_cap_keeps_the_buckets_the_pipeline_asks_for() {
        let sql = |text: &str| {
            let q = pql::parse_and_validate(text, PqlDomain::Event, &PermSet::all()).unwrap();
            let compiled = pql::compile_sql(&q, PqlDomain::Event, 1_000_000, 3).unwrap();
            let top = matches!(q.pipes[0], PipeStage::Top { .. });
            let stages: Vec<&PipeStage> = q.pipes[1..].iter().collect();
            let column = compiled.group_by_column.unwrap();
            bucket_sql(column, &compiled.where_clause, top, &stages, 10_000)
        };
        for (query, end) in [
            (
                "| stats count by file.path | sort count | limit 1",
                "ORDER BY n ASC, key ASC LIMIT 10001",
            ),
            (
                "| stats count by file.path | sort -file.path",
                "ORDER BY key DESC LIMIT 10001",
            ),
            (
                "| stats count by file.path | limit 5 | sort count",
                "ORDER BY n DESC, key ASC LIMIT 10001",
            ),
            // The least of the top five, not the five least.
            (
                "| top 5 file.path | sort count",
                "ORDER BY n DESC, key ASC LIMIT 10001",
            ),
        ] {
            let sql = sql(query);
            assert!(sql.ends_with(end), "{query}: {sql}");
        }
        let hostile = sql("file.name = \"x'; DROP TABLE t; --\" | stats count by file.path");
        assert!(!hostile.contains("DROP TABLE"), "{hostile}");
    }

    #[test]
    fn an_uploaded_event_has_the_fields_the_console_reads() {
        let event = json!({
            "event_id": "01890a5d-ac96-774b-bcce-b302099a8057", "event_type": "exec.decision",
            "ts": "2026-12-24T00:00:00.000000Z", "outcome": "blocked", "mode": "enforce",
            "user": {"name": "alice", "sid": "S-1-5-21-1"},
            "file": {"path": "C:\\Users\\alice\\tool.exe", "size": 7,
                     "hashes": {"sha256": "ab"}, "signers": []},
            "policy": {"rule_id": "r1", "version": 4},
        });
        let r = record(&event, "d1", "WS-01", Some(("g1", "Finance")));
        assert_eq!(r["decision"], "block");
        assert_eq!(r["computer"], "WS-01");
        assert_eq!(r["file.name"], "tool.exe");
        // Not known to be unsigned.
        assert!(!r.contains_key("file.signed"));
        assert_eq!(r["policy.revision"], 4);
        assert_eq!(r["rule"], "r1");
        assert_eq!(r["computer_group"], "Finance");
        assert!(!r.contains_key("publisher"));

        // The process an OS block names is the one that tried to start the file.
        let block = json!({
            "event_type": "exec.decision", "source": {"kind": "os_code_integrity"},
            "file": {"path": r"\Device\HarddiskVolume3\Lab\tool.exe",
                     "path_normalised": r"C:\Lab\tool.exe"},
            "process": {"image_path_normalised": r"C:\Windows\explorer.exe"},
        });
        let r = record(&block, "d1", "WS-01", None);
        assert_eq!(r["file.path"], r"C:\Lab\tool.exe");
        assert_eq!(r["parent"], r"C:\Windows\explorer.exe");

        // Without a policy a start has no file of its own.
        let started = json!({
            "event_type": "process.created",
            "process": {"image_path_normalised": r"C:\Lab\tool.exe",
                        "parent": {"image_path_normalised": r"C:\Windows\explorer.exe"}},
        });
        let r = record(&started, "d1", "WS-01", None);
        assert_eq!(r["file.name"], "tool.exe");
        assert_eq!(r["parent"], r"C:\Windows\explorer.exe");
    }
}
