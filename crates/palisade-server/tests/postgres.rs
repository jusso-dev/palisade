//! Tests against a real Postgres server (#127).
//!
//! They run only when `PALISADE_TEST_DATABASE_ADMIN_URL` names a superuser
//! connection to a disposable Postgres 16 or later, for example
//! `postgres://postgres:<pw>@127.0.0.1:5432/postgres`. CI sets it in the
//! `postgres` job. Without it every test here returns at once, so the other
//! jobs and platforms skip them cleanly.
//!
//! Each test bootstraps its own database and roles with `sql/bootstrap.sql`,
//! under names unique to the test, and drops them afterwards.

// Test helpers outside `#[test]` functions unwrap freely.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use palisade_server::config::{self, DatabaseSettings};
use palisade_server::db::{self, Database, SchemaVerdict, TenantScope};
use palisade_server::health::{DatabaseHealth, Health};
use sqlx::postgres::PgConnectOptions;
use sqlx::types::Uuid;
use sqlx::{Connection as _, Executor as _, PgConnection};

const ADMIN_URL: &str = "PALISADE_TEST_DATABASE_ADMIN_URL";
const BIN: &str = env!("CARGO_BIN_EXE_palisade-server");
const BOOTSTRAP: &str = include_str!("../sql/bootstrap.sql");

fn admin_url() -> Option<String> {
    match std::env::var(ADMIN_URL) {
        Ok(u) if !u.is_empty() => Some(u),
        _ => {
            eprintln!("skipping: {ADMIN_URL} is not set");
            None
        }
    }
}

/// The refused `PG*` variables already set in this test process. The hosted
/// Windows x64 runner sets `PGPASSWORD` for its bundled PostgreSQL, so on that
/// runner the server's environment check (rightly) refuses before any
/// connection is tried. Tests that expect a connection
/// attempt check for this and assert the refusal instead. Tests cannot clear
/// the variables: changing the process environment is `unsafe` and races
/// with other tests.
fn inherited_refused_env() -> Vec<&'static str> {
    db::refused_env(|n| std::env::var_os(n).is_some())
}

#[track_caller]
fn assert_refused_for(e: &db::DbError, names: &[&str]) {
    for n in names {
        assert!(e.0.contains(n), "the refusal should name {n}: {}", e.0);
    }
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A database with its owner and runtime roles, made by the bootstrap
/// script, plus a palisade-server configuration for it. Dropped at the end
/// of the test.
struct Fixture {
    admin_url: String,
    database: String,
    owner: String,
    runtime: String,
    dir: PathBuf,
    settings: DatabaseSettings,
    config_path: PathBuf,
    /// Holds a session advisory lock, shared or exclusive, until the fixture
    /// is dropped (see [`ROLE_LOCK`]).
    _lock: PgConnection,
}

/// `palisade_runtime` is one role for the whole Postgres cluster, so a test
/// that gives a runtime login a dangerous membership (correctly) makes
/// `verify_structure` fail for every other database. Such tests hold this
/// advisory lock exclusively and every other fixture holds it shared, so
/// they never overlap. It works across test processes (nextest) and
/// threads (`cargo test`) alike.
const ROLE_LOCK: i64 = 0x7061_6c69_7361_6465; // "palisade"

#[derive(Clone, Copy, PartialEq, Eq)]
enum Roles {
    /// The test leaves roles and memberships alone.
    Untouched,
    /// The test changes role attributes or memberships.
    Changed,
}

/// A fresh random password, as hex.
fn password() -> String {
    let mut b = [0u8; 18];
    palisade_server::tls::fill_random(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn admin(url: &str) -> PgConnection {
    PgConnection::connect(url).await.unwrap()
}

/// Runs the bootstrap script with the psql variables substituted. The
/// names are generated here, from `[a-z0-9_]` only, so substituting them
/// as quoted identifiers is safe. The script has one `\connect` line; the
/// part after it runs in the new database.
async fn bootstrap(url: &str, owner: &str, runtime: &str, database: &str) {
    let script = BOOTSTRAP
        .replace(":\"owner\"", &format!("\"{owner}\""))
        .replace(":\"runtime_user\"", &format!("\"{runtime}\""))
        .replace(":\"database\"", &format!("\"{database}\""));
    let body: String = script
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let (before, after) = body
        .split_once(&format!("\\connect \"{database}\""))
        .expect("bootstrap.sql has one \\connect line");
    let mut conn = admin(url).await;
    // CREATE DATABASE cannot run inside a multi-statement batch, so run
    // each statement on its own. The DO block contains semicolons inside
    // `$$`, so split on statement ends outside dollar quotes.
    for stmt in split_statements(before) {
        conn.execute(sqlx::AssertSqlSafe(stmt)).await.unwrap();
    }
    conn.close().await.unwrap();
    let mut conn = admin(&db_url(url, database)).await;
    for stmt in split_statements(after) {
        conn.execute(sqlx::AssertSqlSafe(stmt)).await.unwrap();
    }
    conn.close().await.unwrap();
}

fn split_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_dollar = false;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' && chars.peek() == Some(&'$') {
            chars.next();
            in_dollar = !in_dollar;
            cur.push_str("$$");
            continue;
        }
        if c == ';' && !in_dollar {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_owned());
            }
            cur.clear();
            continue;
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_owned());
    }
    out
}

/// `url` with its database replaced.
fn db_url(url: &str, database: &str) -> String {
    let (base, _) = url.rsplit_once('/').unwrap();
    let base = base.to_owned();
    format!("{base}/{database}")
}

fn write_password(path: &Path, pw: &str) {
    common::write_secret(path, &format!("{pw}\n"));
}

impl Fixture {
    async fn new(tag: &str) -> Option<Self> {
        Self::with(tag, Roles::Untouched).await
    }

    async fn with(tag: &str, roles: Roles) -> Option<Self> {
        let admin_url = admin_url()?;
        let mut lock = admin(&admin_url).await;
        let take = match roles {
            Roles::Untouched => "SELECT pg_advisory_lock_shared($1)",
            Roles::Changed => "SELECT pg_advisory_lock($1)",
        };
        sqlx::query(take)
            .bind(ROLE_LOCK)
            .execute(&mut lock)
            .await
            .unwrap();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = format!("{}_{}_{n}", tag, std::process::id());
        let database = format!("pal_{suffix}");
        let owner = format!("pal_owner_{suffix}");
        let runtime = format!("pal_app_{suffix}");
        bootstrap(&admin_url, &owner, &runtime, &database).await;

        let owner_pw = password();
        let runtime_pw = password();
        let mut conn = admin(&admin_url).await;
        for (role, pw) in [(&owner, &owner_pw), (&runtime, &runtime_pw)] {
            // ALTER ROLE does not take bind parameters; both values are
            // generated above from a fixed alphabet.
            conn.execute(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE \"{role}\" PASSWORD '{pw}'"
            )))
            .await
            .unwrap();
        }
        conn.close().await.unwrap();

        let dir = common::temp_dir(&format!("pg-{tag}"));
        write_password(&dir.join("owner.password"), &owner_pw);
        write_password(&dir.join("runtime.password"), &runtime_pw);
        let opts: PgConnectOptions = admin_url.parse().unwrap();
        let toml = format!(
            "[database]\nhost = \"{}\"\nport = {}\nname = \"{database}\"\nuser = \"{runtime}\"\n\
             password_file = \"runtime.password\"\ntls = \"disable\"\nconnect_timeout_secs = 5\n\
             [database.migration]\nuser = \"{owner}\"\npassword_file = \"owner.password\"\n",
            opts.get_host(),
            opts.get_port(),
        );
        let config_path = dir.join("db.toml");
        std::fs::write(&config_path, format!("{SERVER_PART}{toml}")).unwrap();
        let settings = db_settings(&toml, &dir);
        Some(Self {
            admin_url,
            database,
            owner,
            runtime,
            dir,
            settings,
            config_path,
            _lock: lock,
        })
    }

    async fn migrate(&self) {
        let mut conn = db::connect_migration(&self.settings).await.unwrap();
        let state = db::migrate_up(&mut conn).await.unwrap();
        assert_eq!(state.verdict(), SchemaVerdict::Current);
        conn.close().await.unwrap();
    }

    async fn owner_conn(&self) -> PgConnection {
        db::connect_migration(&self.settings).await.unwrap()
    }

    async fn runtime_conn(&self) -> PgConnection {
        let options = db::connect_options(&self.settings, &self.settings.runtime).unwrap();
        db::connect(&options, Duration::from_secs(5)).await.unwrap()
    }

    async fn superuser_db_conn(&self) -> PgConnection {
        admin(&db_url(&self.admin_url, &self.database)).await
    }
}

/// The non-database part of a valid configuration. `migrate` loads and
/// validates the whole file, as `serve` does, but never reads the TLS files.
const SERVER_PART: &str = "[tls]\ncert_file = \"c\"\nkey_file = \"k\"\n\
    [listen.admin]\nbind = \"127.0.0.1\"\nport = 1\n\
    [listen.agent]\nbind = \"127.0.0.1\"\nport = 2\nclient_ca_file = \"a\"\n";

impl Drop for Fixture {
    /// Drops the database and roles even when the test panicked. Runs on its
    /// own thread and runtime, because `Drop` cannot be async and the test's
    /// runtime may be shutting down.
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let database = self.database.clone();
        // Extra roles a test made from the owner's name, then the two
        // fixture roles.
        let prefix = self.owner.clone();
        let roles = [self.owner.clone(), self.runtime.clone()];
        let cleanup = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut conn = admin(&admin_url).await;
                conn.execute(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{database}\" WITH (FORCE)"
                )))
                .await
                .unwrap();
                let extra: Vec<String> = sqlx::query_scalar(
                    "SELECT rolname::text FROM pg_roles WHERE starts_with(rolname, $1 || '_')
                     ORDER BY length(rolname) DESC",
                )
                .bind(&prefix)
                .fetch_all(&mut conn)
                .await
                .unwrap();
                for role in extra.into_iter().chain(roles) {
                    conn.execute(sqlx::AssertSqlSafe(format!(
                        "DROP ROLE IF EXISTS \"{role}\""
                    )))
                    .await
                    .unwrap();
                }
                conn.close().await.unwrap();
            });
        });
        let _ = cleanup.join();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Parses a `[database]` TOML fragment into settings, with relative paths
/// resolved against `dir`.
fn db_settings(toml: &str, dir: &Path) -> DatabaseSettings {
    let full = format!("{SERVER_PART}{toml}");
    config::load_str(&full, "db.toml", dir, &[])
        .unwrap()
        .config
        .database
        .unwrap()
}

/// Inserts a root tenant and one organisation tenant with a group, as the
/// migration role, which owns the tables. FORCE ROW LEVEL SECURITY applies
/// to it too, so it sets its own scope.
async fn seed(f: &Fixture, root: Uuid, org: Uuid, group: Uuid, name: &str) {
    let mut conn = f.owner_conn().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('palisade.tenant_ids', $1, true)")
        .bind(format!("{{{root},{org}}}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO palisade.tenant (id, parent_id, kind, slug, display_name)
         VALUES ($1, NULL, 'root', 'root', 'Root')
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(root)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO palisade.tenant (id, parent_id, kind, slug, display_name)
         VALUES ($1, $2, 'organisation', $3, $3)",
    )
    .bind(org)
    .bind(root)
    .bind(name)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(group)
        .bind(org)
        .bind(format!("{name} workstations"))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    conn.close().await.unwrap();
}

fn id(n: u128) -> Uuid {
    // Version-7-shaped constants, distinct per test value.
    Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0000 | n)
}

#[tokio::test]
async fn migrations_apply_and_verify_on_a_clean_database() {
    let Some(f) = Fixture::new("clean").await else {
        return;
    };
    let mut conn = f.owner_conn().await;
    assert_eq!(
        db::schema_state(&mut conn).await.unwrap().verdict(),
        SchemaVerdict::Behind
    );
    let started = std::time::Instant::now();
    let state = db::migrate_up(&mut conn).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "AC: under 30 s"
    );
    assert_eq!(state.verdict(), SchemaVerdict::Current);
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    // Running again is a no-op.
    let again = db::migrate_up(&mut conn).await.unwrap();
    assert_eq!(again, state);
    conn.close().await.unwrap();
}

#[tokio::test]
async fn a_tenant_cannot_see_or_touch_another_tenants_rows_through_the_runtime_role() {
    let Some(f) = Fixture::new("leak").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    let (group_a, group_b) = (id(0xa1), id(0xb1));
    seed(&f, root, a, group_a, "tenant-a").await;
    seed(&f, root, b, group_b, "tenant-b").await;

    let database = Database::connect_runtime(&f.settings).unwrap();

    // Tenant A sees its own tenant row and group, and nothing of B, even
    // with queries that ask for B's rows by ID and no filter at all.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let groups: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT id, tenant_id FROM palisade.computer_group")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    assert_eq!(groups, [(group_a, a)]);
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM palisade.tenant")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(tenants, [a], "not the root, not B");
    let by_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM palisade.computer_group WHERE id = $1")
            .bind(group_b)
            .fetch_optional(tx.conn())
            .await
            .unwrap();
    assert_eq!(by_id, None);

    // Writes into B are invisible or refused.
    let updated = sqlx::query("UPDATE palisade.computer_group SET name = 'pwned' WHERE id = $1")
        .bind(group_b)
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 0);
    let deleted = sqlx::query("DELETE FROM palisade.computer_group WHERE tenant_id = $1")
        .bind(b)
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 0);
    tx.rollback().await.unwrap();

    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let insert = sqlx::query(
        "INSERT INTO palisade.computer_group (id, tenant_id, name) VALUES ($1, $2, 'x')",
    )
    .bind(id(0xa2))
    .bind(b)
    .execute(tx.conn())
    .await
    .unwrap_err();
    assert_sqlstate(&insert, "42501"); // WITH CHECK violation
    tx.rollback().await.unwrap();

    // A row cannot move to another tenant, even within a scope that holds
    // both.
    let both = TenantScope::new([a, b]).unwrap();
    let mut tx = database.tenant_tx(&both).await.unwrap();
    let moved = sqlx::query("UPDATE palisade.computer_group SET tenant_id = $1 WHERE id = $2")
        .bind(b)
        .bind(group_a)
        .execute(tx.conn())
        .await
        .unwrap_err();
    assert_sqlstate(&moved, "23514");
    tx.rollback().await.unwrap();

    // A group in A cannot name a parent in B: the foreign key includes
    // tenant_id.
    let mut tx = database.tenant_tx(&both).await.unwrap();
    let cross = sqlx::query(
        "INSERT INTO palisade.computer_group (id, tenant_id, parent_id, name) VALUES ($1, $2, $3, 'child')",
    )
    .bind(id(0xa3))
    .bind(a)
    .bind(group_b)
    .execute(tx.conn())
    .await
    .unwrap_err();
    assert_sqlstate(&cross, "23503");
    tx.rollback().await.unwrap();

    // B sees only B, through the same pool.
    let mut tx = database.tenant_tx(&TenantScope::one(b)).await.unwrap();
    let groups: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM palisade.computer_group")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(groups, [group_b]);
    tx.commit().await.unwrap();

    database.close().await;
}

#[tokio::test]
async fn no_scope_means_no_rows_and_the_scope_ends_with_the_transaction() {
    let Some(f) = Fixture::new("scope").await else {
        return;
    };
    f.migrate().await;
    let (root, a) = (id(1), id(0xa));
    seed(&f, root, a, id(0xa1), "tenant-a").await;

    // A pool of one connection, so every transaction reuses it.
    let mut settings = f.settings.clone();
    settings.max_connections = 1;
    let database = Database::connect_runtime(&settings).unwrap();

    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.computer_group")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(n, 1);
    tx.commit().await.unwrap();

    // Outside a tenant transaction, on the same pooled connection, the
    // setting is gone and RLS fails closed.
    let mut conn = database.pool().acquire().await.unwrap();
    let setting: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('palisade.tenant_ids', true), '')")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(setting, None, "the scope did not outlive its transaction");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.computer_group")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(n, 0, "no scope, no rows");
    drop(conn);

    // An empty scope sees nothing.
    let mut tx = database
        .tenant_tx(&TenantScope::new([]).unwrap())
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.tenant")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(n, 0);
    tx.rollback().await.unwrap();

    // A rolled-back scope ends too.
    let tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    drop(tx);
    let mut conn = database.pool().acquire().await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.computer_group")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(
        n, 0,
        "dropping the transaction rolled it back with its scope"
    );
    drop(conn);

    database.close().await;
}

#[tokio::test]
async fn the_runtime_role_cannot_disable_or_bypass_row_level_security() {
    let Some(f) = Fixture::new("bypass").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;

    let mut conn = f.runtime_conn().await;
    db::check_runtime_role(&mut conn).await.unwrap();

    for (sql, code) in [
        (
            "ALTER TABLE palisade.computer_group DISABLE ROW LEVEL SECURITY",
            "42501",
        ),
        (
            "ALTER TABLE palisade.computer_group NO FORCE ROW LEVEL SECURITY",
            "42501",
        ),
        (
            "DROP POLICY tenant_scope ON palisade.computer_group",
            "42501",
        ),
        (
            "CREATE POLICY open ON palisade.computer_group USING (true)",
            "42501",
        ),
        ("ALTER ROLE CURRENT_USER BYPASSRLS", "42501"),
        ("SET ROLE palisade_runtime", ""),
        ("CREATE TABLE palisade.mine (x int)", "42501"),
        ("CREATE TABLE public.mine (x int)", "42501"),
        (
            "CREATE OR REPLACE FUNCTION palisade.current_tenant_ids() RETURNS uuid[] LANGUAGE sql AS 'SELECT NULL::uuid[]'",
            "42501",
        ),
        ("TRUNCATE palisade.computer_group", "42501"),
        ("DELETE FROM palisade._sqlx_migrations", "42501"),
    ] {
        match conn.execute(sql).await {
            Ok(_) if code.is_empty() => {}
            Ok(_) => panic!("`{sql}` succeeded as the runtime role"),
            Err(e) => assert_sqlstate(&e, code),
        }
    }
    conn.execute("RESET ROLE").await.unwrap();

    // Turning row_security off makes a query that RLS would filter fail,
    // rather than return every row.
    conn.execute("SET row_security = off").await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('palisade.tenant_ids', $1, true)")
        .bind(format!("{{{a}}}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    let e = sqlx::query("SELECT id FROM palisade.computer_group")
        .fetch_all(&mut *tx)
        .await
        .unwrap_err();
    assert_sqlstate(&e, "42501");
    tx.rollback().await.unwrap();
    conn.execute("RESET row_security").await.unwrap();

    // A forged, broken scope fails instead of matching anything.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('palisade.tenant_ids', 'not-a-uuid-array', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let e = sqlx::query("SELECT id FROM palisade.computer_group")
        .fetch_all(&mut *tx)
        .await
        .unwrap_err();
    assert_sqlstate(&e, "22P02");
    tx.rollback().await.unwrap();

    // What AC-08 says RLS does not stop: a process holding the runtime role
    // chooses its own scope. Asking for B returns B's rows.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('palisade.tenant_ids', $1, true)")
        .bind(format!("{{{b}}}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.computer_group")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        n, 1,
        "documented limit: RLS is not a defence against the runtime role itself"
    );
    tx.rollback().await.unwrap();

    conn.close().await.unwrap();
}

#[tokio::test]
async fn an_unsafe_runtime_role_is_reported() {
    let Some(f) = Fixture::with("unsafe", Roles::Changed).await else {
        return;
    };
    f.migrate().await;
    // Serving requests as the owner is refused.
    let mut owner = f.owner_conn().await;
    let problems = db::role_facts(&mut owner)
        .await
        .unwrap()
        .problems()
        .join("\n");
    assert!(problems.contains("owns objects"), "{problems}");
    owner.close().await.unwrap();

    let database = Database::connect_runtime(&f.settings).unwrap();
    assert_eq!(db::health_check(&database).await.0, DatabaseHealth::Up);
    let mut su = admin(&f.admin_url).await;
    su.execute(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE \"{}\" BYPASSRLS",
        f.runtime
    )))
    .await
    .unwrap();
    su.close().await.unwrap();
    // A new connection sees the change.
    database.close().await;
    let database = Database::connect_runtime(&f.settings).unwrap();
    let (state, reason) = db::health_check(&database).await;
    assert_eq!(state, DatabaseHealth::RoleUnsafe);
    assert!(reason.contains("BYPASSRLS"), "{reason}");
    database.close().await;
}

#[tokio::test]
async fn readiness_reports_the_database() {
    let Some(f) = Fixture::new("ready").await else {
        return;
    };
    let health = std::sync::Arc::new(Health::new([]));
    let database = Database::connect_runtime(&f.settings).unwrap();

    // Reachable but not migrated.
    let (state, _) = db::health_check(&database).await;
    assert_eq!(state, DatabaseHealth::Schema(SchemaVerdict::Behind));

    f.migrate().await;
    let watcher = tokio::spawn(db::watch(
        database.clone(),
        health.clone(),
        Duration::from_millis(50),
    ));
    wait_for(&health, DatabaseHealth::Up).await;
    assert!(health.readiness().ready);

    // A schema newer than the binary is not ready.
    let mut su = f.superuser_db_conn().await;
    su.execute(
        "INSERT INTO palisade._sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (9999, 'from the future', true, '\\x00', 0)",
    )
    .await
    .unwrap();
    wait_for(&health, DatabaseHealth::Schema(SchemaVerdict::Newer)).await;
    let body = health.readiness().body;
    assert_eq!(
        body["indicators"],
        serde_json::json!(["database_schema:newer"])
    );
    su.execute("DELETE FROM palisade._sqlx_migrations WHERE version = 9999")
        .await
        .unwrap();
    wait_for(&health, DatabaseHealth::Up).await;
    su.close().await.unwrap();

    watcher.abort();
    database.close().await;
}

#[tokio::test]
async fn readiness_reports_an_unreachable_database_as_down() {
    // Needs no Postgres: nothing listens on the port.
    let dir = common::temp_dir("pg-down");
    write_password(&dir.join("runtime.password"), "unused");
    let port = common::free_port();
    let settings = db_settings(
        &format!(
            "[database]\nhost = \"127.0.0.1\"\nport = {port}\nname = \"p\"\nuser = \"app\"\n\
             password_file = \"runtime.password\"\ntls = \"disable\"\nconnect_timeout_secs = 1\n"
        ),
        &dir,
    );
    let inherited = inherited_refused_env();
    if !inherited.is_empty() {
        let e = Database::connect_runtime(&settings).unwrap_err();
        assert_refused_for(&e, &inherited);
        return;
    }
    let database = Database::connect_runtime(&settings).unwrap();
    let health = std::sync::Arc::new(Health::new([]));
    let watcher = tokio::spawn(db::watch(
        database,
        health.clone(),
        Duration::from_millis(50),
    ));
    wait_for(&health, DatabaseHealth::Down).await;
    let r = health.readiness();
    assert!(!r.ready);
    assert_eq!(r.body["indicators"], serde_json::json!(["database_down"]));
    watcher.abort();
}

#[tokio::test]
async fn a_changed_migration_is_a_checksum_mismatch() {
    let Some(f) = Fixture::new("checksum").await else {
        return;
    };
    f.migrate().await;
    let mut su = f.superuser_db_conn().await;
    su.execute("UPDATE palisade._sqlx_migrations SET checksum = '\\x00' WHERE version = 1")
        .await
        .unwrap();
    su.close().await.unwrap();
    let mut conn = f.owner_conn().await;
    let state = db::schema_state(&mut conn).await.unwrap();
    assert_eq!(state.verdict(), SchemaVerdict::Damaged);
    let e = db::migrate_up(&mut conn).await.unwrap_err();
    assert!(e.0.contains("migrate verify"), "{e}");
    conn.close().await.unwrap();

    let (code, _, err) = run(&["migrate", "verify", "-c", f.config_path.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("migration 1") && err.contains("checksum mismatch"),
        "{err}"
    );
}

#[tokio::test]
async fn verify_finds_a_table_without_forced_rls() {
    let Some(f) = Fixture::new("noforce").await else {
        return;
    };
    f.migrate().await;
    let mut owner = f.owner_conn().await;
    owner
        .execute("ALTER TABLE palisade.computer_group NO FORCE ROW LEVEL SECURITY")
        .await
        .unwrap();
    owner
        .execute(
            "CREATE TABLE palisade.loose (id uuid PRIMARY KEY, tenant_id uuid NOT NULL,
                 group_id uuid REFERENCES palisade.computer_group (id))",
        )
        .await
        .unwrap();
    let problems = db::verify_structure(&mut owner).await.unwrap().join("\n");
    owner.close().await.unwrap();
    for needle in [
        "palisade.computer_group: row-level security is not forced",
        "palisade.loose: row-level security is not enabled",
        "palisade.loose: has no row-level security policy",
        "does not include tenant_id",
    ] {
        assert!(
            problems.contains(needle),
            "missing {needle} in:\n{problems}"
        );
    }
}

#[tokio::test]
async fn migrate_commands_end_to_end() {
    let Some(f) = Fixture::new("cli").await else {
        return;
    };
    let cfg = f.config_path.to_str().unwrap();
    let (code, out, err) = run(&["migrate", "status", "-c", cfg]);
    assert_eq!(code, 3, "pending: {err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["verdict"], "behind");

    let (code, out, err) = run(&["migrate", "up", "-c", cfg]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["verdict"], "current");
    assert_eq!(v["applied_version"], v["embedded_version"]);

    let (code, _, err) = run(&["migrate", "verify", "-c", cfg]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("verify OK"), "{err}");
    let (code, _, _) = run(&["migrate", "status", "-c", cfg]);
    assert_eq!(code, 0);

    // Status and verify also work with the runtime login alone; up does not.
    let runtime_only = f.dir.join("runtime-only.toml");
    let text = std::fs::read_to_string(&f.config_path).unwrap();
    let (head, _) = text.split_once("[database.migration]").unwrap();
    std::fs::write(&runtime_only, head).unwrap();
    let ro = runtime_only.to_str().unwrap();
    let (code, _, err) = run(&["migrate", "verify", "-c", ro]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run(&["migrate", "up", "-c", ro]);
    assert_eq!(code, 1);
    assert!(
        err.contains("database.migration is not configured"),
        "{err}"
    );

    // Passwords never reach the output.
    let pw = std::fs::read_to_string(f.dir.join("owner.password")).unwrap();
    let (_, out, err) = run(&["migrate", "status", "-c", cfg]);
    assert!(!out.contains(pw.trim()) && !err.contains(pw.trim()));
}

#[test]
fn migrate_refuses_password_environment_variables() {
    // Needs no Postgres: the check runs before any connection.
    let dir = common::temp_dir("pg-env");
    write_password(&dir.join("runtime.password"), "unused");
    let cfg = dir.join("db.toml");
    std::fs::write(
        &cfg,
        format!(
            "{SERVER_PART}[database]\nhost = \"127.0.0.1\"\nname = \"p\"\nuser = \"app\"\n\
             password_file = \"runtime.password\"\ntls = \"disable\"\n"
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["migrate", "status", "-c", cfg.to_str().unwrap()])
        .env("PGPASSWORD", "sentinel-db-password")
        .env("PGOPTIONS", "-c row_security=off")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "a configuration error: {err}");
    assert!(
        err.contains("PGPASSWORD") && err.contains("PGOPTIONS"),
        "{err}"
    );
    assert!(!err.contains("sentinel-db-password"), "{err}");
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn wait_for(health: &Health, want: DatabaseHealth) {
    for _ in 0..200 {
        if health.database() == Some(want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "database health never became {want:?}: {:?}",
        health.database()
    );
}

#[track_caller]
fn assert_sqlstate(e: &sqlx::Error, code: &str) {
    let got = e
        .as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned());
    assert_eq!(got.as_deref(), Some(code), "unexpected error: {e}");
}

#[tokio::test]
async fn the_server_is_not_ready_until_the_database_is() {
    let Some(f) = Fixture::new("serve").await else {
        return;
    };
    let pki = common::pki("pg-serve", &["localhost"]);
    let [admin, agent] = common::free_ports();
    let path = common::write_config(
        &pki,
        &format!(
            "[listen.admin]\nbind = \"127.0.0.1\"\nport = {admin}\n\
             [listen.agent]\nbind = \"127.0.0.1\"\nport = {agent}\nclient_ca_file = \"agent-ca.crt\"\n"
        ),
    );
    let cfg = config::load(&path, &[]).unwrap().config;
    let prepared = palisade_server::server::prepare(&cfg, &[]).unwrap();
    let running = palisade_server::server::Server::new(cfg, prepared)
        .with_database()
        .start();
    let health = running.health().clone();

    // Before any database check: listeners bind, but readiness fails.
    for _ in 0..200 {
        let body = health.readiness().body;
        if body["indicators"] == serde_json::json!(["database_down"]) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let r = readyz(&pki, admin).await;
    assert_eq!(r.status, 503, "{}", r.body);

    let database = Database::connect_runtime(&f.settings).unwrap();
    let watcher = tokio::spawn(db::watch(
        database.clone(),
        health.clone(),
        Duration::from_millis(50),
    ));
    wait_for(&health, DatabaseHealth::Schema(SchemaVerdict::Behind)).await;
    assert_eq!(readyz(&pki, admin).await.status, 503);

    f.migrate().await;
    wait_for(&health, DatabaseHealth::Up).await;
    let r = readyz(&pki, admin).await;
    assert_eq!(r.status, 200, "{}", r.body);

    watcher.abort();
    database.close().await;
    running.shutdown().await;
}

async fn readyz(pki: &common::Pki, port: u16) -> common::HttpResponse {
    let cfg = common::client_config(pki, &[&rustls::version::TLS13], None, &[b"http/1.1"]);
    let mut s = common::connect(
        cfg,
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        "localhost",
    )
    .await
    .unwrap();
    common::http1(&mut s, &common::get_request("/readyz")).await
}

#[tokio::test]
async fn the_trigger_owns_timestamps_and_revision() {
    let Some(f) = Fixture::new("touch").await else {
        return;
    };
    f.migrate().await;
    let (root, a) = (id(1), id(0xa));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    let database = Database::connect_runtime(&f.settings).unwrap();
    let g = id(0xa9);

    // Client-supplied bookkeeping on INSERT is ignored.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    sqlx::query(
        "INSERT INTO palisade.computer_group (id, tenant_id, name, created_at, updated_at, revision)
         VALUES ($1, $2, 'g', '2000-01-01', '2000-01-01', 42)",
    )
    .bind(g)
    .bind(a)
    .execute(tx.conn())
    .await
    .unwrap();
    let (rev, fresh, same): (i64, bool, bool) = sqlx::query_as(
        "SELECT revision, created_at > now() - interval '1 hour', created_at = updated_at
         FROM palisade.computer_group WHERE id = $1",
    )
    .bind(g)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!((rev, fresh, same), (1, true, true));
    tx.commit().await.unwrap();

    // Each UPDATE adds 1 to the revision, keeps created_at and moves
    // updated_at, whatever the client sends. Separate transactions, because
    // now() is the transaction start time.
    for expected in 2..=3_i64 {
        let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
        let before: (String, String) = sqlx::query_as(
            "SELECT created_at::text, updated_at::text FROM palisade.computer_group WHERE id = $1",
        )
        .bind(g)
        .fetch_one(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
        let n = sqlx::query(
            "UPDATE palisade.computer_group
             SET name = $2, revision = 999, created_at = '2000-01-01', updated_at = '2000-01-01'
             WHERE id = $1",
        )
        .bind(g)
        .bind(format!("g{expected}"))
        .execute(tx.conn())
        .await
        .unwrap();
        assert_eq!(n.rows_affected(), 1);
        let after: (i64, String, String) = sqlx::query_as(
            "SELECT revision, created_at::text, updated_at::text FROM palisade.computer_group WHERE id = $1",
        )
        .bind(g)
        .fetch_one(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(after.0, expected);
        assert_eq!(after.1, before.0, "created_at is kept");
        assert_ne!(after.2, before.1, "updated_at moves");
    }

    // The id cannot change.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let e = sqlx::query("UPDATE palisade.computer_group SET id = $2 WHERE id = $1")
        .bind(g)
        .bind(id(0xaa))
        .execute(tx.conn())
        .await
        .unwrap_err();
    assert_sqlstate(&e, "23514");
    tx.rollback().await.unwrap();

    // The tenant table gets the same bookkeeping.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    sqlx::query("UPDATE palisade.tenant SET display_name = 'A2' WHERE id = $1")
        .bind(a)
        .execute(tx.conn())
        .await
        .unwrap();
    let rev: i64 = sqlx::query_scalar("SELECT revision FROM palisade.tenant WHERE id = $1")
        .bind(a)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(rev, 2);
    let e = sqlx::query("UPDATE palisade.tenant SET id = $2 WHERE id = $1")
        .bind(a)
        .bind(id(0xab))
        .execute(tx.conn())
        .await
        .unwrap_err();
    assert_sqlstate(&e, "23514");
    tx.rollback().await.unwrap();
    database.close().await;
}

/// Runs one statement as the runtime role in `scope`, rolled back, and
/// returns its SQLSTATE (empty on success).
async fn sqlstate_of(
    database: &Database,
    scope: &[Uuid],
    sql: &'static str,
    binds: &[Uuid],
) -> String {
    let mut tx = database
        .tenant_tx(&TenantScope::new(scope.iter().copied()).unwrap())
        .await
        .unwrap();
    let mut q = sqlx::query(sql);
    for b in binds {
        q = q.bind(*b);
    }
    let code = match q.execute(tx.conn()).await {
        Ok(_) => String::new(),
        Err(e) => e
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned())
            .unwrap_or_else(|| format!("{e}")),
    };
    tx.rollback().await.unwrap();
    code
}

#[tokio::test]
async fn table_constraints_hold() {
    let Some(f) = Fixture::new("constraints").await else {
        return;
    };
    f.migrate().await;
    let (root, a, g) = (id(1), id(0xa), id(0xa1));
    seed(&f, root, a, g, "tenant-a").await;
    let database = Database::connect_runtime(&f.settings).unwrap();
    let both = [root, a, id(0xc)];
    for (what, sql, binds, code) in [
        (
            "a second root",
            "INSERT INTO palisade.tenant (id, kind, slug, display_name) VALUES ($1, 'root', 'root2', 'R')",
            vec![id(0xc)],
            "23505",
        ),
        (
            "a non-root without a parent",
            "INSERT INTO palisade.tenant (id, kind, slug, display_name) VALUES ($1, 'organisation', 'orphan', 'O')",
            vec![id(0xc)],
            "23514",
        ),
        (
            "a root with a parent",
            "INSERT INTO palisade.tenant (id, parent_id, kind, slug, display_name) VALUES ($1, $2, 'root', 'r3', 'R')",
            vec![id(0xc), a],
            "23514",
        ),
        (
            "its own parent",
            "UPDATE palisade.tenant SET parent_id = id WHERE id = $1",
            vec![a],
            "23514",
        ),
        (
            "an upper-case slug",
            "INSERT INTO palisade.tenant (id, parent_id, kind, slug, display_name) VALUES ($1, $2, 'organisation', 'Bad', 'B')",
            vec![id(0xc), root],
            "23514",
        ),
        (
            "a duplicate slug",
            "INSERT INTO palisade.tenant (id, parent_id, kind, slug, display_name) VALUES ($1, $2, 'organisation', 'tenant-a', 'B')",
            vec![id(0xc), root],
            "23505",
        ),
        (
            "settings that are not an object",
            "UPDATE palisade.tenant SET settings = '[]' WHERE id = $1",
            vec![a],
            "23514",
        ),
        (
            "an empty display name",
            "UPDATE palisade.tenant SET display_name = '' WHERE id = $1",
            vec![a],
            "23514",
        ),
        (
            "deleting a tenant as the runtime role",
            "DELETE FROM palisade.tenant WHERE id = $1",
            vec![a],
            "42501",
        ),
        (
            "a duplicate top-level group name",
            "INSERT INTO palisade.computer_group (id, tenant_id, name) VALUES ($1, $2, 'tenant-a workstations')",
            vec![id(0xa2), a],
            "23505",
        ),
        (
            "a group that is its own parent",
            "UPDATE palisade.computer_group SET parent_id = id WHERE id = $1",
            vec![g],
            "23514",
        ),
    ] {
        assert_eq!(
            sqlstate_of(&database, &both, sql, &binds).await,
            code,
            "{what}"
        );
    }

    // Sibling names are unique under a parent too, and the same name is
    // fine under different parents.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    for (child, parent) in [(id(0xa3), g), (id(0xa4), id(0xa3))] {
        sqlx::query(
            "INSERT INTO palisade.computer_group (id, tenant_id, parent_id, name) VALUES ($1, $2, $3, 'child')",
        )
        .bind(child)
        .bind(a)
        .bind(parent)
        .execute(tx.conn())
        .await
        .unwrap();
    }
    let e = sqlx::query(
        "INSERT INTO palisade.computer_group (id, tenant_id, parent_id, name) VALUES ($1, $2, $3, 'child')",
    )
    .bind(id(0xa5))
    .bind(a)
    .bind(g)
    .execute(tx.conn())
    .await
    .unwrap_err();
    assert_sqlstate(&e, "23505");
    tx.rollback().await.unwrap();
    database.close().await;
}

#[tokio::test]
async fn migrations_refuse_the_wrong_role_without_changing_anything() {
    let Some(f) = Fixture::with("wrongrole", Roles::Changed).await else {
        return;
    };
    // A superuser on a clean database: refused, and nothing is created.
    let mut su = f.superuser_db_conn().await;
    let e = db::migrate_up(&mut su).await.unwrap_err();
    assert!(e.0.contains("superuser"), "{e}");
    let schema: Option<String> =
        sqlx::query_scalar("SELECT nspname::text FROM pg_namespace WHERE nspname = 'palisade'")
            .fetch_optional(&mut su)
            .await
            .unwrap();
    assert_eq!(schema, None, "the refused run created nothing");
    su.close().await.unwrap();

    // The owner role still migrates afterwards.
    f.migrate().await;

    // The runtime role cannot migrate: it does not own the schema.
    let mut rt = f.runtime_conn().await;
    let e = db::migrate_up(&mut rt).await.unwrap_err();
    assert!(e.0.contains("must not be members of each other"), "{e}");
    rt.close().await.unwrap();

    // Another non-owner role, unrelated to the runtime group, is refused
    // too: the schema already belongs to the owner.
    let other = format!("{}_other", f.owner);
    let pw = password();
    let mut su = admin(&f.admin_url).await;
    su.execute(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{other}\" LOGIN PASSWORD '{pw}'"
    )))
    .await
    .unwrap();
    su.execute(sqlx::AssertSqlSafe(format!(
        "GRANT CONNECT ON DATABASE \"{}\" TO \"{other}\"",
        f.database
    )))
    .await
    .unwrap();
    su.close().await.unwrap();
    let mut other_settings = f.settings.clone();
    let pw_file = f.dir.join("other.password");
    write_password(&pw_file, &pw);
    other_settings.migration = Some(config::DbLogin {
        user: other.clone(),
        password_file: pw_file,
    });
    let mut conn = db::connect_migration(&other_settings).await.unwrap();
    let e = db::migrate_up(&mut conn).await.unwrap_err();
    assert!(e.0.contains("is owned by"), "{e}");
    conn.close().await.unwrap();
    let mut su = admin(&f.admin_url).await;
    su.execute(sqlx::AssertSqlSafe(format!(
        "REVOKE ALL ON DATABASE \"{}\" FROM \"{other}\"",
        f.database
    )))
    .await
    .unwrap();
    su.execute(sqlx::AssertSqlSafe(format!("DROP ROLE \"{other}\"")))
        .await
        .unwrap();
    su.close().await.unwrap();
}

#[tokio::test]
async fn role_checks_follow_membership_and_function_ownership() {
    let Some(f) = Fixture::with("member", Roles::Changed).await else {
        return;
    };
    f.migrate().await;
    let database = Database::connect_runtime(&f.settings).unwrap();
    assert_eq!(db::health_check(&database).await.0, DatabaseHealth::Up);
    let mut owner = f.owner_conn().await;
    assert!(db::verify_structure(&mut owner).await.unwrap().is_empty());
    owner.close().await.unwrap();

    let side = format!("{}_side", f.owner);
    let cases: [(&str, String, &str, &str); 4] = [
        (
            "a BYPASSRLS role the runtime login can SET ROLE to",
            format!(
                "CREATE ROLE \"{side}\" NOLOGIN BYPASSRLS; GRANT \"{side}\" TO \"{}\"",
                f.runtime
            ),
            "BYPASSRLS",
            "superuser or BYPASSRLS",
        ),
        (
            "membership in the owner role, even NOINHERIT",
            format!(
                "GRANT \"{}\" TO \"{}\" WITH INHERIT FALSE",
                f.owner, f.runtime
            ),
            "owns objects",
            "login can act as",
        ),
        (
            "owning palisade.current_tenant_ids() through a role",
            format!(
                "CREATE ROLE \"{side}\" NOLOGIN; GRANT \"{side}\" TO \"{}\"; \
                 ALTER FUNCTION palisade.current_tenant_ids() OWNER TO \"{side}\"",
                f.runtime
            ),
            "owns objects",
            "login can act as",
        ),
        (
            // The cluster-wide palisade_runtime group is shared by tests that
            // run in parallel, so this goes one level down: a BYPASSRLS role
            // that the side role (granted to this test's runtime login) is a
            // member of. verify_structure walks the same chain from the
            // group's members.
            "a BYPASSRLS role two memberships away",
            format!(
                "CREATE ROLE \"{side}\" NOLOGIN; CREATE ROLE \"{side}_b\" NOLOGIN BYPASSRLS; \
                 GRANT \"{side}_b\" TO \"{side}\"; GRANT \"{side}\" TO \"{}\"",
                f.runtime
            ),
            "BYPASSRLS",
            "superuser or BYPASSRLS",
        ),
    ];
    for (what, grant, readiness_needle, verify_needle) in cases {
        let mut su = f.superuser_db_conn().await;
        for stmt in split_statements(&grant) {
            su.execute(sqlx::AssertSqlSafe(stmt)).await.unwrap();
        }
        let fresh = Database::connect_runtime(&f.settings).unwrap();
        let (state, reason) = db::health_check(&fresh).await;
        assert_eq!(state, DatabaseHealth::RoleUnsafe, "{what}: {reason}");
        assert!(reason.contains(readiness_needle), "{what}: {reason}");
        let e = db::start(&f.settings).await.unwrap_err();
        assert!(
            e.0.contains(readiness_needle),
            "{what}: serve must refuse: {e}"
        );
        fresh.close().await;
        if !verify_needle.is_empty() {
            let problems = db::verify_structure(&mut su).await.unwrap().join("\n");
            assert!(problems.contains(verify_needle), "{what}: {problems}");
        }
        // Undo.
        let undo = format!(
            "ALTER FUNCTION palisade.current_tenant_ids() OWNER TO \"{owner}\"; \
             REVOKE \"{owner}\" FROM \"{rt}\"; \
             DROP ROLE IF EXISTS \"{side}\"; DROP ROLE IF EXISTS \"{side}_b\"",
            owner = f.owner,
            rt = f.runtime,
        );
        for stmt in split_statements(&undo) {
            let _ = su.execute(sqlx::AssertSqlSafe(stmt)).await;
        }
        su.close().await.unwrap();
    }
    let again = Database::connect_runtime(&f.settings).unwrap();
    assert_eq!(db::health_check(&again).await.0, DatabaseHealth::Up);
    again.close().await;
    database.close().await;
}

#[tokio::test]
async fn serve_start_up_migrates_or_refuses() {
    let Some(f) = Fixture::new("start").await else {
        return;
    };
    // auto_migrate = false leaves the schema behind, and the server starts.
    let mut manual = f.settings.clone();
    manual.auto_migrate = false;
    let database = db::start(&manual).await.unwrap();
    assert_eq!(
        db::health_check(&database).await.0,
        DatabaseHealth::Schema(SchemaVerdict::Behind)
    );
    database.close().await;

    // auto_migrate = true applies the migrations at start.
    let mut auto = f.settings.clone();
    auto.auto_migrate = true;
    let database = db::start(&auto).await.unwrap();
    assert_eq!(db::health_check(&database).await.0, DatabaseHealth::Up);
    database.close().await;

    // A schema newer than the binary is refused, with or without
    // auto_migrate, and so is one that is newer and damaged at once.
    let mut su = f.superuser_db_conn().await;
    su.execute(
        "INSERT INTO palisade._sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (9999, 'from the future', true, '\\x00', 0)",
    )
    .await
    .unwrap();
    for settings in [&manual, &auto] {
        let e = db::start(settings).await.unwrap_err();
        assert!(e.0.contains("newer than this binary"), "{e}");
    }
    su.execute("UPDATE palisade._sqlx_migrations SET checksum = '\\x00' WHERE version = 1")
        .await
        .unwrap();
    for settings in [&manual, &auto] {
        let e = db::start(settings).await.unwrap_err();
        assert!(
            e.0.contains("newer than this binary") || e.0.contains("migrate verify"),
            "{e}"
        );
    }
    su.close().await.unwrap();
}

#[tokio::test]
async fn serve_refuses_a_login_outside_the_runtime_group_on_a_migrated_database() {
    let Some(f) = Fixture::with("outsider", Roles::Changed).await else {
        return;
    };
    f.migrate().await;
    // Two logins that cannot read the schema at all, because neither is in
    // palisade_runtime: a plain one, and one with BYPASSRLS. Both must be
    // refused as unsafe, not treated as an unreachable database.
    for (suffix, attrs, needle) in [
        ("plain", "", "is not a member of palisade_runtime"),
        ("bypass", "BYPASSRLS", "BYPASSRLS"),
    ] {
        let user = format!("{}_{suffix}", f.owner);
        let pw = password();
        let mut su = admin(&f.admin_url).await;
        su.execute(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE \"{user}\" LOGIN {attrs} PASSWORD '{pw}'"
        )))
        .await
        .unwrap();
        su.execute(sqlx::AssertSqlSafe(format!(
            "GRANT CONNECT ON DATABASE \"{}\" TO \"{user}\"",
            f.database
        )))
        .await
        .unwrap();
        let pw_file = f.dir.join(format!("{suffix}.password"));
        write_password(&pw_file, &pw);
        let mut settings = f.settings.clone();
        settings.runtime = config::DbLogin {
            user: user.clone(),
            password_file: pw_file,
        };
        settings.auto_migrate = false;
        let e = db::start(&settings).await.unwrap_err();
        assert!(e.0.contains(needle), "{suffix}: {e}");
        su.execute(sqlx::AssertSqlSafe(format!(
            "REVOKE ALL ON DATABASE \"{}\" FROM \"{user}\"",
            f.database
        )))
        .await
        .unwrap();
        su.close().await.unwrap();
    }
}

#[tokio::test]
async fn serve_starts_not_ready_when_the_database_is_unreachable() {
    // Needs no Postgres: nothing listens on the port.
    let dir = common::temp_dir("pg-start-down");
    write_password(&dir.join("runtime.password"), "unused");
    write_password(&dir.join("owner.password"), "unused");
    let port = common::free_port();
    let settings = db_settings(
        &format!(
            "[database]\nhost = \"127.0.0.1\"\nport = {port}\nname = \"p\"\nuser = \"app\"\n\
             password_file = \"runtime.password\"\ntls = \"disable\"\nconnect_timeout_secs = 1\n\
             [database.migration]\nuser = \"owner\"\npassword_file = \"owner.password\"\n"
        ),
        &dir,
    );
    assert!(settings.auto_migrate);
    let inherited = inherited_refused_env();
    if !inherited.is_empty() {
        let e = db::start(&settings).await.unwrap_err();
        assert_refused_for(&e, &inherited);
        return;
    }
    let database = db::start(&settings).await.unwrap();
    assert_eq!(db::health_check(&database).await.0, DatabaseHealth::Down);
    database.close().await;
}

#[cfg(unix)]
#[test]
fn check_config_checks_the_database_files() {
    // Needs no Postgres. check-config and serve read the password files and
    // the CA file before binding, and report problems as config errors.
    use std::os::unix::fs::PermissionsExt;
    let pki = common::pki("pg-check", &["localhost"]);
    let dir = &pki.dir;
    write_password(&dir.join("runtime.password"), "pw");
    let body = |extra: &str| {
        format!(
            "[listen.admin]\nbind = \"127.0.0.1\"\nport = 1\n\
             [listen.agent]\nbind = \"127.0.0.1\"\nport = 2\nclient_ca_file = \"agent-ca.crt\"\n\
             [database]\nhost = \"127.0.0.1\"\nname = \"p\"\nuser = \"app\"\n\
             password_file = \"runtime.password\"\n{extra}"
        )
    };
    let check = |extra: &str| {
        let path = common::write_config(&pki, &body(extra));
        let out = Command::new(BIN)
            .args(["check-config", "-c", path.to_str().unwrap()])
            .env_remove("PGPASSWORD")
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, err) = check("tls = \"disable\"\n");
    assert_eq!(code, Some(0), "{err}");

    std::fs::set_permissions(
        dir.join("runtime.password"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let (code, err) = check("tls = \"disable\"\n");
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("database.password_file") && err.contains("chmod 600"),
        "{err}"
    );
    std::fs::set_permissions(
        dir.join("runtime.password"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    std::fs::write(dir.join("empty-ca.pem"), "# no certificates here\n").unwrap();
    let (code, err) = check("ca_file = \"empty-ca.pem\"\n");
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("database.ca_file") && err.contains("no PEM certificates"),
        "{err}"
    );

    let (code, err) = check(
        "tls = \"disable\"\n[database.migration]\nuser = \"owner\"\npassword_file = \"missing.password\"\n",
    );
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("database.migration.password_file"), "{err}");

    let path = common::write_config(&pki, &body("tls = \"disable\"\n"));
    let out = Command::new(BIN)
        .args(["check-config", "-c", path.to_str().unwrap()])
        .env("PGOPTIONS", "-c row_security=off")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("PGOPTIONS"), "{err}");
}

/// An application with one member, for the store tests (#72).
fn application(n: u128, files: &[u8]) -> palisade_server::apps::Application {
    use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
    use palisade_server::apps::{Application, Member, Role, Source};
    Application {
        id: Uuid7::from_bytes(*id(n).as_bytes()).unwrap(),
        keys: vec![format!("root:programfiles\\app{n}")],
        name: format!("App {n}"),
        custom_name: false,
        vendor: Some("Org".into()),
        version_range: Some(("1.0".into(), "2.0".into())),
        members: files
            .iter()
            .map(|f| Member {
                sha256: Sha256Hex::from_bytes([*f; 32]),
                role: Role::Exe,
                confidence: 90,
                version: Some("1.0".into()),
                pinned: *f % 2 == 0,
            })
            .collect(),
        publishers: vec!["Vendor".into()],
        install_locations: vec![r"c:\program files\app".into()],
        product_codes: vec!["{P}".into()],
        pfns: Vec::new(),
        source: Source::Heuristic,
        confidence: 90,
        shared_component: false,
        first_seen: Timestamp::from_unix_micros(1_793_491_200_123_456),
        last_active: Timestamp::from_unix_micros(1_793_491_300_000_001),
        last_seen: None,
        device_count: 3,
        user_count: 2,
        tags: vec!["t".into()],
        category: None,
        excluded: vec![Sha256Hex::from_bytes([9; 32])],
    }
}

#[tokio::test]
async fn applications_round_trip_and_stay_in_their_tenant() {
    use palisade_proto::events::{Sha256Hex, TenantId, Uuid7};
    use palisade_server::apps::{ApplicationStore, PgApplications, StoreError};
    let Some(f) = Fixture::new("apps").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;
    let t = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = PgApplications::new(database.clone());

    let (one, two) = (application(0x100, &[1, 2]), application(0x200, &[3]));
    store
        .save(t(a), &[one.clone(), two.clone()], &[])
        .await
        .unwrap();
    assert_eq!(store.list(t(a)).await.unwrap(), [one.clone(), two.clone()]);
    assert_eq!(store.get(t(a), one.id).await.unwrap().as_ref(), Some(&one));
    // Tenant B sees none of it, and may hold the same files.
    assert!(store.list(t(b)).await.unwrap().is_empty());
    assert_eq!(store.get(t(b), one.id).await.unwrap(), None);
    store
        .save(t(b), &[application(0x300, &[1])], &[])
        .await
        .unwrap();

    // A file in two applications is refused, and nothing changes.
    let mut dup = two.clone();
    dup.members.insert(0, one.members[0].clone());
    assert_eq!(
        store.save(t(a), &[dup.clone()], &[]).await,
        Err(StoreError::Conflict(Sha256Hex::from_bytes([1; 32])))
    );
    assert_eq!(store.list(t(a)).await.unwrap(), [one.clone(), two.clone()]);

    // Moving it within one save works; an update replaces the members.
    let mut emptied = one.clone();
    emptied
        .members
        .retain(|m| m.sha256 != Sha256Hex::from_bytes([1; 32]));
    emptied.name = "Renamed".into();
    store
        .save(t(a), &[emptied.clone(), dup.clone()], &[])
        .await
        .unwrap();
    assert_eq!(
        store.list(t(a)).await.unwrap(),
        [emptied.clone(), dup.clone()]
    );

    // Removal deletes the members too.
    store.save(t(a), &[], &[emptied.id]).await.unwrap();
    assert_eq!(store.list(t(a)).await.unwrap(), [dup]);

    // Tenant A cannot write into tenant B: RLS refuses the insert.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let e = sqlx::query(
        "INSERT INTO palisade.application (id, tenant_id, name, source, confidence)
         VALUES ($1, $2, 'x', 'manual', 100)",
    )
    .bind(id(0x400))
    .bind(b)
    .execute(tx.conn())
    .await
    .unwrap_err();
    assert_sqlstate(&e, "42501");
    tx.rollback().await.unwrap();

    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    database.close().await;
}

/// A stored readiness report (#71) for `group` of the tenant, minimal but
/// well formed.
fn readiness_report(
    id_n: u128,
    group: Option<Uuid>,
    would_block: u64,
) -> palisade_server::lookback::store::StoredReport {
    use palisade_proto::events::Uuid7;
    let id7 = |u: Uuid| Uuid7::from_bytes(*u.as_bytes()).unwrap();
    palisade_server::lookback::store::StoredReport {
        id: id7(id(id_n)),
        group: group.map(id7),
        created_at: 1_764_201_600,
        policy: (id(0x9).to_string(), 3),
        window: (1_764_201_600 - 14 * 86_400, 1_764_201_600),
        devices: 2,
        devices_ready: 1,
        would_block,
        report: serde_json::json!({"totals": {"would_block": would_block}}),
    }
}

#[tokio::test]
async fn readiness_reports_are_tenant_scoped() {
    use palisade_proto::events::{TenantId, Uuid7};
    use palisade_server::lookback::store::{PgReports, ReportStore};
    let Some(f) = Fixture::new("readiness").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    let (group_a, group_b) = (id(0xa1), id(0xb1));
    seed(&f, root, a, group_a, "tenant-a").await;
    seed(&f, root, b, group_b, "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let store = PgReports::new(Database::connect_runtime(&f.settings).unwrap());

    let mut first = readiness_report(0x100, Some(group_a), 5);
    first.report["inbox_coverage_source"] = "live_group".into();
    first.report["inbox_coverage"] = serde_json::to_value(palisade_server::inbox::scan::Coverage {
        group: first.group,
        apps_detected: 4,
        apps_decided: 2,
        coverage_pct: 50.0,
        ..Default::default()
    })
    .unwrap();
    store.save(tenant(a), first.clone()).await.unwrap();
    let second = readiness_report(0x101, None, 0);
    store.save(tenant(a), second.clone()).await.unwrap();
    store
        .save(tenant(b), readiness_report(0x102, Some(group_b), 1))
        .await
        .unwrap();

    // A reads its own, newest first, and never B's.
    // The database sets `created_at` itself (touch_row): the caller's value
    // is not stored.
    let got = store.get(tenant(a), first.id).await.unwrap().unwrap();
    assert_ne!(got.created_at, first.created_at);
    assert_eq!(
        palisade_server::lookback::store::StoredReport {
            created_at: first.created_at,
            ..got
        },
        first
    );
    let list = store.list(tenant(a), None, 10).await.unwrap();
    assert_eq!(
        list.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![second.id, first.id]
    );
    assert!(list.iter().all(|r| r.report.is_null()));
    assert_eq!(
        store.list(tenant(a), first.group, 10).await.unwrap().len(),
        1
    );
    let observed = store
        .coverage_observations(tenant(a), first.group, first.window)
        .await
        .unwrap();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].report_id, first.id);
    assert_eq!(observed[0].coverage.apps_decided, 2);
    assert!(
        store
            .coverage_observations(tenant(b), None, first.window)
            .await
            .unwrap()
            .is_empty()
    );
    let b_report = readiness_report(0x102, Some(group_b), 1).id;
    assert_eq!(store.get(tenant(a), b_report).await.unwrap(), None);
    // The same ID again is refused, not replaced.
    assert!(store.save(tenant(a), first.clone()).await.is_err());
    // A report in A cannot name B's group: the foreign key includes
    // tenant_id.
    assert!(
        store
            .save(tenant(a), readiness_report(0x103, Some(group_b), 0))
            .await
            .is_err()
    );

    // The runtime role cannot update a report, even its own.
    let database = Database::connect_runtime(&f.settings).unwrap();
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let e = sqlx::query("UPDATE palisade.readiness_report SET would_block = 0")
        .execute(tx.conn())
        .await
        .unwrap_err();
    assert_sqlstate(&e, "42501");
    tx.rollback().await.unwrap();

    // The structure check covers the new table.
    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
}

/// A review item (#75) of the tenant, minimal but well formed.
fn review_item(n: u128) -> palisade_server::recommend::review::Item {
    serde_json::from_value(serde_json::json!({
        "id": id(n).to_string(),
        "key": format!("file:{n}"),
        "cluster": format!("file:{n}"),
        "files": [],
        "identity": "hash",
        "rules": [],
        "explanation": "x",
        "guardrails": [],
        "simulation": null,
        "destination": {"group": null, "global": false, "devices": 0},
        "status": "approved",
        "approvals": [{"actor": "ann", "at": "2026-11-02T00:00:00.000000Z"}],
        "dismiss_scope": null,
        "change": null,
        "run": null,
        "created_at": "2026-11-02T00:00:00.000000Z",
    }))
    .unwrap()
}

#[tokio::test]
async fn legacy_reviewer_hold_is_recovered_from_the_items_audit_history() {
    use palisade_proto::events::{TenantId, Uuid7};
    use palisade_server::recommend::guard::{GuardId, GuardrailResult, Severity};
    use palisade_server::recommend::review::store::{PgReview, ReviewStore, Step};
    use palisade_server::recommend::review::{Action, AuditEntry, Status, auto_approve, edit};

    let Some(f) = Fixture::new("legacy_hold").await else {
        return;
    };
    f.migrate().await;
    let org = id(0xa);
    seed(&f, id(1), org, id(0xa1), "tenant-a").await;
    let tenant = TenantId(Uuid7::from_bytes(*org.as_bytes()).unwrap());
    let store = PgReview::new(Database::connect_runtime(&f.settings).unwrap());

    for (n, action, expected) in [
        (0x100, Some(Action::Hold), Some(true)),
        (0x101, Some(Action::Proposed), Some(false)),
        (0x102, None, None),
    ] {
        let mut item = review_item(n);
        item.status = Status::Held;
        item.approvals.clear();
        item.guardrails.push(GuardrailResult {
            id: GuardId::LowEvidence,
            severity: Severity::Hold,
            message: "few devices".into(),
            custom_id: None,
        });
        assert!(
            !serde_json::to_value(&item)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("reviewer_hold")
        );
        let entries = action
            .into_iter()
            .map(|action| {
                let proposed = action == Action::Proposed;
                AuditEntry {
                    item: item.id,
                    key: item.key.clone(),
                    at: item.created_at,
                    actor: if proposed { "engine" } else { "ann" }.into(),
                    action,
                    reason: None,
                    from: if proposed { None } else { Some(Status::Held) },
                    to: Status::Held,
                    guardrails: vec!["G013:hold".into()],
                    simulation: None,
                }
            })
            .collect();
        store
            .commit(
                tenant,
                Step {
                    items: vec![item.clone()],
                    entries,
                    ..Step::default()
                },
            )
            .await
            .unwrap();
        let mut loaded = store.item(tenant, item.id).await.unwrap().unwrap();
        assert_eq!(loaded.reviewer_hold, expected);
        for list in [
            store.all_items(tenant).await.unwrap(),
            store.items(tenant, &[Status::Held]).await.unwrap(),
        ] {
            assert_eq!(list.iter().find(|i| i.id == item.id), Some(&loaded));
        }

        let audit = edit(&mut loaded, vec![], vec![], None, "ann", item.created_at).unwrap();
        store
            .commit(
                tenant,
                Step {
                    items: vec![loaded],
                    entries: vec![audit],
                    ..Step::default()
                },
            )
            .await
            .unwrap();
        let mut refreshed = store.item(tenant, item.id).await.unwrap().unwrap();
        let held = expected.unwrap_or(true);
        assert_eq!(refreshed.reviewer_hold, Some(held));
        assert_eq!(auto_approve(&mut refreshed, item.created_at).is_err(), held);
    }
}

#[tokio::test]
async fn pg_review_group_profiles_persist_with_tenant_isolation() {
    use palisade_proto::events::{TenantId, Uuid7};
    use palisade_server::recommend::profile::{
        GroupProfile, Schedule, ScheduleCadence, VersionFloorPolicy,
    };
    use palisade_server::recommend::review::store::{PgReview, ReviewStore};

    let Some(f) = Fixture::new("review_profiles").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let group = Uuid7::from_bytes(*id(0xa1).as_bytes()).unwrap();
    let store = PgReview::new(Database::connect_runtime(&f.settings).unwrap());

    assert_eq!(store.group_profile(tenant(a), group).await.unwrap(), None);

    let mut profile = GroupProfile::default();
    profile.config.version_floor_policy = VersionFloorPolicy::ObservedMinMinusMajor;
    profile.schedule = Schedule {
        cadence: ScheduleCadence::Daily,
        hour_utc: 5,
        weekday: None,
    };
    store
        .save_group_profile(tenant(a), group, profile.clone())
        .await
        .unwrap();
    assert_eq!(
        store.group_profile(tenant(a), group).await.unwrap(),
        Some(profile)
    );
    // Tenant B cannot see tenant A's saved group profile.
    assert_eq!(store.group_profile(tenant(b), group).await.unwrap(), None);
}

#[tokio::test]
async fn recommendation_review_is_tenant_scoped_and_append_only() {
    use palisade_proto::events::{TenantId, Timestamp, Uuid7};
    use palisade_server::recommend::review::store::{PgReview, ReviewStore, Step, StoreError};
    use palisade_server::recommend::review::{
        AUTO_ACTOR, Action, AuditEntry, ChangeRecord, Status,
    };
    let Some(f) = Fixture::new("review").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let u7 = |u: Uuid| Uuid7::from_bytes(*u.as_bytes()).unwrap();
    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = PgReview::new(database.clone());
    let now = Timestamp::from_unix_micros(1_793_491_200_000_000).unwrap();

    let item = review_item(0x100);
    let entry = AuditEntry {
        item: item.id,
        key: item.key.clone(),
        at: now,
        actor: "ann".into(),
        action: Action::Approve,
        reason: None,
        from: Some(Status::Proposed),
        to: Status::Approved,
        guardrails: vec![],
        simulation: None,
    };
    let saved = store
        .commit(
            tenant(a),
            Step {
                items: vec![item.clone()],
                entries: vec![entry.clone()],
                ..Step::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(saved[0].revision, 1);
    assert_eq!(
        store.item(tenant(a), item.id).await.unwrap(),
        Some(saved[0].clone())
    );
    assert_eq!(store.history(tenant(a), item.id).await.unwrap(), [entry]);
    assert_eq!(
        store
            .items(tenant(a), &[Status::Approved])
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .items(tenant(a), &[Status::Held])
            .await
            .unwrap()
            .is_empty()
    );
    // Tenant B sees none of it.
    assert_eq!(store.item(tenant(b), item.id).await.unwrap(), None);
    assert!(store.items(tenant(b), &[]).await.unwrap().is_empty());
    assert!(store.history(tenant(b), item.id).await.unwrap().is_empty());

    // A stale write loses and changes nothing.
    assert_eq!(
        store
            .commit(
                tenant(a),
                Step {
                    items: vec![item.clone()],
                    ..Step::default()
                },
            )
            .await,
        Err(StoreError::Stale(item.id))
    );

    // A reviewer hold with no guardrail findings survives a database round trip.
    let mut held = review_item(0x101);
    let audit = palisade_server::recommend::review::act(
        &mut held,
        Action::Hold,
        "ann",
        Some("independent review"),
        now,
    )
    .unwrap();
    store
        .commit(
            tenant(a),
            Step {
                items: vec![held.clone()],
                entries: vec![audit.clone()],
                ..Step::default()
            },
        )
        .await
        .unwrap();
    let mut restored = store.item(tenant(a), held.id).await.unwrap().unwrap();
    assert_eq!(restored.reviewer_hold, Some(true));
    assert_eq!(restored.status, Status::Held);
    assert!(palisade_server::recommend::review::auto_approve(&mut restored, now).is_err());
    assert_eq!(store.history(tenant(a), held.id).await.unwrap(), [audit]);
    assert!(store.item(tenant(b), held.id).await.unwrap().is_none());

    // An auto-applied change with the item, then its revert.
    let doc: palisade_policy::model::PolicyDocument = serde_json::from_value(serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {"id": id(0x9).to_string(), "name": "P", "revision": 2, "mode": "audit"},
    }))
    .unwrap();
    let change = palisade_server::recommend::change::PolicyChange {
        base_revision: 1,
        document: doc,
        added: vec![],
        removed: vec![],
        created_set: None,
    };
    let record = ChangeRecord {
        id: u7(id(0x200)),
        actor: AUTO_ACTOR.into(),
        at: now,
        items: vec![item.id],
        change: change.clone(),
        reverted_by: None,
    };
    let mut applied = saved[0].clone();
    applied.status = Status::Applied;
    applied.change = Some(record.id);
    let saved = store
        .commit(
            tenant(a),
            Step {
                max_per_day: Some(1),
                changes: vec![record.clone()],
                items: vec![applied],
                ..Step::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(saved[0].revision, 2);
    // Counted by the change's own time, as the memory store does.
    let later = Timestamp::from_unix_micros(now.unix_micros() + 1).unwrap();
    assert_eq!(store.auto_applied_since(tenant(a), now).await.unwrap(), 1);
    assert_eq!(store.auto_applied_since(tenant(a), later).await.unwrap(), 0);
    assert_eq!(store.auto_applied_since(tenant(b), now).await.unwrap(), 0);
    assert_eq!(
        store.change(tenant(a), record.id).await.unwrap(),
        Some(record.clone())
    );
    assert_eq!(store.change(tenant(b), record.id).await.unwrap(), None);
    // Two workers each see one slot left. Only one new draft may commit.
    let next_step = |n: u128| {
        let mut item = review_item(n);
        let change = u7(id(n + 0x10));
        item.status = Status::Applied;
        item.change = Some(change);
        Step {
            max_per_day: Some(2),
            changes: vec![ChangeRecord {
                id: change,
                items: vec![item.id],
                ..record.clone()
            }],
            items: vec![item],
            ..Step::default()
        }
    };
    let (one, two) = tokio::join!(
        store.commit(tenant(a), next_step(0x210)),
        store.commit(tenant(a), next_step(0x211))
    );
    assert!(matches!(
        (one, two),
        (Ok(_), Err(StoreError::AutoApplyLimit)) | (Err(StoreError::AutoApplyLimit), Ok(_))
    ));
    assert_eq!(store.auto_applied_since(tenant(a), now).await.unwrap(), 2);
    let back = ChangeRecord {
        id: u7(id(0x201)),
        actor: "ann".into(),
        items: vec![item.id],
        change,
        ..record.clone()
    };
    let original = ChangeRecord {
        reverted_by: Some(back.id),
        ..record.clone()
    };
    store
        .commit(
            tenant(a),
            Step {
                changes: vec![back.clone(), original.clone()],
                ..Step::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.change(tenant(a), record.id).await.unwrap(),
        Some(original.clone())
    );
    // A change is reverted once.
    assert_eq!(
        store
            .commit(
                tenant(a),
                Step {
                    changes: vec![original],
                    ..Step::default()
                },
            )
            .await,
        Err(StoreError::Stale(record.id))
    );

    // History is append-only, items are never deleted, and a change's
    // record cannot be rewritten.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    for sql in [
        "UPDATE palisade.recommendation_audit SET actor = 'x'",
        "DELETE FROM palisade.recommendation_audit",
        "DELETE FROM palisade.recommendation_item",
        "UPDATE palisade.recommendation_change SET record = '{}'",
    ] {
        sqlx::query("SAVEPOINT s").execute(tx.conn()).await.unwrap();
        let err = sqlx::query(sql).execute(tx.conn()).await.unwrap_err();
        assert_sqlstate(&err, "42501");
        sqlx::query("ROLLBACK TO SAVEPOINT s")
            .execute(tx.conn())
            .await
            .unwrap();
    }
    tx.rollback().await.unwrap();

    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    database.close().await;
}

/// A stored discovery import (#73) with two items.
fn discovery_import(id_n: u128) -> palisade_server::discovery::Import {
    use palisade_proto::discovery::{Action, DiscoveryItem, DiscoverySource, Rejected};
    use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
    let item = |n: u8| {
        let mut it = DiscoveryItem::new(DiscoverySource::Csv, Action::Blocked);
        it.sha256 = Some(Sha256Hex::from_bytes([n; 32]));
        it.path = Some(format!("C:\\t\\{n}.exe"));
        it.device_name = Some("HOST-1".into());
        it.time = Timestamp::from_unix_micros(1_764_000_000_000_000);
        it
    };
    palisade_server::discovery::Import {
        group: None,
        id: Uuid7::from_bytes(*id(id_n).as_bytes()).unwrap(),
        source: DiscoverySource::Csv,
        file_name: "export.csv".into(),
        uploaded_by: "admin".into(),
        uploaded_at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
        bytes: 123,
        sha256: Sha256Hex::from_bytes([7; 32]),
        device_name: None,
        items: vec![item(1), item(2)],
        programs: Vec::new(),
        rejected: vec![Rejected {
            at: 3,
            reason: "bad".into(),
        }],
        rejected_total: 1,
        skipped: 0,
        truncated: false,
        partial: false,
    }
}

#[tokio::test]
async fn discovery_imports_are_tenant_scoped() {
    use palisade_proto::events::{TenantId, Uuid7};
    use palisade_server::discovery::store::{ImportStore, PgImports};
    let Some(f) = Fixture::new("discovery").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = PgImports::new(database.clone());

    let one = discovery_import(0x100);
    store.save(tenant(a), &one).await.unwrap();
    assert_eq!(
        store.get(tenant(a), one.id).await.unwrap().as_ref(),
        Some(&one)
    );
    assert_eq!(store.list(tenant(a), 10).await.unwrap(), [one.summary()]);
    assert_eq!(store.items(tenant(a)).await.unwrap(), one.items);
    // B sees none of it; the same ID again is refused.
    assert_eq!(store.get(tenant(b), one.id).await.unwrap(), None);
    assert!(store.list(tenant(b), 10).await.unwrap().is_empty());
    assert!(store.items(tenant(b)).await.unwrap().is_empty());
    assert!(store.save(tenant(a), &one).await.is_err());

    let group_a = tenant(id(0xa1)).0;
    let group_b = tenant(id(0xb1)).0;
    assert!(
        store
            .group_items(tenant(a), group_a)
            .await
            .unwrap()
            .is_empty()
    );
    let mut scoped = discovery_import(0x101);
    scoped.group = Some(group_a);
    store.save(tenant(a), &scoped).await.unwrap();
    assert_eq!(
        store.get(tenant(a), scoped.id).await.unwrap(),
        Some(scoped.clone())
    );
    assert_eq!(
        store.group_items(tenant(a), group_a).await.unwrap(),
        scoped.items
    );
    assert!(
        store
            .group_items(tenant(a), group_b)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .group_items(tenant(b), group_a)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.groups(tenant(a)).await.unwrap(), [group_a].into());
    assert!(store.groups(tenant(b)).await.unwrap().is_empty());
    scoped.id = tenant(id(0x102)).0;
    scoped.group = Some(group_b);
    assert!(store.save(tenant(a), &scoped).await.is_err());

    // Imports are never updated, and A cannot write into B.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let e = sqlx::query("UPDATE palisade.discovery_import SET bytes = 0")
        .execute(tx.conn())
        .await
        .unwrap_err();
    assert_sqlstate(&e, "42501");
    tx.rollback().await.unwrap();
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let e = sqlx::query(
        "INSERT INTO palisade.discovery_item (tenant_id, import_id, ordinal, file_sha256, item)
         VALUES ($1, $2, 9, $3, '{}')",
    )
    .bind(b)
    .bind(id(0x100))
    .bind(vec![0_u8; 32])
    .execute(tx.conn())
    .await
    .unwrap_err();
    assert_sqlstate(&e, "42501");
    tx.rollback().await.unwrap();

    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    database.close().await;
}

/// An open inbox item (#79) of group `group`.
fn inbox_item(n: u128, group: Option<Uuid>, key: &str) -> palisade_server::inbox::Item {
    serde_json::from_value(serde_json::json!({
        "id": id(n).to_string(),
        "group": group.map(|g| g.to_string()),
        "key": key,
        "subject": {"type": "file", "sha256": "ab".repeat(32), "name": null},
        "kind": "unmanaged",
        "status": "open",
        "files": ["ab".repeat(32)],
        "decided_files": 0,
        "devices": 2,
        "users": 1,
        "executions": 6,
        "would_block": 0,
        "first_seen": null,
        "last_seen": null,
        "signals": {"unsigned": true, "user_writable": false, "masquerade": false,
                    "propagating": false, "publisher_product": false},
        "catalogue": null,
        "score": 35,
        "band": "low",
        "opened_at": "2026-11-02T00:00:00.000000Z",
        "escalated_at": null,
        "assignee": null,
        "snoozed_until": null,
        "ignore": null,
        "decision": null,
        "resolution": null,
    }))
    .unwrap()
}

#[tokio::test]
async fn the_inbox_is_tenant_scoped_and_append_only() {
    use palisade_proto::events::{TenantId, Timestamp, Uuid7};
    use palisade_server::inbox::store::{GroupFilter, InboxStore, PgInbox, StoreError};
    use palisade_server::inbox::{Triage, act};
    let Some(f) = Fixture::new("inbox").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    let (ga, gb) = (id(0xa1), id(0xb1));
    seed(&f, root, a, ga, "tenant-a").await;
    seed(&f, root, b, gb, "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let u7 = |u: Uuid| Uuid7::from_bytes(*u.as_bytes()).unwrap();
    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = PgInbox::new(database.clone());
    let now = Timestamp::from_unix_micros(1_793_577_600_000_000).unwrap();

    let item = inbox_item(0x100, Some(ga), "file:x");
    let wide = inbox_item(0x101, None, "file:x");
    let entry = palisade_server::inbox::AuditEntry {
        item: item.id,
        key: item.key.clone(),
        at: now,
        actor: "engine".into(),
        action: palisade_server::inbox::Action::Opened,
        reason: None,
        from: None,
        to: palisade_server::inbox::Status::Open,
    };
    let saved = store
        .commit(
            tenant(a),
            vec![item.clone(), wide.clone()],
            vec![entry.clone()],
        )
        .await
        .unwrap();
    assert_eq!(saved[0].revision, 1);
    assert_eq!(
        store.item(tenant(a), item.id).await.unwrap(),
        Some(saved[0].clone())
    );
    assert_eq!(store.history(tenant(a), item.id).await.unwrap(), [entry]);
    let by = |g| store.items(tenant(a), g);
    assert_eq!(
        by(GroupFilter::Is(Some(u7(ga)))).await.unwrap(),
        [saved[0].clone()]
    );
    assert_eq!(by(GroupFilter::Is(None)).await.unwrap(), [saved[1].clone()]);
    assert_eq!(by(GroupFilter::Any).await.unwrap().len(), 2);
    // Tenant B sees none of it.
    assert_eq!(store.item(tenant(b), item.id).await.unwrap(), None);
    assert!(
        store
            .items(tenant(b), GroupFilter::Any)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(store.history(tenant(b), item.id).await.unwrap().is_empty());

    // A stale write loses; so does a second item with a taken key.
    assert_eq!(
        store.commit(tenant(a), vec![item.clone()], vec![]).await,
        Err(StoreError::Stale(item.id))
    );
    let dup = inbox_item(0x102, Some(ga), "file:x");
    assert_eq!(
        store.commit(tenant(a), vec![dup.clone()], vec![]).await,
        Err(StoreError::Stale(dup.id))
    );
    // A group of another tenant is refused by the foreign key.
    assert!(
        store
            .commit(
                tenant(a),
                vec![inbox_item(0x103, Some(gb), "file:y")],
                vec![]
            )
            .await
            .is_err()
    );

    // A fresh read saves, with the triage action's history.
    let mut fresh = saved[0].clone();
    let e = act(
        &mut fresh,
        Triage::Assign {
            to: Some("bob".into()),
        },
        "ann",
        None,
        now,
    )
    .unwrap();
    let again = store.commit(tenant(a), vec![fresh], vec![e]).await.unwrap();
    assert_eq!(again[0].revision, 2);
    assert_eq!(again[0].assignee.as_deref(), Some("bob"));
    assert_eq!(store.history(tenant(a), item.id).await.unwrap().len(), 2);

    // History is append-only, items are never deleted, and an item's key
    // and group never change.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    for sql in [
        "UPDATE palisade.inbox_audit SET actor = 'x'",
        "DELETE FROM palisade.inbox_audit",
        "DELETE FROM palisade.inbox_item",
        "UPDATE palisade.inbox_item SET key = 'other'",
        "UPDATE palisade.inbox_item SET group_id = NULL",
    ] {
        sqlx::query("SAVEPOINT s").execute(tx.conn()).await.unwrap();
        let err = sqlx::query(sql).execute(tx.conn()).await.unwrap_err();
        assert_sqlstate(&err, "42501");
        sqlx::query("ROLLBACK TO SAVEPOINT s")
            .execute(tx.conn())
            .await
            .unwrap();
    }
    tx.rollback().await.unwrap();

    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    database.close().await;
}

/// A stored baseline (#77) with two entries.
fn baseline(id_n: u128, version: u32) -> palisade_server::baseline::Baseline {
    use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
    use palisade_server::apps::FileKind;
    use palisade_server::baseline::{Baseline, BaselineSource, Entry, Filter, digest};
    let entry = |n: u8| Entry {
        sha256: Sha256Hex::from_bytes([n; 32]),
        authenticode_sha256: None,
        path: Some(format!("%windir%\\{n}.exe")),
        kind: FileKind::Exe,
        script_kind: None,
        signer: None,
        product: Some("P".into()),
        version_product: None,
        version: None,
        size: Some(10),
        fixed_volume: Some(true),
        user_writable: Some(false),
        masquerade: 0,
    };
    let entries = vec![entry(1), entry(2)];
    Baseline {
        id: Uuid7::from_bytes(*id(id_n).as_bytes()).unwrap(),
        name: "Gold".into(),
        version,
        description: Some("image".into()),
        source: BaselineSource::TemplateImage,
        source_ref: "device".into(),
        os: Some("Windows 11".into()),
        os_build: None,
        arch: Some("x64".into()),
        tags: vec!["vdi".into()],
        created_at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
        created_by: "admin".into(),
        digest: digest(&entries),
        confidence: 100,
        partial: true,
        filter: Filter::default(),
        entries,
    }
}

#[tokio::test]
async fn baselines_and_drift_reports_are_tenant_scoped() {
    use palisade_proto::events::{TenantId, Timestamp, Uuid7};
    use palisade_server::baseline::drift::{
        Definition, Metrics, Options, ReferenceSpec, Run, Target, Thresholds,
    };
    use palisade_server::baseline::store::{BaselineStore, PgBaselines};
    let Some(f) = Fixture::new("baseline").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let uuid7 = |n: u128| Uuid7::from_bytes(*id(n).as_bytes()).unwrap();
    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = PgBaselines::new(database.clone());

    let v1 = baseline(0x100, 1);
    store.save(tenant(a), &v1).await.unwrap();
    assert_eq!(
        store.get(tenant(a), v1.id).await.unwrap().as_ref(),
        Some(&v1)
    );
    assert_eq!(store.list(tenant(a)).await.unwrap(), [v1.summary()]);
    assert_eq!(store.latest_version(tenant(a), "Gold").await.unwrap(), 1);
    assert_eq!(store.latest_version(tenant(a), "Other").await.unwrap(), 0);
    // The same ID, or the same name and version, again is refused.
    assert!(store.save(tenant(a), &v1).await.is_err());
    let mut same = baseline(0x101, 1);
    same.entries.clear();
    assert!(store.save(tenant(a), &same).await.is_err());
    let v2 = baseline(0x102, 2);
    store.save(tenant(a), &v2).await.unwrap();
    assert_eq!(store.latest_version(tenant(a), "Gold").await.unwrap(), 2);
    // B sees none of it.
    assert_eq!(store.get(tenant(b), v1.id).await.unwrap(), None);
    assert!(store.list(tenant(b)).await.unwrap().is_empty());
    assert_eq!(store.latest_version(tenant(b), "Gold").await.unwrap(), 0);

    let def = Definition {
        id: uuid7(0x200),
        name: "drift".into(),
        target: Target::All,
        reference: ReferenceSpec::Baseline { id: v1.id },
        options: Options::default(),
        schedule: None,
        thresholds: Thresholds::default(),
        created_at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
        created_by: "admin".into(),
    };
    let run = |n: u128, secs: i64| Run {
        id: uuid7(n),
        report: def.id,
        at: Timestamp::from_unix_micros(secs * 1_000_000).unwrap(),
        reference_entries: 2,
        devices: Vec::new(),
        totals: Metrics::default(),
        alerts: Vec::new(),
        partial: true,
    };
    // A run needs its report, in the same tenant.
    assert!(
        store
            .save_run(tenant(a), &run(0x300, 1_764_201_600))
            .await
            .is_err()
    );
    store.save_report(tenant(a), &def).await.unwrap();
    assert!(
        store
            .save_run(tenant(b), &run(0x300, 1_764_201_600))
            .await
            .is_err()
    );
    store
        .save_run(tenant(a), &run(0x300, 1_764_201_600))
        .await
        .unwrap();
    store
        .save_run(tenant(a), &run(0x301, 1_764_205_200))
        .await
        .unwrap();
    let mut renamed = def.clone();
    renamed.name = "renamed".into();
    store.save_report(tenant(a), &renamed).await.unwrap();
    assert_eq!(
        store.report(tenant(a), def.id).await.unwrap(),
        Some(renamed.clone())
    );
    assert_eq!(store.reports(tenant(a)).await.unwrap(), [renamed.clone()]);
    // B can neither read A's report nor overwrite it by ID.
    assert_eq!(store.report(tenant(b), def.id).await.unwrap(), None);
    assert!(store.save_report(tenant(b), &def).await.is_err());
    assert_eq!(
        store.report(tenant(a), def.id).await.unwrap(),
        Some(renamed)
    );
    let runs = store.runs(tenant(a), def.id, 10).await.unwrap();
    assert_eq!(
        runs.iter().map(|r| r.id).collect::<Vec<_>>(),
        [uuid7(0x301), uuid7(0x300)]
    );
    assert!(store.runs(tenant(b), def.id, 10).await.unwrap().is_empty());
    assert_eq!(
        store.last_runs(tenant(a)).await.unwrap()[&def.id].unix_micros(),
        1_764_205_200_000_000
    );
    assert!(store.last_runs(tenant(b)).await.unwrap().is_empty());
    assert!(!store.remove_report(tenant(b), def.id).await.unwrap());
    assert!(store.remove_report(tenant(a), def.id).await.unwrap());
    assert!(store.runs(tenant(a), def.id, 10).await.unwrap().is_empty());

    // Baselines are immutable, and A cannot write into B.
    for sql in [
        "UPDATE palisade.baseline SET name = 'x'",
        "DELETE FROM palisade.baseline",
        "UPDATE palisade.baseline_entry SET path = 'x'",
        "DELETE FROM palisade.baseline_entry",
    ] {
        let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
        let e = sqlx::query(sql).execute(tx.conn()).await.unwrap_err();
        assert_sqlstate(&e, "42501");
        tx.rollback().await.unwrap();
    }
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let e = sqlx::query(
        "INSERT INTO palisade.baseline_entry (tenant_id, baseline_id, ordinal, sha256, entry)
         VALUES ($1, $2, 9, $3, '{}')",
    )
    .bind(b)
    .bind(id(0x100))
    .bind(vec![0_u8; 32])
    .execute(tx.conn())
    .await
    .unwrap_err();
    assert_sqlstate(&e, "42501");
    tx.rollback().await.unwrap();
    // Nor can A add an entry to its own baseline once it is stored.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let e = sqlx::query(
        "INSERT INTO palisade.baseline_entry (tenant_id, baseline_id, ordinal, sha256, entry)
         VALUES ($1, $2, 2, $3, '{}')",
    )
    .bind(a)
    .bind(id(0x100))
    .bind(vec![0_u8; 32])
    .execute(tx.conn())
    .await
    .unwrap_err();
    assert_sqlstate(&e, "23514");
    tx.rollback().await.unwrap();

    // A capture is stored with its reports, or not at all.
    let theirs = Definition {
        id: uuid7(0x201),
        ..def.clone()
    };
    store.save_report(tenant(b), &theirs).await.unwrap();
    let mine = Definition {
        id: uuid7(0x202),
        ..def.clone()
    };
    let v3 = baseline(0x103, 3);
    assert!(
        store
            .save_capture(tenant(a), &v3, &[mine.clone(), theirs.clone()])
            .await
            .is_err()
    );
    assert_eq!(store.get(tenant(a), v3.id).await.unwrap(), None);
    assert_eq!(store.report(tenant(a), mine.id).await.unwrap(), None);
    // A taken name and version writes nothing and says so.
    let taken = baseline(0x104, 2);
    assert!(
        !store
            .save_capture(tenant(a), &taken, std::slice::from_ref(&mine))
            .await
            .unwrap()
    );
    assert_eq!(store.get(tenant(a), taken.id).await.unwrap(), None);
    assert_eq!(store.report(tenant(a), mine.id).await.unwrap(), None);
    assert!(
        store
            .save_capture(tenant(a), &v3, std::slice::from_ref(&mine))
            .await
            .unwrap()
    );
    assert_eq!(store.get(tenant(a), v3.id).await.unwrap(), Some(v3.clone()));
    assert_eq!(store.report(tenant(a), mine.id).await.unwrap(), Some(mine));

    // Entries changed behind the server's back no longer read.
    let mut su = f.superuser_db_conn().await;
    sqlx::query("DELETE FROM palisade.baseline_entry WHERE baseline_id = $1 AND ordinal = 1")
        .bind(id(0x103))
        .execute(&mut su)
        .await
        .unwrap();
    su.close().await.unwrap();
    assert!(store.get(tenant(a), v3.id).await.is_err());

    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    database.close().await;
}

#[tokio::test]
async fn pg_device_inventory_enforces_rls_and_tombstones() {
    use palisade_proto::comms::inventory::{BatchKind, DeltaOp, InventoryBatch, InventoryDelta};
    use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
    use palisade_server::enrol::{DeviceInventoryStore, PgDeviceInventory};

    let Some(f) = Fixture::new("device_inventory").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let dev = HostId(Uuid7::from_bytes(*id(0xd1).as_bytes()).unwrap());
    let ts = |s: i64| Timestamp::from_unix_micros(s * 1_000_000).unwrap();

    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = PgDeviceInventory::new(database.clone());

    let b1 = InventoryBatch {
        generation: 1,
        seq: 1,
        kind: BatchKind::Snapshot { final_batch: false },
        entries: BoundedVec::new(vec![InventoryDelta {
            op: DeltaOp::Present,
            path: Text::new(r"C:\Program Files\App\a.exe").unwrap(),
            sha256: Some(Sha256Hex::from_bytes([1; 32])),
            authenticode_sha256: None,
            size: Some(100),
            fixed_volume: Some(true),
            user_writable: Some(false),
            observed_at: ts(10),
        }])
        .unwrap(),
    };
    let r1 = store
        .apply_batch(tenant(a), dev, &b1, ts(10))
        .await
        .unwrap();
    assert!(!r1.complete);
    assert_eq!(r1.acked_seq, 1);
    assert!(
        store
            .device_inventory(tenant(a), dev)
            .await
            .unwrap()
            .is_none()
    );

    let b2 = InventoryBatch {
        generation: 1,
        seq: 2,
        kind: BatchKind::Snapshot { final_batch: true },
        entries: BoundedVec::new(vec![InventoryDelta {
            op: DeltaOp::Present,
            path: Text::new(r"C:\Program Files\App\b.exe").unwrap(),
            sha256: Some(Sha256Hex::from_bytes([2; 32])),
            authenticode_sha256: None,
            size: Some(200),
            fixed_volume: Some(true),
            user_writable: Some(false),
            observed_at: ts(11),
        }])
        .unwrap(),
    };
    let r2 = store
        .apply_batch(tenant(a), dev, &b2, ts(11))
        .await
        .unwrap();
    assert!(r2.complete);
    assert_eq!(r2.acked_seq, 2);

    // Tenant B sees nothing (RLS isolation).
    assert!(
        store
            .device_inventory(tenant(b), dev)
            .await
            .unwrap()
            .is_none()
    );

    // Delta tombstone removes a.exe so drift can report missing.
    let d3 = InventoryBatch {
        generation: 1,
        seq: 3,
        kind: BatchKind::Delta,
        entries: BoundedVec::new(vec![InventoryDelta {
            op: DeltaOp::Removed,
            path: Text::new(r"C:\Program Files\App\a.exe").unwrap(),
            sha256: None,
            authenticode_sha256: None,
            size: None,
            fixed_volume: None,
            user_writable: None,
            observed_at: ts(12),
        }])
        .unwrap(),
    };
    let r3 = store
        .apply_batch(tenant(a), dev, &d3, ts(12))
        .await
        .unwrap();
    assert!(r3.complete);
    assert_eq!(r3.acked_seq, 3);

    let snap = store
        .device_inventory(tenant(a), dev)
        .await
        .unwrap()
        .unwrap();
    assert!(snap.complete);
    assert_eq!(snap.files.len(), 1);
    assert_eq!(snap.files[0].sha256, Sha256Hex::from_bytes([2; 32]));
    assert_eq!(snap.files[0].fixed_volume, Some(true));
    assert_eq!(snap.files[0].user_writable, Some(false));

    let clone = HostId(Uuid7::from_bytes(*id(0xc5).as_bytes()).unwrap());
    assert!(
        !store
            .seed_template(tenant(b), clone, dev, (1, 3), 10, ts(15))
            .await
            .unwrap()
    );
    assert!(
        !store
            .seed_template(tenant(a), clone, dev, (1, 2), 10, ts(15))
            .await
            .unwrap()
    );
    assert!(
        store
            .seed_template(tenant(a), clone, dev, (1, 3), 10, ts(15))
            .await
            .unwrap()
    );
    assert!(
        !store
            .seed_template(tenant(a), clone, dev, (1, 3), 11, ts(15))
            .await
            .unwrap()
    );
    let copy = store
        .device_inventory(tenant(a), clone)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((copy.generation, copy.acked_seq), (10, 1));
    assert_eq!(copy.files, snap.files);

    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    database.close().await;
}

#[tokio::test]
async fn pg_enrol_store_enforces_rls_cert_rotation_and_nonces() {
    use std::net::IpAddr;
    use std::str::FromStr;
    use std::sync::Arc;

    use palisade_proto::comms::KeyProtection;
    use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
    use palisade_server::enrol::{
        CodeRecord, CodeRefusal, DeviceRecord, IpNet, PgEnrolStore, Published,
    };

    let Some(f) = Fixture::new("enrol_store").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    let (ga, gb) = (id(0xa1), id(0xb1));
    seed(&f, root, a, ga, "tenant-a").await;
    seed(&f, root, b, gb, "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let group = |u: Uuid| Uuid7::from_bytes(*u.as_bytes()).unwrap();
    let ts = |s: i64| Timestamp::from_unix_micros(s * 1_000_000).unwrap();

    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = PgEnrolStore::new(database.clone());

    let code_hash = Sha256Hex::from_bytes([0x11; 32]);
    let code = CodeRecord {
        tenant: tenant(a),
        group: group(ga),
        expires_at: Some(ts(500)),
        max_uses: Some(1),
        uses: 0,
        revoked: false,
        allowed_sources: vec![IpNet::from_str("10.0.0.0/8").unwrap()],
        require_hardware_key: true,
        permit_replace: false,
    };
    store.add_code(code_hash, &code).await.unwrap();
    let outside: IpAddr = "192.0.2.5".parse().unwrap();
    let inside: IpAddr = "10.1.2.3".parse().unwrap();
    assert_eq!(
        store
            .consume_code(
                tenant(a),
                &code_hash,
                outside,
                KeyProtection::Hardware,
                ts(10)
            )
            .await
            .unwrap_err()
            .unwrap(),
        CodeRefusal::Source
    );
    assert_eq!(
        store
            .consume_code(
                tenant(a),
                &code_hash,
                inside,
                KeyProtection::Software,
                ts(10)
            )
            .await
            .unwrap_err()
            .unwrap(),
        CodeRefusal::HardwareKey
    );
    assert_eq!(
        store
            .consume_code(
                tenant(b),
                &code_hash,
                inside,
                KeyProtection::Hardware,
                ts(10)
            )
            .await
            .unwrap_err()
            .unwrap(),
        CodeRefusal::Rejected
    );
    let used = store
        .consume_code(
            tenant(a),
            &code_hash,
            inside,
            KeyProtection::Hardware,
            ts(10),
        )
        .await
        .unwrap();
    assert_eq!(used.uses, 1);
    assert_eq!(
        store
            .consume_code(
                tenant(a),
                &code_hash,
                inside,
                KeyProtection::Hardware,
                ts(11)
            )
            .await
            .unwrap_err()
            .unwrap(),
        CodeRefusal::Rejected
    );

    assert!(
        store
            .remember_nonce(b"nonce-1", ts(10), ts(100))
            .await
            .unwrap()
    );
    assert!(
        !store
            .remember_nonce(b"nonce-1", ts(20), ts(100))
            .await
            .unwrap()
    );
    assert!(
        store
            .remember_nonce(b"nonce-1", ts(100), ts(200))
            .await
            .unwrap()
    );

    let dev_id = HostId(Uuid7::from_bytes(*id(0xd1).as_bytes()).unwrap());
    let k1 = Sha256Hex::from_bytes([0x21; 32]);
    let k2 = Sha256Hex::from_bytes([0x22; 32]);
    let rec = DeviceRecord {
        device: dev_id,
        tenant: tenant(a),
        group: group(ga),
        key_sha256: k1,
        serial: vec![1, 2, 3],
        key_protection: KeyProtection::Software,
        hostname: "ws-pg-01".to_owned(),
        vdi_clone: false,
        template_id: None,
        enrolled_at: ts(10),
        last_seen: None,
        revoked: false,
        quarantined: false,
        duplicate_suspected: false,
        smbios_uuid: None,
        macs: Vec::new(),
        last_ip: None,
        cert_expires_at: None,
        stale_at: None,
        replaced_by: None,
    };
    store.add_device(&rec).await.unwrap();
    assert_eq!(
        store
            .device_by_certificate(tenant(a), &[1, 2, 3], &k1)
            .await
            .unwrap(),
        Some(rec.clone())
    );
    assert!(
        store
            .device_by_certificate(tenant(b), &[1, 2, 3], &k1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.touch(tenant(a), dev_id, ts(20)).await.unwrap());
    assert!(!store.touch(tenant(b), dev_id, ts(25)).await.unwrap());
    let child_id = HostId(Uuid7::from_bytes(*id(0xd2).as_bytes()).unwrap());
    let child = DeviceRecord {
        device: child_id,
        key_sha256: Sha256Hex::from_bytes([0x25; 32]),
        serial: vec![8, 9, 1],
        hostname: "clone".into(),
        ..rec.clone()
    };
    store.add_device(&child).await.unwrap();
    let foreign_id = HostId(group(id(0xd3)));
    store
        .add_device(&DeviceRecord {
            device: foreign_id,
            tenant: tenant(b),
            group: group(gb),
            ..child.clone()
        })
        .await
        .unwrap();
    let origin = Some(palisade_proto::comms::ImageOrigin::Template(dev_id));
    assert!(
        !store
            .touch_with_origin(tenant(b), child_id, ts(25), origin)
            .await
            .unwrap()
    );
    for invalid in [child_id, foreign_id] {
        store
            .touch_with_origin(
                tenant(a),
                child_id,
                ts(25),
                Some(palisade_proto::comms::ImageOrigin::Template(invalid)),
            )
            .await
            .unwrap();
        let claim = store.device(tenant(a), child_id).await.unwrap().unwrap();
        assert!(claim.vdi_clone && claim.template_id.is_none());
    }
    store
        .touch_with_origin(tenant(a), child_id, ts(25), origin)
        .await
        .unwrap();
    store.touch(tenant(a), child_id, ts(26)).await.unwrap();
    store.touch(tenant(a), child_id, ts(25)).await.unwrap();
    let seen = store.device(tenant(a), child_id).await.unwrap().unwrap();
    assert_eq!(seen.last_seen, Some(ts(26)));
    assert_eq!(seen.template_id, Some(dev_id));
    assert_eq!(
        store
            .device(tenant(a), dev_id)
            .await
            .unwrap()
            .unwrap()
            .last_seen,
        Some(ts(20))
    );

    assert!(
        !store
            .rotate_certificate(
                tenant(b),
                dev_id,
                k2,
                &[4, 5, 6],
                KeyProtection::Hardware,
                ts(30)
            )
            .await
            .unwrap()
    );
    assert!(
        store
            .rotate_certificate(
                tenant(a),
                dev_id,
                k2,
                &[4, 5, 6],
                KeyProtection::Hardware,
                ts(30)
            )
            .await
            .unwrap()
    );
    assert!(
        store
            .device_by_certificate(tenant(a), &[1, 2, 3], &k1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .device_by_certificate(tenant(a), &[4, 5, 6], &k2)
            .await
            .unwrap()
            .is_some()
    );
    let certs = store.certificates(tenant(a), dev_id).await.unwrap();
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].superseded_at, Some(ts(30)));
    assert_eq!(certs[1].superseded_at, None);
    assert!(
        store
            .certificates(tenant(b), dev_id)
            .await
            .unwrap()
            .is_empty()
    );

    assert!(
        !store
            .revoke_device(tenant(b), dev_id, ts(40))
            .await
            .unwrap()
    );
    assert!(
        store
            .revoke_device(tenant(a), dev_id, ts(40))
            .await
            .unwrap()
    );
    assert!(
        store
            .device_by_certificate(tenant(a), &[4, 5, 6], &k2)
            .await
            .unwrap()
            .is_none()
    );
    let certs = store.certificates(tenant(a), dev_id).await.unwrap();
    assert_eq!(certs[1].revoked_at, Some(ts(40)));

    let published = Published {
        version: 3,
        bundle_hash: Sha256Hex::from_bytes([0x33; 32]),
        envelope: Arc::from(&b"signed-envelope"[..]),
    };
    store
        .publish(tenant(a), group(ga), &published, ts(50))
        .await
        .unwrap();
    assert_eq!(
        store.published(tenant(a), group(ga)).await.unwrap(),
        Some(published)
    );
    assert_eq!(store.published(tenant(b), group(ga)).await.unwrap(), None);
    assert_eq!(store.published(tenant(b), group(gb)).await.unwrap(), None);

    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    database.close().await;
}

async fn exercise_health_receipts(store: &palisade_server::enrol::health::Store) {
    use palisade_proto::{
        comms::{HealthSummary::*, health::HealthDetail},
        events::{HostId, TenantId, Timestamp, Uuid7},
    };
    let uid = |n| Uuid7::from_bytes(*id(n).as_bytes()).unwrap();
    let (a, b, device) = (TenantId(uid(10)), TenantId(uid(20)), HostId(uid(30)));
    let at = |us| Timestamp::from_unix_micros(us).unwrap();
    let detail = |restarts| {
        serde_json::from_value::<HealthDetail>(serde_json::json!({
            "state": "degraded",
            "protection": "audit_only",
            "subsystems": [{
                "name": "check", "status": "warn",
                "restarts": restarts, "message": "token=SensitiveReceipt"
            }]
        }))
        .unwrap()
    };
    // An older detailed request can finish after a newer, coarse-only check-in.
    let mode = serde_json::from_value(serde_json::json!({
        "mode": "enforce", "status": "protected_partial"
    }))
    .unwrap();
    store
        .record_with_mode(a, device, at(5), Healthy, None, Some(&mode))
        .await
        .unwrap();
    store
        .record(a, device, at(3), Degraded, Some(&detail(3)))
        .await
        .unwrap();
    store
        .record(a, device, at(2), Unhealthy, Some(&detail(2)))
        .await
        .unwrap();
    let snapshot = store.read(a, device).await.unwrap().unwrap();
    assert_eq!(
        (snapshot.received_at, snapshot.summary, snapshot.detail_at),
        (at(5), Healthy, Some(at(3)))
    );
    assert_eq!(
        snapshot.detail.unwrap().subsystems.as_slice()[0].restarts,
        3
    );
    assert_eq!(snapshot.mode, Some(mode));
    store.record(a, device, at(8), Healthy, None).await.unwrap();
    store
        .record(a, device, at(6), Degraded, Some(&detail(6)))
        .await
        .unwrap();
    store
        .record(a, device, at(6), Unhealthy, Some(&detail(9)))
        .await
        .unwrap();
    store
        .record(a, device, at(8), Unhealthy, None)
        .await
        .unwrap();
    let snapshot = store.read(a, device).await.unwrap().unwrap();
    assert_eq!(
        (snapshot.received_at, snapshot.summary, snapshot.detail_at),
        (at(8), Healthy, Some(at(6)))
    );
    assert!(snapshot.mode.is_none());
    assert!(
        !serde_json::to_string(&snapshot)
            .unwrap()
            .contains("SensitiveReceipt")
    );
    assert_eq!(
        snapshot.detail.unwrap().subsystems.as_slice()[0].restarts,
        6
    );
    assert!(store.read(b, device).await.unwrap().is_none());
    store
        .record(b, device, at(7), Unhealthy, None)
        .await
        .unwrap();
    assert!(
        store
            .read(b, device)
            .await
            .unwrap()
            .unwrap()
            .detail
            .is_none()
    );
    assert_eq!(
        store.read(a, device).await.unwrap().unwrap().summary,
        Healthy
    );
}

#[tokio::test]
async fn memory_device_health_orders_receipts() {
    exercise_health_receipts(&palisade_server::enrol::health::Store::default()).await;
}

#[tokio::test]
async fn pg_device_health_is_tenant_scoped_durable_and_orders_receipts() {
    use palisade_proto::events::{HostId, TenantId, Uuid7};
    use palisade_server::enrol::health::Store;
    let Some(f) = Fixture::new("health_store").await else {
        return;
    };
    f.migrate().await;
    let (a, b) = (id(10), id(20));
    seed(&f, id(1), a, id(11), "tenant-a").await;
    seed(&f, id(1), b, id(21), "tenant-b").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    exercise_health_receipts(&Store::postgres(db.clone())).await;
    let mut tx = db.tenant_tx(&TenantScope::one(b)).await.unwrap();
    let visible: Vec<Uuid> = sqlx::query_scalar("SELECT tenant_id FROM palisade.device_health")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(visible, [b]);
    tx.commit().await.unwrap();
    db.close().await;
    let reopened = Database::connect_runtime(&f.settings).unwrap();
    let uid = |v: Uuid| Uuid7::from_bytes(*v.as_bytes()).unwrap();
    let snapshot = Store::postgres(reopened.clone())
        .read(TenantId(uid(a)), HostId(uid(id(30))))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        snapshot.detail.unwrap().subsystems.as_slice()[0].restarts,
        6
    );
    let mut conn = f.owner_conn().await;
    assert!(db::verify_structure(&mut conn).await.unwrap().is_empty());
    conn.close().await.unwrap();
    reopened.close().await;
}

#[tokio::test]
async fn catalogue_acceptance_is_durable_tenant_scoped_and_revision_checked() {
    use palisade_proto::events::{TenantId, Uuid7};
    use palisade_server::catalogue::{AutoUpdate, Catalogue, Override, store::Store};
    let Some(f) = Fixture::new("catalogue").await else {
        return;
    };
    f.migrate().await;
    let (root, a, b) = (id(1), id(0xa), id(0xb));
    seed(&f, root, a, id(0xa1), "tenant-a").await;
    seed(&f, root, b, id(0xb1), "tenant-b").await;
    let tenant = |u: Uuid| TenantId(Uuid7::from_bytes(*u.as_bytes()).unwrap());
    let database = Database::connect_runtime(&f.settings).unwrap();
    let store = Store::postgres(database.clone());
    let cat = Catalogue::from_json(include_str!(
        "../../../docs/examples/catalogue/catalogue.json"
    ))
    .unwrap();
    let mut stage = store.read(tenant(a)).await.unwrap();
    let mut competing = stage.clone();
    stage.state.stage(cat.clone()).unwrap();
    assert_eq!(store.save(tenant(a), stage).await.unwrap(), Some(1));
    competing.state.enabled = false;
    assert_eq!(store.save(tenant(a), competing).await.unwrap(), None);

    let mut accept = store.read(tenant(a)).await.unwrap();
    let stale = accept.clone();
    assert!(accept.state.effective().is_empty());
    accept.state.accept("catalogue-admin").unwrap();
    accept
        .state
        .set_override(
            &cat.entries[0].id,
            Override {
                disabled: true,
                ..Override::default()
            },
        )
        .unwrap();
    assert_eq!(store.save(tenant(a), accept).await.unwrap(), Some(2));
    assert_eq!(store.save(tenant(a), stale).await.unwrap(), None);

    // A snapshot saved by an older server can still contain the retired update mode.
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let saved_mode: String = sqlx::query_scalar(
        r#"UPDATE palisade.catalogue SET state = state || '{"auto_update":"auto_accept"}'::jsonb
           WHERE tenant_id = $1 RETURNING state->>'auto_update'"#,
    )
    .bind(a)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(saved_mode, "auto_accept");
    tx.commit().await.unwrap();
    let reopened = Store::postgres(database.clone());
    let current = reopened.read(tenant(a)).await.unwrap();
    assert_eq!(current.state.auto_update, AutoUpdate::NotifyOnly);
    assert_eq!(current.state.accepted, Some(cat.clone()));
    assert_eq!(
        current.state.accepted_by.as_deref(),
        Some("catalogue-admin")
    );
    assert!(
        !current
            .state
            .effective()
            .iter()
            .any(|e| e.id == cat.entries[0].id)
    );
    assert_eq!(reopened.read(tenant(b)).await.unwrap().revision, 0);
    let mut tx = database.tenant_tx(&TenantScope::one(b)).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.catalogue")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(rows, 0);
    tx.commit().await.unwrap();
    database.close().await;
}

async fn prevalence_device(db: &Database, tenant: Uuid, device: Uuid, group: Uuid) {
    let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await.unwrap();
    sqlx::query("INSERT INTO palisade.device
        (tenant_id,id,group_id,key_sha256,cert_serial,key_protection,hostname,enrolled_at)
        VALUES ($1,$2,$3,decode(repeat('00',32),'hex'),decode('01','hex'),'software','fixture',now())")
        .bind(tenant).bind(device).bind(group).execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
}

/// Exercises the production ranking query through its HTTP boundary against the
/// same database used by the inventory fixture, including overlapping device IDs.
async fn check_inventory_top_http(
    db: &Database,
    tenant: palisade_proto::events::TenantId,
    other_tenant: palisade_proto::events::TenantId,
    group: palisade_proto::events::Uuid7,
    other_group: palisade_proto::events::Uuid7,
) {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use palisade_proto::events::{Sha256Hex, Timestamp};
    use palisade_proto::pki::FixedClock;
    use palisade_server::analytics::inventory::{TENANT_READ, admin_routes, group_read_scope};
    use palisade_server::token::{CreateTokenRequest, MemoryTokenStore, TokenStore};
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    let tokens = Arc::new(MemoryTokenStore::default());
    let now = Timestamp::from_unix_micros(1_000_000).unwrap();
    let issue = |tenant, scope: String| {
        tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec![scope],
                    description: "ranking test".into(),
                    created_by: "fixture".into(),
                    expires_at: None,
                },
                now,
            )
            .unwrap()
    };
    let group_token = issue(tenant, group_read_scope(group));
    let wide = issue(tenant, TENANT_READ.into());
    let other = issue(other_tenant, TENANT_READ.into());
    let unrelated = issue(tenant, "inbox:read".into());
    let router = admin_routes(db.clone(), tokens.clone(), Arc::new(FixedClock(now)));
    let read = |query: String, token: Option<&str>| {
        let mut req = Request::builder().uri(format!("/api/v1/analytics/inventory/top{query}"));
        if let Some(token) = token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let req = req.body(Body::empty()).unwrap();
        let app = router.clone();
        async move {
            let response = app.oneshot(req).await.unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).ok())
        }
    };
    let row = |digest, count| {
        json!({
            "sha256": Sha256Hex::from_bytes([digest; 32]),
            "devices_present": count,
        })
    };
    let wide_bearer = Some(wide.token.expose().as_str());
    let group_bearer = Some(group_token.token.expose().as_str());
    let other_bearer = Some(other.token.expose().as_str());
    assert_eq!(
        read(String::new(), wide_bearer).await,
        (StatusCode::OK, Some(json!([row(1, 2), row(2, 1)])))
    );
    assert_eq!(
        read(format!("?group={group}&limit=1"), group_bearer).await,
        (StatusCode::OK, Some(json!([row(1, 1)])))
    );
    assert_eq!(
        read(format!("?%67roup={group}&limit=%31"), group_bearer).await,
        (StatusCode::OK, Some(json!([row(1, 1)])))
    );
    assert_eq!(
        read(format!("?group={other_group}"), wide_bearer).await,
        (StatusCode::OK, Some(json!([row(1, 1)])))
    );
    assert_eq!(
        read(String::new(), other_bearer).await,
        (StatusCode::OK, Some(json!([row(3, 1)])))
    );
    assert_eq!(
        read(format!("?group={group}"), other_bearer).await,
        (StatusCode::OK, Some(json!([])))
    );
    for query in [String::new(), format!("?group={other_group}")] {
        assert_eq!(read(query, group_bearer).await.0, StatusCode::FORBIDDEN);
    }
    for query in [
        "?limit=0".into(),
        "?limit=101".into(),
        "?group=invalid".into(),
        "?limit=1&%6cimit=2".into(),
        "?limit".into(),
        format!("?group={group}&group={other_group}"),
        format!("?tenant={}", other_tenant.0),
    ] {
        assert_eq!(read(query, wide_bearer).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(read(String::new(), None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        read("?group=invalid".into(), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        read(String::new(), Some("invalid")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        read(format!("?group={group}"), Some(unrelated.token.expose()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(tokens.revoke(tenant, &group_token.summary.id, now));
    assert_eq!(
        read(format!("?group={group}"), group_bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn inventory_top_tracks_committed_snapshots_retries_group_changes_and_restart() {
    use palisade_proto::comms::inventory::{BatchKind, DeltaOp, InventoryBatch, InventoryDelta};
    use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
    use palisade_server::analytics::inventory::top_inventory_files;
    use palisade_server::enrol::{DeviceInventoryStore, PgDeviceInventory};
    let Some(f) = Fixture::new("inventory_presence").await else {
        return;
    };
    f.migrate().await;
    let (a, b, g, h, j, d, e) = (id(10), id(20), id(11), id(12), id(21), id(31), id(32));
    seed(&f, id(1), a, g, "first").await;
    seed(&f, id(1), b, j, "second").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut tx = db.tenant_tx(&TenantScope::one(a)).await.unwrap();
    sqlx::query(
        "INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'another group')",
    )
    .bind(a)
    .bind(h)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    prevalence_device(&db, a, d, g).await;
    prevalence_device(&db, a, e, h).await;
    prevalence_device(&db, b, d, j).await;
    let uid = |v: Uuid| Uuid7::from_bytes(*v.as_bytes()).unwrap();
    let (ta, tb, dev, peer) = (
        TenantId(uid(a)),
        TenantId(uid(b)),
        HostId(uid(d)),
        HostId(uid(e)),
    );
    let now = Timestamp::from_unix_micros(1_000_000).unwrap();
    let hash = |n| Sha256Hex::from_bytes([n; 32]);
    let entry = |path: &str, digest: Option<u8>| InventoryDelta {
        op: if digest.is_some() {
            DeltaOp::Present
        } else {
            DeltaOp::Removed
        },
        path: Text::new(path).unwrap(),
        sha256: digest.map(hash),
        authenticode_sha256: None,
        size: None,
        fixed_volume: Some(true),
        user_writable: Some(false),
        observed_at: now,
    };
    let batch = |generation, seq, kind, entries| InventoryBatch {
        generation,
        seq,
        kind,
        entries: BoundedVec::new(entries).unwrap(),
    };
    let stage = BatchKind::Snapshot { final_batch: false };
    let publish = BatchKind::Snapshot { final_batch: true };
    let initial = batch(
        1,
        1,
        publish,
        vec![
            entry("x", Some(1)),
            entry("copy", Some(1)),
            entry("y", Some(2)),
        ],
    );
    let store = PgDeviceInventory::new(db.clone());
    for _ in 0..2 {
        store.apply_batch(ta, dev, &initial, now).await.unwrap();
    }
    store
        .apply_batch(
            tb,
            dev,
            &batch(1, 1, publish, vec![entry("x", Some(3))]),
            now,
        )
        .await
        .unwrap();
    let partial = batch(1, 1, stage, vec![entry("peer", Some(1))]);
    store.apply_batch(ta, peer, &partial, now).await.unwrap();
    let top = |rows: Vec<palisade_server::analytics::inventory::InventoryPrevalence>| {
        rows.into_iter()
            .map(|r| (r.sha256, r.devices_present))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        top(top_inventory_files(&db, ta, None, 10).await.unwrap()),
        [(hash(1), 1), (hash(2), 1)]
    );
    assert!(
        top_inventory_files(&db, ta, Some(uid(h)), 10)
            .await
            .unwrap()
            .is_empty()
    );
    store
        .apply_batch(ta, peer, &batch(1, 2, publish, vec![]), now)
        .await
        .unwrap();
    assert_eq!(
        top(top_inventory_files(&db, ta, None, 1).await.unwrap()),
        [(hash(1), 2)]
    );
    assert_eq!(
        top(top_inventory_files(&db, tb, None, 10).await.unwrap()),
        [(hash(3), 1)]
    );
    assert!(
        top_inventory_files(&db, ta, Some(uid(j)), 10)
            .await
            .unwrap()
            .is_empty()
    );
    check_inventory_top_http(&db, ta, tb, uid(g), uid(h)).await;
    assert!(top_inventory_files(&db, ta, None, 0).await.is_err());
    assert!(top_inventory_files(&db, ta, None, 101).await.is_err());
    // A replacement and removal in one batch remove both paths for hash 1.
    let delta = batch(
        1,
        2,
        BatchKind::Delta,
        vec![entry("copy", None), entry("x", Some(2))],
    );
    for _ in 0..2 {
        store.apply_batch(ta, dev, &delta, now).await.unwrap();
    }
    assert_eq!(
        top(top_inventory_files(&db, ta, Some(uid(g)), 10)
            .await
            .unwrap()),
        [(hash(2), 1)]
    );
    // A staging snapshot leaves the old active generation visible until publication.
    store
        .apply_batch(
            ta,
            dev,
            &batch(2, 1, stage, vec![entry("new", Some(4))]),
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        top(top_inventory_files(&db, ta, None, 10).await.unwrap()),
        [(hash(1), 1), (hash(2), 1)]
    );
    store
        .apply_batch(ta, dev, &batch(2, 2, publish, vec![]), now)
        .await
        .unwrap();
    // Independent devices report the same file concurrently. Both votes survive.
    let left = batch(2, 3, BatchKind::Delta, vec![entry("copy", Some(4))]);
    let right = batch(1, 3, BatchKind::Delta, vec![entry("copy", Some(4))]);
    let (l, r) = tokio::join!(
        store.apply_batch(ta, dev, &left, now),
        store.apply_batch(ta, peer, &right, now)
    );
    l.unwrap();
    r.unwrap();
    assert_eq!(
        top(top_inventory_files(&db, ta, None, 1).await.unwrap()),
        [(hash(4), 2)]
    );
    let mut tx = db.tenant_tx(&TenantScope::one(a)).await.unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(a)
        .bind(d)
        .bind(h)
        .execute(tx.conn())
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET revoked=true WHERE tenant_id=$1 AND id=$2")
        .bind(a)
        .bind(e)
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    db.close().await;
    let restarted = Database::connect_runtime(&f.settings).unwrap();
    assert!(
        top_inventory_files(&restarted, ta, Some(uid(g)), 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        top(top_inventory_files(&restarted, ta, Some(uid(h)), 10)
            .await
            .unwrap()),
        [(hash(4), 1)]
    );
    assert_eq!(
        top(top_inventory_files(&restarted, ta, None, 10).await.unwrap()),
        [(hash(4), 1)]
    );
    let output = Command::new(BIN)
        .arg("--config")
        .arg(&f.config_path)
        .args([
            "inventory-top",
            "--tenant",
            &a.to_string(),
            "--group",
            &h.to_string(),
            "--limit",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        json["inventory_files"],
        serde_json::json!([{"sha256":hash(4),"devices_present":1}])
    );
    // A linked template seeds inventory copies. Its two paths still contribute one vote.
    let child = id(33);
    prevalence_device(&restarted, a, child, g).await;
    let store = PgDeviceInventory::new(restarted.clone());
    for expected in [true, false] {
        assert_eq!(
            store
                .seed_template(ta, HostId(uid(child)), dev, (2, 3), 10, now)
                .await
                .unwrap(),
            expected
        );
    }
    assert_eq!(
        top(top_inventory_files(&restarted, ta, None, 10).await.unwrap()),
        [(hash(4), 2)]
    );
    let mut pending = restarted.tenant_tx(&TenantScope::one(a)).await.unwrap();
    sqlx::query("UPDATE palisade.device SET revoked=true WHERE tenant_id=$1 AND id=$2")
        .bind(a)
        .bind(child)
        .execute(pending.conn())
        .await
        .unwrap();
    drop(pending); // source and its projected count roll back together
    assert_eq!(
        top(top_inventory_files(&restarted, ta, Some(uid(g)), 10)
            .await
            .unwrap()),
        [(hash(4), 1)]
    );
    restarted.close().await;
}

#[tokio::test]
#[ignore = "large PostgreSQL backfill and query plan; requires PALISADE_TEST_DATABASE_ADMIN_URL"]
async fn inventory_top_backfills_ten_thousand_devices_and_a_hundred_thousand_hashes() {
    use palisade_proto::events::{TenantId, Uuid7};
    use palisade_server::analytics::inventory::top_inventory_files;
    let f = Fixture::new("inventory_scale")
        .await
        .expect("PALISADE_TEST_DATABASE_ADMIN_URL must name a disposable PostgreSQL instance");
    let mut owner = f.owner_conn().await;
    db::migrator().run_to(12, &mut owner).await.unwrap();
    owner.close().await.unwrap();
    let (a, g) = (id(10), id(11));
    seed(&f, id(1), a, g, "scale").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut tx = db.tenant_tx(&TenantScope::one(a)).await.unwrap();
    sqlx::query("INSERT INTO palisade.device
        (tenant_id,id,group_id,key_sha256,cert_serial,key_protection,hostname,enrolled_at)
        SELECT $1, ('01900000-0000-7000-8000-' || lpad(to_hex(d),12,'0'))::uuid, $2,
        decode(repeat('01',32),'hex'), int4send(d), 'software', 'fixture', now() FROM generate_series(1,10000) d")
        .bind(a).bind(g).execute(tx.conn()).await.unwrap();
    sqlx::query(
        "INSERT INTO palisade.device_inventory_state
        (tenant_id,device_id,active_generation,active_seq,active_count,complete,updated_at)
        SELECT tenant_id,id,1,1,0,true,now() FROM palisade.device WHERE tenant_id=$1",
    )
    .bind(a)
    .execute(tx.conn())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO palisade.device_inventory_file
        (tenant_id,device_id,generation,path_hash,path,sha256,observed_at)
        SELECT $1, ('01900000-0000-7000-8000-' || lpad(to_hex(1+((file+spread_offset)%10000)),12,'0'))::uuid,
               1, decode(lpad(to_hex(file),64,'0'),'hex'), file::text,
               decode(lpad(to_hex(file),64,'0'),'hex'), now()
        FROM generate_series(0,99999) file CROSS JOIN LATERAL generate_series(0,file%3) spread_offset",
    )
    .bind(a)
    .execute(tx.conn())
    .await
    .unwrap();
    sqlx::query("UPDATE palisade.device_inventory_state s SET active_count=c.n
        FROM (SELECT device_id,count(*) n FROM palisade.device_inventory_file WHERE tenant_id=$1 GROUP BY device_id) c
        WHERE s.tenant_id=$1 AND s.device_id=c.device_id")
        .bind(a).execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    f.migrate().await;
    let mut admin = f.superuser_db_conn().await;
    sqlx::query("ANALYZE palisade.inventory_presence_rank")
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.unwrap();
    let mut tx = db.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let ground_truth: (i64, i64) = sqlx::query_as(
        "SELECT count(*),sum(devices_present)::bigint
        FROM palisade.inventory_presence_rank WHERE tenant_id=$1 AND group_id IS NULL",
    )
    .bind(a)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(ground_truth, (100_000, 199_999));
    let incorrect: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM generate_series(0,99999) n
        LEFT JOIN palisade.inventory_presence_rank r ON r.sha256 = decode(lpad(to_hex(n),64,'0'),'hex')
          AND r.tenant_id=$1 AND r.group_id IS NULL
        WHERE r.devices_present IS DISTINCT FROM (1+n%3)::bigint",
    )
    .bind(a)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(incorrect, 0);
    for group in [None, Some(g)] {
        let plan = match group {
            None => sqlx::query_scalar::<_,String>("EXPLAIN (ANALYZE,BUFFERS) SELECT sha256,devices_present
                FROM palisade.inventory_presence_rank WHERE tenant_id=$1 AND group_id IS NULL AND devices_present>0
                ORDER BY devices_present DESC,sha256 LIMIT 20").bind(a).fetch_all(tx.conn()).await.unwrap(),
            Some(group) => sqlx::query_scalar::<_,String>("EXPLAIN (ANALYZE,BUFFERS) SELECT sha256,devices_present
                FROM palisade.inventory_presence_rank WHERE tenant_id=$1 AND group_id=$2 AND devices_present>0
                ORDER BY devices_present DESC,sha256 LIMIT 20").bind(a).bind(group).fetch_all(tx.conn()).await.unwrap(),
        }.join("\n");
        assert!(
            plan.contains(if group.is_some() {
                "inventory_presence_top_group_idx"
            } else {
                "inventory_presence_top_tenant_idx"
            }) && !plan.contains("Seq Scan")
                && !plan.contains("Sort"),
            "{plan}"
        );
        eprintln!("{plan}");
        let uid = |id: Uuid| Uuid7::from_bytes(*id.as_bytes()).unwrap();
        let started = std::time::Instant::now();
        let rows = top_inventory_files(&db, TenantId(uid(a)), group.map(uid), 20)
            .await
            .unwrap();
        eprintln!(
            "local synthetic inventory top 20 including transaction: {:?}",
            started.elapsed()
        );
        assert_eq!(rows.len(), 20);
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row.devices_present, 3);
            assert_eq!(row.sha256.to_string(), format!("{:064x}", index * 3 + 2));
        }
    }
    tx.commit().await.unwrap();
    db.close().await;
}

#[tokio::test]
async fn group_baseline_assignments_survive_upgrade_and_enforce_scope() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode},
    };
    use palisade_proto::{
        events::{TenantId, Uuid7},
        pki::FixedClock,
    };
    use palisade_server::{
        baseline::{
            BaselineSource,
            assignment::admin_routes,
            store::{BaselineStore, PgBaselines},
        },
        token::{CreateTokenRequest, MemoryTokenStore, TokenStore},
    };
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    let Some(f) = Fixture::new("assignment").await else {
        return;
    };
    let mut owner = f.owner_conn().await;
    db::migrator().run_to(14, &mut owner).await.unwrap();
    owner.close().await.unwrap();
    let (a, b, group, foreign) = (id(10), id(11), id(12), id(13));
    seed(&f, id(1), a, group, "tenant-a").await;
    seed(&f, id(1), b, foreign, "tenant-b").await;
    let tenant = |id: Uuid| TenantId(Uuid7::from_bytes(*id.as_bytes()).unwrap());
    let database = Database::connect_runtime(&f.settings).unwrap();
    let sibling = id(14);
    let mut tx = database.tenant_tx(&TenantScope::one(a)).await.unwrap();
    sqlx::query(
        "INSERT INTO palisade.computer_group (id, tenant_id, name) VALUES ($1, $2, 'sibling')",
    )
    .bind(sibling)
    .bind(a)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let store = PgBaselines::new(database.clone());
    let mut complete = baseline(0x101, 1);
    complete.partial = false;
    let partial = baseline(0x102, 2);
    let mut legacy = baseline(0x103, 3);
    legacy.arch = None;
    let mut offline = baseline(0x104, 4);
    offline.partial = false;
    offline.source = BaselineSource::OfflineScan;
    let other = baseline(0x105, 1);
    let mut unknown = baseline(0x107, 5);
    unknown.arch = Some("unknown".into());
    unknown.partial = false;
    for base in [&complete, &partial, &legacy, &offline, &unknown] {
        store.save(tenant(a), base).await.unwrap();
    }
    store.save(tenant(b), &other).await.unwrap();
    f.migrate().await;
    assert_eq!(
        store.get(tenant(a), legacy.id).await.unwrap(),
        Some(legacy.clone())
    );

    let now = complete.created_at;
    let tokens = Arc::new(MemoryTokenStore::default());
    let issue = |t, scopes| {
        tokens
            .issue(
                CreateTokenRequest {
                    tenant: tenant(t),
                    env: "test".into(),
                    scopes,
                    description: "assignment test".into(),
                    created_by: "operator".into(),
                    expires_at: None,
                },
                now,
            )
            .unwrap()
    };
    let wide = issue(
        a,
        vec![
            "baseline:tenant_write".into(),
            "baseline:tenant_read".into(),
        ],
    );
    let writer = issue(a, vec![format!("baseline:group_write:{group}")]);
    let reader = issue(a, vec![format!("baseline:group_read:{group}")]);
    let tenant_b = issue(
        b,
        vec![
            "baseline:tenant_write".into(),
            "baseline:tenant_read".into(),
        ],
    );
    let app = |db| admin_routes(db, tokens.clone(), Arc::new(FixedClock(now)));
    let call = |app: axum::Router, method: Method, group, token: Option<&str>, payload: Value| {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("/api/v1/groups/{group}/baseline"));
        if let Some(bearer) = token {
            req = req.header("authorization", format!("Bearer {bearer}"));
        }
        let req = req
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        async move {
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = to_bytes(res.into_body(), 8192).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).ok())
        }
    };
    let read = Some(reader.token.expose().as_str());
    let write = Some(writer.token.expose().as_str());
    let admin_a = Some(wide.token.expose().as_str());
    let admin_b = Some(tenant_b.token.expose().as_str());
    let router = app(database.clone());
    let fetch = |g, t| call(router.clone(), Method::GET, g, t, Value::Null);
    let put = |g, t, v| call(router.clone(), Method::PUT, g, t, v);
    let reference = json!({"baseline_id":partial.id, "target_arch":" AMD64 "});
    let trust = json!({"baseline_id":complete.id,"target_arch":"x86_64","mode":"trust_source"});
    assert_eq!(
        put(sibling, admin_a, reference.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(fetch(sibling, read).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        put(sibling, write, trust.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(fetch(group, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(fetch(group, read).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        put(group, read, reference.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        put(foreign, write, reference.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        put(foreign, admin_a, reference.clone()).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        put(group, write, reference.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    let expected = json!({"group_id":group.to_string(),"baseline_id":partial.id,
        "mode":"reference_only","target_arch":"x64","assigned_by":"operator"});
    assert_eq!(
        fetch(group, read).await,
        (StatusCode::OK, Some(expected.clone()))
    );
    assert_eq!(fetch(group, admin_b).await.0, StatusCode::NOT_FOUND);
    assert_eq!(fetch(foreign, read).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        put(
            group,
            write,
            json!({"baseline_id":other.id,"target_arch":"x64"})
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    for invalid in [
        json!({"baseline_id":complete.id,"target_arch":"arm64"}),
        json!({"baseline_id":complete.id,"target_arch":"arm64","mode":"trust_source"}),
        json!({"baseline_id":complete.id,"target_arch":""}),
        json!({"baseline_id":legacy.id,"target_arch":"x64"}),
        json!({"baseline_id":unknown.id,"target_arch":"unknown","mode":"trust_source"}),
        json!({"baseline_id":partial.id,"target_arch":"x64","mode":"trust_source"}),
        json!({"baseline_id":offline.id,"target_arch":"x64","mode":"trust_source"}),
        json!({"baseline_id":complete.id,"target_arch":"x64","mode":"implicit"}),
    ] {
        assert!(put(group, write, invalid).await.0.is_client_error());
    }
    assert_eq!(fetch(group, read).await.1, Some(expected));
    assert_eq!(put(group, write, trust).await.0, StatusCode::NO_CONTENT);
    store.save(tenant(a), &baseline(0x106, 6)).await.unwrap();
    database.close().await;

    let reopened = Database::connect_runtime(&f.settings).unwrap();
    let router = app(reopened.clone());
    let saved = call(router.clone(), Method::GET, group, read, Value::Null)
        .await
        .1
        .unwrap();
    assert_eq!(saved["baseline_id"], json!(complete.id));
    assert_eq!(saved["mode"], "trust_source");
    let mut tx = reopened.tenant_tx(&TenantScope::one(a)).await.unwrap();
    let published: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.published_policy")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(published, 0);
    tx.commit().await.unwrap();
    let mut tx = reopened.tenant_tx(&TenantScope::one(b)).await.unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.group_baseline")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(visible, 0);
    tx.commit().await.unwrap();
    for (g, t, status) in [
        (group, read, StatusCode::FORBIDDEN),
        (sibling, write, StatusCode::FORBIDDEN),
        (foreign, write, StatusCode::FORBIDDEN),
        (group, admin_b, StatusCode::NOT_FOUND),
        (group, write, StatusCode::NO_CONTENT),
    ] {
        assert_eq!(
            call(router.clone(), Method::DELETE, g, t, Value::Null)
                .await
                .0,
            status
        );
    }
    assert_eq!(
        call(router, Method::GET, group, read, Value::Null).await.0,
        StatusCode::NOT_FOUND
    );
    reopened.close().await;
}

#[tokio::test]
async fn assigned_reference_drift_uses_the_pin_and_live_group_membership() {
    check_assigned_drift(false).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and Poppler pdftotext/pdftoppm"]
async fn assigned_drift_pdf_text_and_pages() {
    assert!(
        admin_url().is_some(),
        "set PALISADE_TEST_DATABASE_ADMIN_URL"
    );
    check_assigned_drift(true).await;
}

async fn check_assigned_drift(inspect_pdf: bool) {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode},
    };
    use palisade_proto::{
        comms::{
            KeyProtection,
            inventory::{BatchKind, InventoryBatch},
        },
        events::{BoundedVec, HostId, Sha256Hex, TenantId, Uuid7},
        pki::FixedClock,
    };
    use palisade_server::{
        baseline::digest,
        enrol::{
            DeviceInventoryStore, DeviceRecord, EnrolStore,
            dev::{DEV_GROUP, DEV_TENANT, DevServer},
        },
        token::{CreateTokenRequest, TokenStore},
    };
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    let Some(f) = Fixture::new("assigned_drift").await else {
        return;
    };
    f.migrate().await;
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let group: Uuid7 = DEV_GROUP.parse().unwrap();
    let uid = |n| Uuid7::from_bytes(*id(n).as_bytes()).unwrap();
    let foreign = TenantId(uid(11));
    let sibling = uid(12);
    seed(
        &f,
        id(1),
        DEV_TENANT.parse().unwrap(),
        DEV_GROUP.parse().unwrap(),
        "drift",
    )
    .await;
    let mut capture = baseline(0x101, 1);
    capture.partial = false;
    if inspect_pdf {
        capture.entries[0].path = Some(format!(
            r"c:\café\Ω\東京\{}\(final)-🙂.exe",
            "long-path".repeat(730)
        ));
        capture.digest = digest(&capture.entries);
    }
    let now = capture.created_at;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut dev = DevServer::create_with_clock(
        &f.dir,
        &["localhost".parse().unwrap()],
        Default::default(),
        Arc::new(FixedClock(now)),
    )
    .unwrap();
    let router = dev
        .persistent_baseline_routes(db.clone())
        .merge(dev.baseline_routes());
    dev.baselines.save(tenant, &capture).await.unwrap();
    let device = HostId(uid(30));
    let member = DeviceRecord {
        device,
        tenant,
        group,
        key_sha256: Sha256Hex::from_bytes([42; 32]),
        serial: vec![1],
        key_protection: KeyProtection::Software,
        hostname: "member".into(),
        vdi_clone: false,
        template_id: None,
        enrolled_at: now,
        last_seen: None,
        revoked: false,
        quarantined: false,
        duplicate_suspected: false,
        smbios_uuid: None,
        macs: Vec::new(),
        last_ip: None,
        cert_expires_at: None,
        stale_at: None,
        replaced_by: None,
    };
    dev.store.add_device(member.clone());
    for d in [
        DeviceRecord {
            device: HostId(uid(31)),
            group: sibling,
            ..member.clone()
        },
        DeviceRecord {
            device: HostId(uid(32)),
            tenant: foreign,
            ..member.clone()
        },
        DeviceRecord {
            device: HostId(uid(33)),
            revoked: true,
            ..member.clone()
        },
    ] {
        dev.store.add_device(d);
    }
    let token = |tenant, scope: String| {
        dev.unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec![scope],
                    description: "drift".into(),
                    created_by: "operator".into(),
                    expires_at: None,
                },
                now,
            )
            .unwrap()
    };
    let reader = token(tenant, format!("baseline:group_read:{group}"));
    let writer = token(tenant, format!("baseline:group_write:{group}"));
    let tenant_reader = token(tenant, "baseline:tenant_read".into());
    let other_reader = token(foreign, "baseline:tenant_read".into());
    let call = |method, path: String, token: Option<&str>, body: Value| {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let req = req
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let router = router.clone();
        async move {
            let res = router.oneshot(req).await.unwrap();
            let status = res.status();
            let is_pdf = res
                .headers()
                .get("content-type")
                .is_some_and(|v| v == "application/pdf");
            let bytes = to_bytes(res.into_body(), 1 << 23).await.unwrap();
            assert_eq!(is_pdf, bytes.starts_with(b"%PDF-"));
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
                bytes,
            )
        }
    };
    let path = format!("/api/v1/groups/{group}/baseline");
    let read = Some(reader.token.expose().as_str());
    let write = Some(writer.token.expose().as_str());
    let get = |g, d, t, view| {
        call(
            Method::GET,
            format!("/api/v1/groups/{g}/baseline/drift/{d}{view}"),
            t,
            Value::Null,
        )
    };
    let assign = |baseline_id, mode| {
        call(
            Method::PUT,
            path.clone(),
            write,
            json!({"baseline_id":baseline_id,"target_arch":"x64","mode":mode}),
        )
    };
    for view in ["", "?view=pdf"] {
        assert_eq!(
            get(group, device.0, read, view).await.0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        assign(capture.id, "reference_only").await.0,
        StatusCode::NO_CONTENT
    );
    let (status, result, _) = get(group, device.0, read, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["drift"]["missing_unknown"], true);
    assert_eq!(result["drift"]["missing"], 0);
    let (status, _, empty) = get(group, device.0, read, "?view=pdf").await;
    assert_eq!(status, StatusCode::OK);
    assert!(empty.starts_with(b"%PDF-"));
    if inspect_pdf {
        let file = f.dir.join("empty.pdf");
        std::fs::write(&file, empty).unwrap();
        let pages = pdf_text(&file);
        assert!(pages.contains("No findings or execution mismatches."));
        assert!(pages.contains("missing files could not be assessed"));
    }

    let empty = InventoryBatch {
        generation: 1,
        seq: 1,
        kind: BatchKind::Snapshot { final_batch: true },
        entries: BoundedVec::new(vec![]).unwrap(),
    };
    assert!(
        dev.inventory
            .apply_batch(tenant, device, &empty, now)
            .await
            .unwrap()
            .complete
    );
    let mut next = baseline(0x102, 2);
    next.entries.truncate(1);
    next.digest = digest(&next.entries);
    dev.baselines.save(tenant, &next).await.unwrap();
    let (status, result, _) = get(group, device.0, read, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["baseline"]["id"], json!(capture.id));
    assert_eq!(result["drift"]["device"], json!(device));
    assert_eq!(result["drift"]["missing"], 2);
    assert_eq!(result["drift"]["missing_unknown"], false);
    let (status, _, pdf) = get(group, device.0, read, "?view=pdf").await;
    assert_eq!(status, StatusCode::OK);
    assert!(pdf.starts_with(b"%PDF-"));
    assert_eq!(pdf, get(group, device.0, read, "?view=pdf").await.2);
    assert_eq!(
        pdf,
        get(
            group,
            device.0,
            Some(tenant_reader.token.expose()),
            "?view=pdf"
        )
        .await
        .2
    );
    if inspect_pdf {
        let file = f.dir.join("drift.pdf");
        std::fs::write(&file, pdf).unwrap();
        let text = pdf_text(&file);
        assert!(text.matches("Baseline drift report").count() >= 2);
        let joined: String = text
            .lines()
            .filter(|l| !l.contains("Baseline drift report") && !l.trim().starts_with("Page "))
            .flat_map(str::split_whitespace)
            .collect();
        assert!(joined.contains(capture.entries[0].path.as_deref().unwrap()));
        for expected in [
            capture.id.to_string(),
            capture.digest.to_string(),
            device.0.to_string(),
            capture.entries[1].sha256.to_string(),
        ] {
            assert!(text.contains(&expected), "missing {expected}");
        }
        let raster = Command::new("pdftoppm")
            .args([
                "-f",
                "2",
                "-l",
                "2",
                "-singlefile",
                "-r",
                "72",
                "-x",
                "35",
                "-y",
                "62",
                "-W",
                "530",
                "-H",
                "580",
                "-gray",
            ])
            .arg(file)
            .arg(f.dir.join("render"))
            .output()
            .unwrap();
        assert!(raster.status.success() && raster.stderr.is_empty());
        let pixels = std::fs::read(f.dir.join("render.pgm")).unwrap();
        assert!(pixels.starts_with(b"P5") && pixels.iter().filter(|b| **b < 128).count() > 100);
    }
    if inspect_pdf {
        for (target, device_count) in [(group, 1), (uid(99), 0)] {
            let (status, definition, _) = call(Method::POST, "/dev/v1/drift/reports".into(), None,
                json!({"name":"PDF test", "target":{"kind":"group", "group":target},
                       "reference":{"kind":"baseline", "id":capture.id}, "thresholds":{"total":{"drift":1}}})).await;
            assert_eq!(status, StatusCode::CREATED, "{definition}");
            let root = format!(
                "/dev/v1/drift/reports/{}",
                definition["id"].as_str().unwrap()
            );
            let (status, run, _) =
                call(Method::POST, format!("{root}/run"), None, Value::Null).await;
            assert_eq!(status, StatusCode::CREATED, "{run}");
            assert_eq!(run["devices"].as_array().unwrap().len(), device_count);
            let (status, _, pdf) = call(
                Method::GET,
                format!("{root}/latest?view=pdf"),
                None,
                Value::Null,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let file = f.dir.join("saved.pdf");
            std::fs::write(&file, pdf).unwrap();
            let text = pdf_text(&file);
            assert!(text.contains(run["id"].as_str().unwrap()));
            if device_count == 0 {
                assert!(text.contains("No devices in this run."));
            } else {
                assert!(text.contains(&device.0.to_string()) && text.contains("Alert: Total"));
                assert!(
                    !text.contains(&uid(31).to_string()) && !text.contains(&uid(32).to_string())
                );
            }
        }
    }
    for view in ["", "?view=pdf"] {
        for d in [31, 32, 33, 34] {
            assert_eq!(
                get(group, uid(d), read, view).await.0,
                StatusCode::NOT_FOUND
            );
        }
        assert_eq!(
            get(group, device.0, None, view).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get(group, device.0, write, view).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get(sibling, device.0, read, view).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get(group, device.0, Some(other_reader.token.expose()), view)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        assign(next.id, "reference_only").await.0,
        StatusCode::NO_CONTENT
    );
    let (status, result, _) = get(group, device.0, read, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["baseline"]["id"], json!(next.id));
    assert_eq!(result["drift"]["missing"], 1);
    dev.store.add_device(DeviceRecord {
        group: sibling,
        ..member.clone()
    });
    for view in ["", "?view=pdf"] {
        assert_eq!(
            get(group, device.0, read, view).await.0,
            StatusCode::NOT_FOUND
        );
    }
    dev.store.add_device(member);
    assert_eq!(
        assign(capture.id, "trust_source").await.0,
        StatusCode::NO_CONTENT
    );
    for view in ["", "?view=pdf"] {
        assert_eq!(
            get(group, device.0, read, view).await.0,
            StatusCode::NOT_FOUND
        );
    }
    db.close().await;
}

fn pdf_text(path: &Path) -> String {
    let parsed = Command::new("pdftotext")
        .arg("-layout")
        .arg(path)
        .arg("-")
        .output()
        .unwrap();
    assert!(
        parsed.status.success() && parsed.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&parsed.stderr)
    );
    String::from_utf8(parsed.stdout).unwrap()
}

#[path = "postgres/baseline_http.rs"]
mod baseline_http;

#[path = "postgres/clone_drift.rs"]
mod clone_drift;

#[path = "postgres/trust_source.rs"]
mod trust_source;

#[path = "postgres/inbox_ticket.rs"]
mod inbox_ticket;

#[path = "postgres/group_enforcement.rs"]
mod group_enforcement;
