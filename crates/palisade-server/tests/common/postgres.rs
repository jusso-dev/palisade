//! Disposable database and least-privilege roles shared by integration tests.
#![allow(dead_code)]
use crate::common;
use palisade_server::{
    config::{self, DatabaseSettings},
    db::{self, SchemaVerdict},
};
use sqlx::{Connection as _, Executor as _, PgConnection, postgres::PgConnectOptions, types::Uuid};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const ADMIN_URL: &str = "PALISADE_TEST_DATABASE_ADMIN_URL";
const BOOTSTRAP: &str = include_str!("../../sql/bootstrap.sql");

pub(super) fn admin_url() -> Option<String> {
    match std::env::var(ADMIN_URL) {
        Ok(u) if !u.is_empty() => Some(u),
        _ => {
            eprintln!("skipping: {ADMIN_URL} is not set");
            None
        }
    }
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A database with its owner and runtime roles, made by the bootstrap
/// script, plus a palisade-server configuration for it. Dropped at the end
/// of the test.
pub(super) struct Fixture {
    pub(super) admin_url: String,
    pub(super) database: String,
    pub(super) owner: String,
    pub(super) runtime: String,
    pub(super) dir: PathBuf,
    pub(super) settings: DatabaseSettings,
    pub(super) config_path: PathBuf,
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
pub(super) enum Roles {
    /// The test leaves roles and memberships alone.
    Untouched,
    /// The test changes role attributes or memberships.
    Changed,
}

/// A fresh random password, as hex.
pub(super) fn password() -> String {
    let mut b = [0u8; 18];
    palisade_server::tls::fill_random(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(super) async fn admin(url: &str) -> PgConnection {
    PgConnection::connect(url).await.unwrap()
}

/// Runs the bootstrap script with the psql variables substituted. The
/// names are generated here, from `[a-z0-9_]` only, so substituting them
/// as quoted identifiers is safe. The script has one `\connect` line; the
/// part after it runs in the new database.
pub(super) async fn bootstrap(url: &str, owner: &str, runtime: &str, database: &str) {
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

pub(super) fn split_statements(sql: &str) -> Vec<String> {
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
pub(super) fn db_url(url: &str, database: &str) -> String {
    let (base, _) = url.rsplit_once('/').unwrap();
    let base = base.to_owned();
    format!("{base}/{database}")
}

pub(super) fn write_password(path: &Path, pw: &str) {
    common::write_secret(path, &format!("{pw}\n"));
}

impl Fixture {
    pub(super) async fn new(tag: &str) -> Option<Self> {
        Self::with(tag, Roles::Untouched).await
    }

    pub(super) async fn with(tag: &str, roles: Roles) -> Option<Self> {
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
        write_password(&dir.join("management.key"), &password().repeat(2)[..64]);
        let management = "[management]\nkek_file = \"management.key\"\n";
        std::fs::write(&config_path, format!("{SERVER_PART}{toml}{management}")).unwrap();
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

    pub(super) async fn migrate(&self) {
        let mut conn = db::connect_migration(&self.settings).await.unwrap();
        let state = db::migrate_up(&mut conn).await.unwrap();
        assert_eq!(state.verdict(), SchemaVerdict::Current);
        conn.close().await.unwrap();
    }

    pub(super) async fn owner_conn(&self) -> PgConnection {
        db::connect_migration(&self.settings).await.unwrap()
    }

    pub(super) async fn runtime_conn(&self) -> PgConnection {
        let options = db::connect_options(&self.settings, &self.settings.runtime).unwrap();
        db::connect(&options, Duration::from_secs(5)).await.unwrap()
    }

    pub(super) async fn superuser_db_conn(&self) -> PgConnection {
        admin(&db_url(&self.admin_url, &self.database)).await
    }
}

/// The non-database part of a valid configuration. `migrate` loads and
/// validates the whole file, as `serve` does, but never reads the TLS files.
pub(super) const SERVER_PART: &str = "[tls]\ncert_file = \"c\"\nkey_file = \"k\"\n\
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
pub(super) fn db_settings(toml: &str, dir: &Path) -> DatabaseSettings {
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
pub(super) async fn seed(f: &Fixture, root: Uuid, org: Uuid, group: Uuid, name: &str) {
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

pub(super) fn id(n: u128) -> Uuid {
    // Version-7-shaped constants, distinct per test value.
    Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0000 | n)
}

/// Wait for a chain of blocked writers behind the given transaction.
pub(super) async fn wait_for_waiter(conn: &mut sqlx::PgConnection, depth: i32) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "WITH RECURSIVE waiters(pid, depth) AS (
                    SELECT pg_backend_pid(), 0
                    UNION ALL SELECT a.pid, w.depth + 1
                    FROM waiters w JOIN pg_locks a ON w.pid = ANY(pg_blocking_pids(a.pid))
                    WHERE NOT a.granted AND w.depth < $1
                 ) SELECT EXISTS (SELECT 1 FROM waiters WHERE depth=$1)",
            )
            .bind(depth)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected database writer to wait for the transaction");
}
