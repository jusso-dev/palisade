//! Creates the database and its two logins, as `sql/bootstrap.sql` describes
//! them, for `palisade-server create-database`.

use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection};

use super::{DbError, connect, connect_options, login_password};
use crate::config::{DatabaseSettings, DbLogin};

/// Creates the database, `palisade_runtime` and the two logins of `settings`,
/// connecting as `admin`. What exists is kept, except that both logins get the
/// passwords in their files.
///
/// # Errors
///
/// `[database.migration]` is missing, a password file cannot be read, or the
/// database refuses. Running it again carries on from there.
pub async fn create_database(settings: &DatabaseSettings, admin: &DbLogin) -> Result<(), DbError> {
    let Some(owner) = &settings.migration else {
        return Err(DbError(
            "database.migration is not configured; it names the login that owns the database"
                .to_owned(),
        ));
    };
    let runtime = &settings.runtime;
    if owner.user == runtime.user {
        return Err(DbError(
            "database.user and database.migration.user must differ: the server must not own the \
             tables it reads"
                .to_owned(),
        ));
    }
    let passwords = [login_password(owner)?, login_password(runtime)?];
    let options = connect_options(settings, admin)?;
    let mut conn = connect(&options.for_database("postgres"), settings.connect_timeout).await?;
    let conn_ref = &mut conn;
    if !exists(conn_ref, "pg_roles WHERE rolname", "palisade_runtime").await? {
        conn_ref
            .execute(
                "CREATE ROLE palisade_runtime
                 NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
            )
            .await?;
    }
    for (login, password) in [owner, runtime].into_iter().zip(&passwords) {
        // Only a superuser may name the other attributes of a role that
        // exists. The server refuses to run with a login that has too many.
        let statement = if exists(conn_ref, "pg_roles WHERE rolname", &login.user).await? {
            "ALTER ROLE %I WITH LOGIN PASSWORD %L"
        } else {
            "CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION \
             NOBYPASSRLS PASSWORD %L"
        };
        run(conn_ref, statement, &[&login.user, password.expose()]).await?;
    }
    run(conn_ref, "GRANT palisade_runtime TO %I", &[&runtime.user]).await?;
    // An administrator who is not a superuser can only give a database to a
    // role it belongs to. That ends below: nobody who can act for the server
    // may own its tables.
    run(conn_ref, "GRANT %I TO CURRENT_USER", &[&owner.user]).await?;
    let name = settings.name.as_str();
    if !exists(conn_ref, "pg_database WHERE datname", name).await? {
        run(
            conn_ref,
            "CREATE DATABASE %I OWNER %I ENCODING 'UTF8' TEMPLATE template0",
            &[name, &owner.user],
        )
        .await?;
    }
    run(conn_ref, "REVOKE ALL ON DATABASE %I FROM PUBLIC", &[name]).await?;
    run(
        conn_ref,
        "GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I",
        &[name, &owner.user],
    )
    .await?;
    run(
        conn_ref,
        "GRANT CONNECT ON DATABASE %I TO palisade_runtime",
        &[name],
    )
    .await?;
    conn.close().await?;

    let mut conn = connect(&options, settings.connect_timeout).await?;
    conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        .await?;
    run(&mut conn, "REVOKE %I FROM CURRENT_USER", &[&owner.user]).await?;
    conn.close().await?;
    Ok(())
}

/// `from` is `<table> WHERE <column>`.
async fn exists(conn: &mut PgConnection, from: &str, name: &str) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT FROM {from} = $1)"
    )))
    .bind(name)
    .fetch_one(conn)
    .await?)
}

/// Runs a statement that takes no parameters. The database quotes `values`
/// into `template` with its own `format()`.
async fn run(conn: &mut PgConnection, template: &str, values: &[&str]) -> Result<(), DbError> {
    let statement: String = sqlx::query_scalar("SELECT format($1, VARIADIC $2::text[])")
        .bind(template)
        .bind(values)
        .fetch_one(&mut *conn)
        .await?;
    // An error can quote the statement, and with it a password.
    conn.execute(AssertSqlSafe(statement))
        .await
        .map_err(|e| match e.as_database_error() {
            Some(e) => DbError(format!(
                "`{}` failed: {}",
                template.split(" PASSWORD").next().unwrap_or(template),
                e.message()
            )),
            None => DbError::from(e),
        })?;
    Ok(())
}
