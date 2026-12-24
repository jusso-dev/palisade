//! `create-database` and `create-admin --if-new`, which set up a new
//! installation without `psql`.
use super::*;

#[tokio::test]
async fn a_database_administrator_who_is_no_superuser_sets_up_an_installation() {
    let Some(f) = Fixture::new("create_db").await else {
        return;
    };
    let suffix = f.database.trim_start_matches("pal_").to_owned();
    let (dba, owner, app, name) = (
        format!("dba_{suffix}"),
        format!("own2_{suffix}"),
        format!("app2_{suffix}"),
        format!("db2_{suffix}"),
    );
    let mut su = admin(&f.admin_url).await;
    let (dba_pw, first_pw, second_pw) = (password(), password(), password());
    for statement in [
        format!("CREATE ROLE {dba} LOGIN CREATEROLE CREATEDB PASSWORD '{dba_pw}'"),
        // What Postgres gives the role that created palisade_runtime.
        format!("GRANT palisade_runtime TO {dba} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"),
    ] {
        su.execute(sqlx::AssertSqlSafe(statement)).await.unwrap();
    }
    write_password(&f.dir.join("dba.password"), &dba_pw);
    // A quote and a backslash in a password are part of it.
    let odd = |pw: &str| format!("{pw}'\\%L");
    write_password(&f.dir.join("runtime.password"), &odd(&first_pw));
    write_password(&f.dir.join("first-admin.password"), "a-long-Enough-pass-1");
    let config = std::fs::read_to_string(&f.config_path)
        .unwrap()
        .replace(&f.database, &name)
        .replace(&f.owner, &owner)
        .replace(&f.runtime, &app);
    let path = f.dir.join("new.toml");
    std::fs::write(&path, config).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .args(args)
            .arg("--config")
            .arg(&path)
            .current_dir(&f.dir)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), err)
    };
    let create = [
        "create-database",
        "--admin-user",
        &dba,
        "--admin-password-file",
        "dba.password",
    ];
    let first_admin = [
        "create-admin",
        "--if-new",
        "--username",
        "admin",
        "--email",
        "admin@example.test",
        "--password-file",
        "first-admin.password",
    ];
    let (ok, err) = run(&create);
    assert!(ok, "{err}");
    // Again, as an upgrade does, with a new password for the server.
    write_password(&f.dir.join("runtime.password"), &odd(&second_pw));
    let (ok, err) = run(&create);
    assert!(ok, "{err}");
    for args in [&["migrate", "up"][..], &["migrate", "verify"]] {
        let (ok, err) = run(args);
        assert!(ok, "{args:?}: {err}");
    }
    let (ok, err) = run(&first_admin);
    assert!(ok, "{err}");
    let (ok, err) = run(&first_admin);
    assert!(ok && err.contains("nothing was changed"), "{err}");

    let mut db = admin(&db_url(&f.admin_url, &name)).await;
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.user_account")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(users, 1);
    db.close().await.unwrap();

    // Without the rights, it says what failed and not the password.
    su.execute(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE {dba} NOCREATEROLE"
    )))
    .await
    .unwrap();
    let (ok, err) = run(&create);
    assert!(!ok && err.contains("ALTER ROLE"), "{err}");
    assert!(!err.contains(&second_pw), "{err}");

    for statement in [
        format!("DROP DATABASE {name} WITH (FORCE)"),
        format!("DROP ROLE {app}, {owner}"),
        format!("REVOKE palisade_runtime FROM {dba}"),
        format!("DROP ROLE {dba}"),
    ] {
        su.execute(sqlx::AssertSqlSafe(statement)).await.unwrap();
    }
}
