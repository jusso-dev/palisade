//! Built-in saved osquery queries (#370): files in user-writable
//! locations, running processes and their image paths, installed programs,
//! and the `authenticode` and `hash` tables. Every one passes
//! [`super::sql::check_read_only`] (a unit test checks it).

use serde::{Deserialize, Serialize};

/// A saved live query, built-in or written by an administrator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedQuery {
    /// Stable ID (`builtin:*` for the built-in ones, a UUIDv7 otherwise).
    pub id: String,
    /// Owning tenant ID (empty for built-in queries, which every tenant sees).
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// What it answers.
    pub description: String,
    /// The SQL statement.
    pub sql: String,
    /// Whether it ships with Palisade (and cannot be deleted).
    pub built_in: bool,
    /// Who saved it (`palisade` for built-in queries).
    pub created_by: String,
    /// When (Unix seconds UTC, `0` for built-in queries).
    pub created_at_unix_secs: i64,
}

/// Locations standard users can write to, as osquery `file` table
/// patterns (`%%` recurses).
const USER_WRITABLE: &str = r"(f.path LIKE 'C:\Users\%\Downloads\%%'
    OR f.path LIKE 'C:\Users\%\Desktop\%%'
    OR f.path LIKE 'C:\Users\%\AppData\Local\Temp\%%'
    OR f.path LIKE 'C:\Users\%\AppData\Roaming\%%'
    OR f.path LIKE 'C:\Users\Public\%%'
    OR f.path LIKE 'C:\ProgramData\%%')
  AND (f.filename LIKE '%.exe' OR f.filename LIKE '%.dll' OR f.filename LIKE '%.msi'
    OR f.filename LIKE '%.ps1' OR f.filename LIKE '%.bat' OR f.filename LIKE '%.cmd'
    OR f.filename LIKE '%.js' OR f.filename LIKE '%.vbs')";

/// The built-in queries, in display order.
#[must_use]
pub fn builtin_queries() -> Vec<SavedQuery> {
    let q = |id: &str, name: &str, description: &str, sql: String| SavedQuery {
        id: format!("builtin:{id}"),
        tenant_id: String::new(),
        name: name.to_owned(),
        description: description.to_owned(),
        sql,
        built_in: true,
        created_by: "palisade".to_owned(),
        created_at_unix_secs: 0,
    };
    vec![
        q(
            "running-processes",
            "Running processes",
            "Every running process with its image path, command line, user and image SHA-256.",
            "SELECT p.pid, p.name, p.path, p.cmdline, p.uid, h.sha256 \
             FROM processes p LEFT JOIN hash h ON h.path = p.path"
                .to_owned(),
        ),
        q(
            "process-signatures",
            "Running process signatures",
            "The Authenticode result, signer and issuer of every running process image.",
            "SELECT p.pid, p.path, a.result, a.subject_name, a.issuer_name, h.sha256 \
             FROM processes p JOIN authenticode a ON a.path = p.path \
             LEFT JOIN hash h ON h.path = p.path"
                .to_owned(),
        ),
        q(
            "user-writable-files",
            "Executables in user-writable locations",
            "Executables, libraries, installers and scripts under the profile, temp, public and program-data folders, with SHA-256.",
            format!(
                "SELECT f.path, f.directory, f.filename, f.size, f.mtime, h.sha256 \
                 FROM file f JOIN hash h ON h.path = f.path WHERE {USER_WRITABLE}"
            ),
        ),
        q(
            "user-writable-signatures",
            "Signatures of user-writable executables",
            "The Authenticode result and signer of every executable in a user-writable location.",
            format!(
                "SELECT f.path, a.result, a.subject_name, a.issuer_name, h.sha256 \
                 FROM file f JOIN authenticode a ON a.path = f.path \
                 JOIN hash h ON h.path = f.path WHERE {USER_WRITABLE}"
            ),
        ),
        q(
            "installed-programs",
            "Installed programs",
            "Registered programs with version, publisher and install location.",
            "SELECT name, version, publisher, install_location, identifying_number FROM programs"
                .to_owned(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_are_unique_read_only_and_cover_the_issue_tables() {
        let all = builtin_queries();
        let ids: std::collections::BTreeSet<_> = all.iter().map(|q| q.id.as_str()).collect();
        assert_eq!(ids.len(), all.len());
        for q in &all {
            assert!(q.built_in && q.id.starts_with("builtin:"));
            super::super::sql::check_read_only(&q.sql).unwrap_or_else(|e| panic!("{}: {e}", q.id));
        }
        let joined = all
            .iter()
            .map(|q| q.sql.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\n");
        for table in ["processes", "programs", "file", "hash", "authenticode"] {
            assert!(
                joined.contains(&format!("from {table}"))
                    || joined.contains(&format!("join {table}")),
                "no built-in query reads {table}"
            );
        }
    }
}
