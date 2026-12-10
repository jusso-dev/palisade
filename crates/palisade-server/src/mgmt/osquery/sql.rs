//! Guardrails for live osquery SQL (#370).
//!
//! A live query runs on every targeted endpoint with `osqueryd`'s
//! privileges, so the server accepts only one read-only `SELECT` (or
//! `WITH ... SELECT`) statement, and refuses the tables that make an
//! endpoint send data or files somewhere else. The checks run outside
//! string literals, so text inside quotes cannot hide a statement, and
//! quoted identifiers are checked like bare ones.

/// The longest SQL statement accepted, in bytes.
pub const MAX_SQL_LEN: usize = 8 * 1024;

/// Keywords that write, change the schema or the connection. None may
/// appear outside a string literal.
const DENIED_KEYWORDS: &[&str] = &[
    "insert", "update", "delete", "create", "drop", "alter", "attach", "detach", "pragma",
    "vacuum", "reindex",
];

/// Tables that make the endpoint upload files or reach the network: file
/// carving and outbound HTTP requests. Never allowed in a live query.
pub const DENIED_TABLES: &[&str] = &["carves", "curl", "curl_certificate"];

fn check_word(word: &str) -> Result<(), String> {
    let lower = word.to_ascii_lowercase();
    if DENIED_KEYWORDS.contains(&lower.as_str()) {
        return Err(format!(
            "`{lower}` is not allowed: live queries are read-only"
        ));
    }
    if DENIED_TABLES.contains(&lower.as_str()) {
        return Err(format!(
            "the `{lower}` table is not allowed in live queries (it uploads files or reaches the network)"
        ));
    }
    Ok(())
}

/// Checks that `sql` is one read-only statement and returns it trimmed,
/// without a trailing semicolon.
///
/// # Errors
///
/// A reason when the statement is empty, too long, has control characters,
/// comments or more than one statement, does not start with `SELECT` or
/// `WITH`, or names a denied keyword or table.
pub fn check_read_only(sql: &str) -> Result<String, String> {
    let mut s = sql.trim();
    if let Some(rest) = s.strip_suffix(';') {
        s = rest.trim_end();
    }
    if s.is_empty() {
        return Err("the SQL statement is empty".to_owned());
    }
    if s.len() > MAX_SQL_LEN {
        return Err(format!(
            "the SQL statement is longer than {MAX_SQL_LEN} bytes"
        ));
    }
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err("the SQL statement contains a control character".to_owned());
    }

    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut chars = s.chars().peekable();
    let flush = |word: &mut String, words: &mut Vec<String>| -> Result<(), String> {
        if !word.is_empty() {
            check_word(word)?;
            words.push(std::mem::take(word));
        }
        Ok(())
    };
    while let Some(c) = chars.next() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        flush(&mut word, &mut words)?;
        match c {
            '\'' => {
                // A string literal: '' escapes a quote.
                let mut closed = false;
                while let Some(d) = chars.next() {
                    if d == '\'' {
                        if chars.peek() == Some(&'\'') {
                            chars.next();
                        } else {
                            closed = true;
                            break;
                        }
                    }
                }
                if !closed {
                    return Err("a string literal is not closed".to_owned());
                }
            }
            '"' | '`' | '[' => {
                // A quoted identifier: checked like a bare word.
                let end = if c == '[' { ']' } else { c };
                let mut ident = String::new();
                let mut closed = false;
                while let Some(d) = chars.next() {
                    if d == end {
                        if end != ']' && chars.peek() == Some(&end) {
                            chars.next();
                            ident.push(d);
                        } else {
                            closed = true;
                            break;
                        }
                    } else {
                        ident.push(d);
                    }
                }
                if !closed {
                    return Err("a quoted identifier is not closed".to_owned());
                }
                check_word(ident.trim())?;
                words.push(ident);
            }
            ';' => return Err("only one SQL statement is allowed".to_owned()),
            '-' if chars.peek() == Some(&'-') => {
                return Err("SQL comments are not allowed".to_owned());
            }
            '/' if chars.peek() == Some(&'*') => {
                return Err("SQL comments are not allowed".to_owned());
            }
            _ => {}
        }
    }
    flush(&mut word, &mut words)?;

    match words.first().map(|w| w.to_ascii_lowercase()) {
        Some(first) if first == "select" || first == "with" => Ok(s.to_owned()),
        _ => Err("a live query must be a SELECT statement".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_read_only_selects() {
        for ok in [
            "SELECT pid, name, path FROM processes;",
            "  select * from programs  ",
            "WITH p AS (SELECT path FROM processes) SELECT * FROM p JOIN hash USING (path)",
            "SELECT replace(path, 'C:', 'D:') AS p FROM processes",
            "SELECT * FROM file WHERE path LIKE 'C:\\Users\\%\\Downloads\\%%'",
            "SELECT 'delete; drop table x -- /*' AS literal",
            "SELECT 'it''s' AS quoted",
            "SELECT update_url, \"name\" FROM chrome_extensions",
        ] {
            assert!(
                check_read_only(ok).is_ok(),
                "{ok}: {:?}",
                check_read_only(ok)
            );
        }
        assert_eq!(
            check_read_only(" SELECT 1 ; ").unwrap(),
            "SELECT 1",
            "trims and drops one trailing semicolon"
        );
    }

    #[test]
    fn refuses_writes_multiple_statements_comments_and_exfiltration_tables() {
        for (bad, why) in [
            ("", "empty"),
            (";", "empty"),
            ("PRAGMA table_info(processes)", "pragma"),
            ("ATTACH DATABASE '/tmp/x' AS x", "attach"),
            ("SELECT 1; SELECT 2", "one SQL statement"),
            ("SELECT 1;;", "one SQL statement"),
            ("INSERT INTO t VALUES (1)", "insert"),
            ("WITH x AS (SELECT 1) DELETE FROM t", "delete"),
            ("SELECT * FROM carves WHERE carve = 1", "carves"),
            ("SELECT * FROM \"carves\"", "carves"),
            ("SELECT * FROM [curl] WHERE url = 'https://x'", "curl"),
            ("SELECT * FROM `Curl_Certificate`", "curl_certificate"),
            ("SELECT 1 -- hidden", "comments"),
            ("SELECT /* x */ 1", "comments"),
            ("SELECT 'unclosed", "not closed"),
            ("SELECT \"unclosed", "not closed"),
            ("VALUES (1)", "SELECT statement"),
            ("SELECT 1\u{0}", "control character"),
        ] {
            let err = check_read_only(bad).unwrap_err();
            assert!(err.contains(why), "{bad:?}: {err}");
        }
        let long = format!("SELECT '{}'", "a".repeat(MAX_SQL_LEN));
        assert!(check_read_only(&long).unwrap_err().contains("longer"));
    }
}
