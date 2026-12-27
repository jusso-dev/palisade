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

/// Keywords that write, change the schema or the connection, or load code.
/// None may appear outside a string literal.
const DENIED_KEYWORDS: &[&str] = &[
    "insert",
    "into",
    "update",
    "delete",
    "create",
    "drop",
    "alter",
    "attach",
    "detach",
    "pragma",
    "vacuum",
    "reindex",
    "load_extension",
];

/// Maximum nesting depth of `WITH` CTE clauses allowed by the validator.
const MAX_WITH_DEPTH: usize = 32;

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    QuotedIdent(String),
    LParen,
    RParen,
    Comma,
    Other,
}

impl Token {
    fn is_word(&self, expected: &str) -> bool {
        matches!(self, Self::Word(w) if w.eq_ignore_ascii_case(expected))
    }

    fn is_ident(&self) -> bool {
        matches!(self, Self::Word(_) | Self::QuotedIdent(_))
    }
}

/// Returns the index immediately after the balanced `(...)` group starting at
/// `open_idx`, or an error if the group is missing or unbalanced.
fn skip_paren_group(tokens: &[Token], open_idx: usize) -> Result<usize, String> {
    if !matches!(tokens.get(open_idx), Some(Token::LParen)) {
        return Err("malformed WITH clause: expected `(`".to_owned());
    }
    let mut depth = 0_usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok {
            Token::LParen => depth += 1,
            Token::RParen => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    "parentheses in the SQL statement are not balanced".to_owned()
                })?;
                if depth == 0 {
                    return Ok(idx + 1);
                }
            }
            _ => {}
        }
    }
    Err("parentheses in the SQL statement are not balanced".to_owned())
}

/// Validates that a `WITH [RECURSIVE] ...` statement defines one or more CTEs
/// and finishes with a read-only `SELECT` main statement (recursively checking
/// nested `WITH` clauses inside CTE bodies).
fn validate_with_select(tokens: &[Token], depth: usize) -> Result<(), String> {
    if depth > MAX_WITH_DEPTH {
        return Err("WITH clauses are nested too deeply".to_owned());
    }
    let mut i = 1_usize;
    if tokens.get(i).is_some_and(|t| t.is_word("recursive")) {
        i += 1;
    }
    loop {
        if !tokens.get(i).is_some_and(Token::is_ident) {
            return Err("malformed WITH clause: expected CTE name".to_owned());
        }
        i += 1;
        // Optional column list: `cte_name (col1, col2)`.
        if matches!(tokens.get(i), Some(Token::LParen)) {
            i = skip_paren_group(tokens, i)?;
        }
        if !tokens.get(i).is_some_and(|t| t.is_word("as")) {
            return Err("malformed WITH clause: expected AS".to_owned());
        }
        i += 1;
        // Optional SQLite materialization hint: `[NOT] MATERIALIZED`.
        if tokens.get(i).is_some_and(|t| t.is_word("not"))
            && tokens.get(i + 1).is_some_and(|t| t.is_word("materialized"))
        {
            i += 2;
        } else if tokens.get(i).is_some_and(|t| t.is_word("materialized")) {
            i += 1;
        }
        // CTE body: `( SELECT ... | WITH ... | VALUES ... )`.
        let body_open = i;
        let after_body = skip_paren_group(tokens, body_open)?;
        let body = tokens
            .get(body_open + 1..after_body - 1)
            .ok_or_else(|| "malformed WITH clause: empty CTE body".to_owned())?;
        match body.first() {
            Some(tok) if tok.is_word("select") || tok.is_word("values") => {}
            Some(tok) if tok.is_word("with") => validate_with_select(body, depth + 1)?,
            _ => {
                return Err(
                    "a CTE body in a live query must start with SELECT, WITH, or VALUES".to_owned(),
                );
            }
        }
        i = after_body;
        if matches!(tokens.get(i), Some(Token::Comma)) {
            i += 1;
        } else {
            break;
        }
    }
    if tokens.get(i).is_some_and(|t| t.is_word("select")) {
        Ok(())
    } else {
        Err("a live query must be a SELECT statement".to_owned())
    }
}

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

    let mut tokens: Vec<Token> = Vec::new();
    let mut word = String::new();
    let mut paren_depth = 0_usize;
    let mut chars = s.chars().peekable();
    let flush = |word: &mut String, tokens: &mut Vec<Token>| -> Result<(), String> {
        if !word.is_empty() {
            check_word(word)?;
            tokens.push(Token::Word(std::mem::take(word)));
        }
        Ok(())
    };
    while let Some(c) = chars.next() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        flush(&mut word, &mut tokens)?;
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
                tokens.push(Token::Other);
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
                tokens.push(Token::QuotedIdent(ident));
            }
            '(' => {
                paren_depth += 1;
                tokens.push(Token::LParen);
            }
            ')' => {
                paren_depth = paren_depth.checked_sub(1).ok_or_else(|| {
                    "parentheses in the SQL statement are not balanced".to_owned()
                })?;
                tokens.push(Token::RParen);
            }
            ',' => tokens.push(Token::Comma),
            ';' => return Err("only one SQL statement is allowed".to_owned()),
            '-' if chars.peek() == Some(&'-') => {
                return Err("SQL comments are not allowed".to_owned());
            }
            '/' if chars.peek() == Some(&'*') => {
                return Err("SQL comments are not allowed".to_owned());
            }
            c if c.is_whitespace() => {}
            _ => tokens.push(Token::Other),
        }
    }
    flush(&mut word, &mut tokens)?;
    if paren_depth != 0 {
        return Err("parentheses in the SQL statement are not balanced".to_owned());
    }

    // `replace` is only permitted as the scalar `replace(...)` function call;
    // any other use (such as `REPLACE INTO` after a `WITH` CTE) is refused.
    for (idx, tok) in tokens.iter().enumerate() {
        let is_replace = match tok {
            Token::Word(w) => w.eq_ignore_ascii_case("replace"),
            Token::QuotedIdent(w) => w.trim().eq_ignore_ascii_case("replace"),
            _ => false,
        };
        if is_replace
            && !(matches!(tok, Token::Word(_))
                && matches!(tokens.get(idx + 1), Some(Token::LParen)))
        {
            return Err(
                "`replace` is not allowed outside `replace(...)`: live queries are read-only"
                    .to_owned(),
            );
        }
    }

    match tokens.first() {
        Some(tok) if tok.is_word("select") => Ok(s.to_owned()),
        Some(tok) if tok.is_word("with") => {
            validate_with_select(&tokens, 0)?;
            Ok(s.to_owned())
        }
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
            "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 5) SELECT n FROM c",
            "WITH a AS MATERIALIZED (SELECT 1), b(x) AS NOT MATERIALIZED (VALUES (2)) SELECT * FROM a, b",
            "WITH p AS (SELECT replace(name, 'a', 'b') AS cleaned FROM processes) SELECT cleaned FROM p",
            "SELECT replace(path, 'C:', 'D:') AS p FROM processes",
            "SELECT replace(name, 'a', 'b') FROM processes",
            "SELECT REPLACE (name, 'a', 'b') FROM processes",
            "SELECT * FROM file WHERE path LIKE 'C:\\Users\\%\\Downloads\\%%'",
            "SELECT 'delete; drop table x -- /*' AS literal",
            "SELECT 'WITH cte AS (SELECT 1) REPLACE INTO t VALUES (1)' AS literal",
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
            ("REPLACE INTO t VALUES (1)", "into"),
            (
                "WITH cte AS (SELECT 1) REPLACE INTO processes VALUES (1)",
                "into",
            ),
            (
                "WITH cte AS (SELECT 1) \"REPLACE\" INTO processes VALUES (1)",
                "into",
            ),
            (
                "WITH a AS (SELECT 1), b AS (SELECT 2) REPLACE INTO t VALUES (1)",
                "into",
            ),
            (
                "WITH a AS (WITH b AS (SELECT 1) REPLACE INTO t VALUES (1)) SELECT * FROM a",
                "into",
            ),
            (
                "WITH cte AS (SELECT 1) REPLACE processes VALUES (1)",
                "replace",
            ),
            ("WITH cte AS (SELECT 1) VALUES (1)", "SELECT statement"),
            ("WITH cte AS (SELECT 1)", "SELECT statement"),
            ("WITH x AS (SELECT 1) DELETE FROM t", "delete"),
            ("SELECT * INTO new_table FROM processes", "into"),
            ("SELECT load_extension('/tmp/evil.so')", "load_extension"),
            ("SELECT replace FROM processes", "replace"),
            ("SELECT replace + (1) FROM processes", "replace"),
            ("SELECT * FROM \"replace\"", "replace"),
            ("SELECT (1", "balanced"),
            ("SELECT 1)", "balanced"),
            ("\"SELECT\" 1", "SELECT statement"),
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
