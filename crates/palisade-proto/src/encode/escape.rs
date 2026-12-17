//! Escaping and sanitisation for outbound syslog (#198).
//!
//! Every value that reaches the wire passes through one of these functions.
//! None of them can emit CR, LF, NUL or any other control character, nor the
//! Unicode line and paragraph separators, so an attacker-controlled value
//! (a file name, a command line, a user name) cannot start a new syslog
//! record or forge header fields. Each function is pure and total.

/// Whether `c` could end or split a record on some receiver: any Unicode
/// control character (C0, DEL, C1, which includes NEL) or the Unicode line
/// and paragraph separators.
#[must_use]
pub fn is_breaking(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Replaces every [`is_breaking`] character with a space.
#[must_use]
pub fn clean_text(s: &str) -> String {
    s.chars()
        .map(|c| if is_breaking(c) { ' ' } else { c })
        .collect()
}

/// A syslog header token (RFC 5424 `PRINTUSASCII`, `%d33-126`): every other
/// character becomes `_`, the result is cut to `max` characters, and an
/// empty token is the nil value `-`.
#[must_use]
pub fn header_token(s: &str, max: usize) -> String {
    let out: String = s
        .chars()
        .take(max)
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .collect();
    if out.is_empty() { "-".to_owned() } else { out }
}

/// An RFC 3164 host name: ASCII letters, digits, `.`, `-` and `_` only.
#[must_use]
pub fn rfc3164_host(s: &str) -> String {
    let out: String = s
        .chars()
        .take(255)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() { "-".to_owned() } else { out }
}

/// An RFC 3164 tag: ASCII letters, digits, `.`, `-` and `_`, at most 32
/// characters. Other characters are dropped; an empty tag becomes
/// `palisade`.
#[must_use]
pub fn rfc3164_tag(s: &str) -> String {
    let out: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(32)
        .collect();
    if out.is_empty() {
        super::DEFAULT_APP_NAME.to_owned()
    } else {
        out
    }
}

/// An RFC 5424 `PARAM-VALUE` (section 6.3.3): `"`, `\` and `]` are escaped
/// with a backslash, and breaking characters become spaces.
#[must_use]
pub fn sd_param_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' | '\\' | ']' => {
                out.push('\\');
                out.push(c);
            }
            c if is_breaking(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A CEF header field: `\` and `|` are escaped with a backslash. Newlines
/// are not allowed in the header, so breaking characters become spaces.
#[must_use]
pub fn cef_header(s: &str) -> String {
    cef_header_bounded(s, usize::MAX, None)
}

/// Like [`cef_header`], taking at most `max_chars` input characters and
/// stopping before the escaped output would exceed `max_bytes` (when set),
/// so truncation never splits a multi-byte character or a `\` escape.
#[must_use]
pub fn cef_header_bounded(s: &str, max_chars: usize, max_bytes: Option<usize>) -> String {
    let cap = max_bytes.map_or(s.len(), |limit| s.len().min(limit));
    let mut out = String::with_capacity(cap);
    for c in s.chars().take(max_chars) {
        let needed = match c {
            '\\' | '|' => 2,
            c if is_breaking(c) => 1,
            c => c.len_utf8(),
        };
        if max_bytes.is_some_and(|limit| out.len() + needed > limit) {
            break;
        }
        match c {
            '\\' | '|' => {
                out.push('\\');
                out.push(c);
            }
            c if is_breaking(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A CEF extension value: `\` and `=` are escaped with a backslash, CR and
/// LF are written as `\r` and `\n`, and other breaking characters become
/// spaces. `|` needs no escaping in the extension.
#[must_use]
pub fn cef_ext_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if is_breaking(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A LEEF attribute value. LEEF defines no escaping, so breaking characters
/// and the attribute delimiter become spaces.
#[must_use]
pub fn leef_value(s: &str, delimiter: char) -> String {
    s.chars()
        .map(|c| {
            if is_breaking(c) || c == delimiter {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// A `key=value` value: written bare when it is non-empty and holds no
/// space, `"`, `=` or `\`; otherwise quoted, with `"` and `\` escaped.
/// Breaking characters become spaces.
#[must_use]
pub fn kv_value(s: &str) -> String {
    let clean = clean_text(s);
    let bare = !clean.is_empty()
        && !clean
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '=' | '\\'));
    if bare {
        return clean;
    }
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('"');
    for c in clean.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Escapes, inside already-serialised JSON, the characters `serde_json`
/// writes raw but that some receivers treat as line breaks: DEL, the C1
/// controls (including NEL) and U+2028/U+2029. The result is still valid
/// JSON with the same value.
#[must_use]
pub fn json_safe(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if is_breaking(c) {
            // C0 controls are already escaped by serde_json; this catches the rest.
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// The longest prefix of `s` that is at most `max` bytes and ends on a
/// character boundary.
#[must_use]
pub fn cut_to_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn clean_text_removes_every_line_break() {
        let s = "a\r\nb\u{0}c\u{7f}d\u{85}e\u{2028}f\u{2029}g\th";
        assert_eq!(clean_text(s), "a  b c d e f g h");
    }

    #[test]
    fn header_token_is_printusascii_and_bounded() {
        assert_eq!(header_token("host name\n", 255), "host_name_");
        assert_eq!(header_token("", 48), "-");
        assert_eq!(header_token("abcdef", 3), "abc");
        assert_eq!(header_token("hôte", 10), "h_te");
    }

    #[test]
    fn rfc3164_fields_cannot_carry_a_colon_or_space() {
        assert_eq!(rfc3164_host("ws 01:x"), "ws_01_x");
        assert_eq!(rfc3164_tag("pal isade:[1]"), "palisade1");
        assert_eq!(rfc3164_tag(":::"), "palisade");
        assert_eq!(rfc3164_tag(&"a".repeat(40)).len(), 32);
    }

    #[test]
    fn sd_param_escapes_quote_backslash_and_bracket() {
        assert_eq!(sd_param_value(r#"a"b\c]d"#), r#"a\"b\\c\]d"#);
        assert_eq!(sd_param_value("x\ny"), "x y");
    }

    #[test]
    fn cef_header_escapes_pipe_and_backslash() {
        assert_eq!(cef_header(r"a|b\c"), r"a\|b\\c");
        assert_eq!(cef_header("line\nbreak"), "line break");
        assert_eq!(cef_header("k=v"), "k=v");
    }

    #[test]
    fn cef_header_bounded_never_splits_escapes_or_utf8() {
        assert_eq!(cef_header_bounded(r"\\\", 10, Some(3)), r"\\");
        assert_eq!(cef_header_bounded(r"||", 10, Some(3)), r"\|");
        assert_eq!(cef_header_bounded("héllo", 10, Some(2)), "h");
        assert_eq!(cef_header_bounded("héllo", 10, Some(3)), "hé");
        assert_eq!(cef_header_bounded(r"\\", 10, Some(0)), "");
    }

    #[test]
    fn cef_extension_escapes_equals_backslash_and_newlines() {
        assert_eq!(cef_ext_value(r"a=b\c"), r"a\=b\\c");
        assert_eq!(cef_ext_value("x\r\ny|z"), r"x\r\ny|z");
        assert_eq!(cef_ext_value("t\tu\u{85}"), "t u ");
    }

    #[test]
    fn leef_values_lose_the_delimiter() {
        assert_eq!(leef_value("a\tb^c", '\t'), "a b^c");
        assert_eq!(leef_value("a\tb^c", '^'), "a b c");
    }

    #[test]
    fn kv_values_are_quoted_when_needed() {
        assert_eq!(kv_value("plain"), "plain");
        assert_eq!(kv_value("two words"), "\"two words\"");
        assert_eq!(kv_value(r#"say "hi"\"#), r#""say \"hi\"\\""#);
        assert_eq!(kv_value(""), "\"\"");
        assert_eq!(kv_value("a=b"), "\"a=b\"");
        assert_eq!(kv_value("x\ny"), "\"x y\"");
    }

    #[test]
    fn json_safe_escapes_c1_and_separators() {
        let raw = "{\"a\":\"x\u{85}y\u{2028}z\u{7f}\"}";
        let safe = json_safe(raw);
        assert_eq!(safe, "{\"a\":\"x\\u0085y\\u2028z\\u007f\"}");
        let v: serde_json::Value = serde_json::from_str(&safe).unwrap();
        assert_eq!(v["a"], "x\u{85}y\u{2028}z\u{7f}");
    }

    #[test]
    fn cut_to_bytes_keeps_char_boundaries() {
        assert_eq!(cut_to_bytes("héllo", 2), "h");
        assert_eq!(cut_to_bytes("héllo", 3), "hé");
        assert_eq!(cut_to_bytes("abc", 10), "abc");
    }
}
