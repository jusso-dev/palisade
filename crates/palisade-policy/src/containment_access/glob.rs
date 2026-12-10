//! The wildcard matcher shared by file path and registry key patterns (#174).
//!
//! A pattern is matched against a whole resource name, both already folded
//! with [`palisade_core::upcase::fold`] so the comparison has NTFS and
//! registry case semantics. The separator is `\`.
//!
//! | Token | Matches |
//! |---|---|
//! | `?` | One character other than `\`. |
//! | `*` | Any run of characters, none of them `\` (part of one component). |
//! | `**\` | Zero or more whole components: any run that is empty or ends in `\`. |
//! | `**` (elsewhere) | Any run of characters, `\` included. |
//!
//! Matching is a dynamic programme over (pattern token, text position), so
//! its cost is bounded by `tokens × characters` and no pattern can make it
//! backtrack exponentially.

use std::fmt;

/// One token of a compiled pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    /// A literal character (already folded).
    Lit(char),
    /// `?`.
    One,
    /// `*`.
    Star,
    /// `**` followed by `\`: zero or more whole components.
    DirStar,
    /// `**` anywhere else: anything.
    Any,
}

/// A compiled wildcard pattern.
#[derive(Clone, PartialEq, Eq)]
pub struct Glob {
    tokens: Vec<Token>,
    /// The number of literal characters: how specific the pattern is.
    literal_len: usize,
    /// The folded source text, for diagnostics.
    source: String,
}

impl fmt::Debug for Glob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Glob").field(&self.source).finish()
    }
}

impl Glob {
    /// Compiles `folded`, a pattern already normalised and case-folded.
    #[must_use]
    pub fn new(folded: &str) -> Self {
        let chars: Vec<char> = folded.chars().collect();
        let mut tokens = Vec::with_capacity(chars.len());
        let mut i = 0;
        while let Some(&c) = chars.get(i) {
            match c {
                '*' if chars.get(i + 1) == Some(&'*') => {
                    // Collapse a run of more than two stars into one `**`.
                    let mut j = i + 2;
                    while chars.get(j) == Some(&'*') {
                        j += 1;
                    }
                    if chars.get(j) == Some(&'\\') {
                        tokens.push(Token::DirStar);
                        j += 1;
                    } else {
                        tokens.push(Token::Any);
                    }
                    i = j;
                    continue;
                }
                '*' => tokens.push(Token::Star),
                '?' => tokens.push(Token::One),
                c => tokens.push(Token::Lit(c)),
            }
            i += 1;
        }
        let literal_len = tokens.iter().filter(|t| matches!(t, Token::Lit(_))).count();
        Self {
            tokens,
            literal_len,
            source: folded.to_owned(),
        }
    }

    /// The pattern's folded text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// How many literal characters the pattern has. A longer literal part
    /// is a more specific pattern.
    #[must_use]
    pub const fn specificity(&self) -> usize {
        self.literal_len
    }

    /// Whether the pattern has any wildcard.
    #[must_use]
    pub fn has_wildcard(&self) -> bool {
        self.tokens.iter().any(|t| !matches!(t, Token::Lit(_)))
    }

    /// Whether the pattern matches the whole of `folded`.
    #[must_use]
    pub fn matches(&self, folded: &str) -> bool {
        let text: Vec<char> = folded.chars().collect();
        self.matches_chars(&text)
    }

    /// [`matches`](Self::matches) on pre-split characters.
    #[must_use]
    pub fn matches_chars(&self, text: &[char]) -> bool {
        let m = text.len();
        // `next[j]`: tokens after the current one match `text[j..]`.
        let mut next = vec![false; m + 1];
        if let Some(last) = next.last_mut() {
            *last = true;
        }
        let mut cur = vec![false; m + 1];
        for token in self.tokens.iter().rev() {
            match *token {
                Token::Lit(c) => {
                    for j in 0..=m {
                        cur[j] = text.get(j) == Some(&c) && next[j + 1];
                    }
                }
                Token::One => {
                    for j in 0..=m {
                        cur[j] = text.get(j).is_some_and(|&t| t != '\\') && next[j + 1];
                    }
                }
                Token::Star => {
                    cur[m] = next[m];
                    for j in (0..m).rev() {
                        cur[j] = next[j] || (text[j] != '\\' && cur[j + 1]);
                    }
                }
                Token::Any => {
                    cur[m] = next[m];
                    for j in (0..m).rev() {
                        cur[j] = next[j] || cur[j + 1];
                    }
                }
                Token::DirStar => {
                    // reach: some k >= j with text[k] == '\' and next[k + 1].
                    let mut reach = false;
                    cur[m] = next[m];
                    for j in (0..m).rev() {
                        reach = reach || (text[j] == '\\' && next[j + 1]);
                        cur[j] = next[j] || reach;
                    }
                }
            }
            std::mem::swap(&mut cur, &mut next);
        }
        next[0]
    }
}

/// Folds `s` as NTFS and the registry compare names.
#[must_use]
pub fn fold(s: &str) -> String {
    palisade_core::upcase::fold(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, t: &str) -> bool {
        Glob::new(&fold(p)).matches(&fold(t))
    }

    #[test]
    fn literal_and_case() {
        assert!(m(r"C:\Users\a", r"c:\users\A"));
        assert!(!m(r"C:\Users\a", r"C:\Users\ab"));
    }

    #[test]
    fn star_stays_in_component() {
        assert!(m(r"C:\Users\*\Documents", r"C:\Users\bob\Documents"));
        assert!(!m(r"C:\Users\*\Documents", r"C:\Users\a\b\Documents"));
        assert!(m(r"*.docx", "report.docx"));
        assert!(!m(r"*.docx", r"dir\report.docx"));
    }

    #[test]
    fn question_mark() {
        assert!(m("a?c", "abc"));
        assert!(!m("a?c", r"a\c"));
        assert!(!m("a?c", "ac"));
    }

    #[test]
    fn dir_star_matches_zero_or_more_components() {
        assert!(m(r"C:\a\**\b", r"C:\a\b"));
        assert!(m(r"C:\a\**\b", r"C:\a\x\y\b"));
        assert!(!m(r"C:\a\**\b", r"C:\a\xb"));
        assert!(m(r"**\cmd.exe", r"C:\Windows\System32\cmd.exe"));
    }

    #[test]
    fn trailing_any() {
        assert!(m(r"C:\a\**", r"C:\a\b\c"));
        assert!(m(r"C:\a**", r"C:\ab"));
        assert!(!m(r"C:\a\**", r"C:\b"));
    }

    #[test]
    fn specificity_counts_literals() {
        assert!(Glob::new(r"C:\A\B\**").specificity() > Glob::new(r"C:\A\**").specificity());
        assert!(!Glob::new("ABC").has_wildcard());
        assert!(Glob::new("A*").has_wildcard());
    }

    #[test]
    fn many_stars_do_not_explode() {
        let p = "*".repeat(5) + &"A*".repeat(40) + "C";
        let t = "A".repeat(2000) + "B";
        assert!(!m(&p, &t));
    }
}
