//! Compiled image, command-line and user matchers (#175).

use regex_automata::meta::Regex;

use super::model::{CmdlineMatch, ImageMatch, MAX_VALUE_CHARS, MAX_VALUES, UserMatch};
use super::normalize::LaunchCommandLine;
use crate::context::UserContext;
use crate::context::cmdline::{PowerShellEdition, canonicalize_powershell_param, normalize_dashes};
use crate::native::simulate::wildcard_match_ci;
use crate::ops::REGEX_SIZE_LIMIT;

/// What is known about a process image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageFacts {
    /// The full image path, drive-letter form.
    pub path: Option<String>,
    /// The image file name. Taken from `path` when absent.
    pub file_name: Option<String>,
    /// The original file name from the version resource.
    pub original_filename: Option<String>,
    /// SHA-256 of the image, lowercase hex.
    pub sha256: Option<String>,
    /// The publisher of a trusted signature.
    pub publisher: Option<String>,
    /// The product name from the version resource.
    pub product: Option<String>,
    /// Whether the image is in a location a standard user can write to.
    pub user_writable: Option<bool>,
}

impl ImageFacts {
    /// Facts with only a path (or a bare file name).
    #[must_use]
    pub fn from_path(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
            ..Self::default()
        }
    }

    /// The lower-case image file name, from `file_name` or `path`.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        let source = self.file_name.as_deref().or(self.path.as_deref())?;
        let name = source
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(source)
            .trim_matches('"');
        (!name.is_empty()).then(|| name.to_lowercase())
    }
}

impl From<&crate::context::ProcessAncestor> for ImageFacts {
    fn from(a: &crate::context::ProcessAncestor) -> Self {
        Self {
            path: a.path.clone(),
            file_name: a.file_name.clone(),
            sha256: a.sha256.clone(),
            publisher: a.publisher.clone(),
            ..Self::default()
        }
    }
}

/// Why a section could not be compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileError {
    /// The entry or library rule.
    pub entry: String,
    /// What is wrong.
    pub message: String,
}

impl core::fmt::Display for CompileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "entry `{}`: {}", self.entry, self.message)
    }
}

impl std::error::Error for CompileError {}

fn check_values(what: &str, values: &[String]) -> Result<(), String> {
    if values.len() > MAX_VALUES {
        return Err(format!("`{what}` has more than {MAX_VALUES} values"));
    }
    if let Some(v) = values.iter().find(|v| v.chars().count() > MAX_VALUE_CHARS) {
        return Err(format!(
            "a `{what}` value is longer than {MAX_VALUE_CHARS} characters: `{}…`",
            v.chars().take(32).collect::<String>()
        ));
    }
    if values.iter().any(|v| v.trim().is_empty()) {
        return Err(format!("`{what}` has an empty value"));
    }
    Ok(())
}

/// An [`ImageMatch`], checked and folded.
#[derive(Clone, Debug)]
pub(crate) struct CompiledImage {
    names: Vec<String>,
    paths: Vec<String>,
    original_filenames: Vec<String>,
    sha256: Vec<String>,
    publisher: Option<String>,
    product: Option<String>,
    user_writable: Option<bool>,
    except_names: Vec<String>,
}

impl CompiledImage {
    pub(crate) fn compile(m: &ImageMatch) -> Result<Self, String> {
        if m.is_empty() {
            return Err("the image match is empty".to_owned());
        }
        if m.product.is_some() && m.publisher.is_none() {
            return Err("`product` needs `publisher`".to_owned());
        }
        check_values("names", &m.names)?;
        check_values("paths", &m.paths)?;
        check_values("original_filenames", &m.original_filenames)?;
        check_values("sha256", &m.sha256)?;
        let mut sha256 = Vec::with_capacity(m.sha256.len());
        for h in &m.sha256 {
            let h = h.trim().to_ascii_lowercase();
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("`{h}` is not a SHA-256 digest"));
            }
            sha256.push(h);
        }
        let fold = |v: &[String]| v.iter().map(|s| s.trim().to_lowercase()).collect();
        Ok(Self {
            names: fold(&m.names),
            paths: m
                .paths
                .iter()
                .map(|p| p.trim().replace('/', "\\").to_lowercase())
                .collect(),
            original_filenames: fold(&m.original_filenames),
            sha256,
            publisher: m.publisher.clone(),
            product: m.product.clone(),
            user_writable: m.user_writable,
            except_names: Vec::new(),
        })
    }

    /// Adds names that never match, whatever else does.
    pub(crate) fn with_except(mut self, names: &[&str]) -> Self {
        self.except_names = names.iter().map(|n| n.to_lowercase()).collect();
        self
    }

    /// Whether `facts` matches. An unknown fact does not match.
    pub(crate) fn matches(&self, facts: &ImageFacts) -> bool {
        let name = facts.name();
        if let Some(n) = &name
            && self.except_names.iter().any(|e| e == n)
        {
            return false;
        }
        let any = |patterns: &[String], value: Option<&str>| {
            patterns.is_empty()
                || value.is_some_and(|v| patterns.iter().any(|p| wildcard_match_ci(p, v)))
        };
        // Folded as the compiled patterns are (Unicode lower case), so a
        // non-ASCII capital in a path still matches its pattern.
        let path = facts
            .path
            .as_deref()
            .map(|p| p.replace('/', "\\").to_lowercase());
        let original = facts.original_filename.as_deref().map(str::to_lowercase);
        any(&self.names, name.as_deref())
            && any(&self.paths, path.as_deref())
            && any(&self.original_filenames, original.as_deref())
            && (self.sha256.is_empty()
                || facts
                    .sha256
                    .as_deref()
                    .is_some_and(|h| self.sha256.iter().any(|s| s.eq_ignore_ascii_case(h))))
            && self.publisher.as_deref().is_none_or(|p| {
                facts
                    .publisher
                    .as_deref()
                    .is_some_and(|v| wildcard_match_ci(p, v))
            })
            && self.product.as_deref().is_none_or(|p| {
                facts
                    .product
                    .as_deref()
                    .is_some_and(|v| wildcard_match_ci(p, v))
            })
            && self
                .user_writable
                .is_none_or(|w| facts.user_writable == Some(w))
    }

    /// Whether this tests only image names: then a `cmd /c` segment, whose
    /// other facts are unknown, can be tested by name.
    pub(crate) fn names_only(&self) -> bool {
        !self.names.is_empty()
            && self.paths.is_empty()
            && self.original_filenames.is_empty()
            && self.sha256.is_empty()
            && self.publisher.is_none()
            && self.user_writable.is_none()
    }

    pub(crate) fn matches_name(&self, name: &str) -> bool {
        !self.except_names.iter().any(|e| e == name)
            && self.names.iter().any(|p| wildcard_match_ci(p, name))
    }
}

/// Compiles a regular expression with the policy engine's limits: a
/// linear-time engine, never a backtracker, and [`REGEX_SIZE_LIMIT`].
pub(crate) fn compile_bounded_regex(pattern: &str, case_sensitive: bool) -> Result<Regex, String> {
    Regex::builder()
        .syntax(regex_automata::util::syntax::Config::new().case_insensitive(!case_sensitive))
        .configure(
            Regex::config()
                .nfa_size_limit(Some(REGEX_SIZE_LIMIT))
                .hybrid_cache_capacity(REGEX_SIZE_LIMIT)
                .backtrack(false),
        )
        .build(pattern)
        .map_err(|e| {
            if e.size_limit().is_some() {
                format!("regex `{pattern}` is too large")
            } else {
                format!("regex `{pattern}`: {e}")
            }
        })
}

/// One `present` or `absent` switch pattern: `name` or `name:value`.
#[derive(Clone, Debug)]
struct SwitchPattern {
    name: String,
    value: Option<String>,
}

impl SwitchPattern {
    fn parse(s: &str) -> Self {
        let s = normalize_dashes(s.trim());
        let s = s
            .strip_prefix("--")
            .or_else(|| s.strip_prefix('-'))
            .or_else(|| s.strip_prefix('/'))
            .unwrap_or(&s);
        match s.split_once([':', '=']) {
            Some((n, v)) => Self {
                name: n.to_lowercase(),
                value: Some(v.to_owned()),
            },
            None => Self {
                name: s.to_lowercase(),
                value: None,
            },
        }
    }
}

/// A [`CmdlineMatch`], checked, with its regular expressions built.
#[derive(Clone, Debug)]
pub(crate) struct CompiledCmdline {
    contains: Vec<String>,
    not_contains: Vec<String>,
    regex: Vec<Regex>,
    args_in_order: Vec<String>,
    present: Vec<SwitchPattern>,
    absent: Vec<SwitchPattern>,
    runs_none_of: Vec<String>,
    case_sensitive: bool,
}

/// Folds a token for argument comparison: dashes normalised, and a
/// leading `/`, `-` or `--` before a letter written as `-`.
fn switch_fold(token: &str, case_sensitive: bool) -> String {
    let t = normalize_dashes(token);
    let rest = t
        .strip_prefix("--")
        .or_else(|| t.strip_prefix('-'))
        .or_else(|| t.strip_prefix('/'));
    let out = match rest {
        Some(r)
            if r.chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '?') =>
        {
            format!("-{r}")
        }
        _ => t,
    };
    if case_sensitive {
        out
    } else {
        out.to_lowercase()
    }
}

/// A switch read loosely from any token: `(name, inline value)`. The name
/// is lower case; the value keeps its case.
fn loose_switch(token: &str) -> Option<(String, Option<String>)> {
    let t = switch_fold(token, true);
    let rest = t.strip_prefix('-')?;
    if rest.is_empty() {
        return None;
    }
    Some(match rest.split_once([':', '=']) {
        Some((n, v)) => (n.to_lowercase(), Some(v.to_owned())),
        None => (rest.to_lowercase(), None),
    })
}

impl CompiledCmdline {
    pub(crate) fn compile(m: &CmdlineMatch) -> Result<Self, String> {
        if m.is_empty() {
            return Err("the command-line match is empty".to_owned());
        }
        for (what, v) in [
            ("contains", &m.contains),
            ("not_contains", &m.not_contains),
            ("regex", &m.regex),
            ("args_in_order", &m.args_in_order),
            ("present", &m.present),
            ("absent", &m.absent),
            ("runs_none_of", &m.runs_none_of),
        ] {
            check_values(what, v)?;
        }
        let cs = m.case_sensitive;
        let fold = |s: &String| {
            let s = normalize_dashes(s);
            if cs { s } else { s.to_lowercase() }
        };
        Ok(Self {
            contains: m.contains.iter().map(fold).collect(),
            not_contains: m.not_contains.iter().map(fold).collect(),
            regex: m
                .regex
                .iter()
                .map(|p| compile_bounded_regex(p, cs))
                .collect::<Result<_, _>>()?,
            args_in_order: m.args_in_order.iter().map(|a| switch_fold(a, cs)).collect(),
            present: m.present.iter().map(|p| SwitchPattern::parse(p)).collect(),
            absent: m.absent.iter().map(|p| SwitchPattern::parse(p)).collect(),
            runs_none_of: m
                .runs_none_of
                .iter()
                .map(|n| n.trim().to_lowercase())
                .collect(),
            case_sensitive: cs,
        })
    }

    /// Whether `line` satisfies every part that is set.
    pub(crate) fn matches(&self, line: &LaunchCommandLine) -> bool {
        let haystack = if self.case_sensitive {
            line.canonical().to_owned()
        } else {
            line.canonical_folded().to_owned()
        };
        let decoded = line.base().decoded_text.as_deref().map(|d| {
            if self.case_sensitive {
                d.to_owned()
            } else {
                d.to_lowercase()
            }
        });
        let occurs = |needle: &str| {
            haystack.contains(needle) || decoded.as_deref().is_some_and(|d| d.contains(needle))
        };
        if !self.contains.is_empty() && !self.contains.iter().any(|c| occurs(c)) {
            return false;
        }
        if self.not_contains.iter().any(|c| occurs(c)) {
            return false;
        }
        if !self.regex.is_empty() && !self.regex.iter().any(|r| r.is_match(line.canonical())) {
            return false;
        }
        if !self.args_in_order.is_empty() && !self.args_in_order_match(line) {
            return false;
        }
        let cs = self.case_sensitive;
        if !self.present.is_empty() && !self.present.iter().any(|p| switch_present(line, p, cs)) {
            return false;
        }
        if self.absent.iter().any(|p| switch_present(line, p, cs)) {
            return false;
        }
        if !self.runs_none_of.is_empty() {
            // Commands past the segment or nesting cap are unseen: they may
            // be any of these images, so the test fails closed.
            if line.segments_truncated() {
                return false;
            }
            if line.launches().iter().skip(1).any(|seg| {
                self.runs_none_of
                    .iter()
                    .any(|n| wildcard_match_ci(n, seg.image_name()))
            }) {
                return false;
            }
        }
        true
    }

    fn args_in_order_match(&self, line: &LaunchCommandLine) -> bool {
        let mut tokens = line
            .tokens()
            .iter()
            .map(|t| switch_fold(t, self.case_sensitive));
        self.args_in_order.iter().all(|pattern| {
            tokens.any(|t| {
                if self.case_sensitive {
                    wildcard_case_sensitive(pattern, &t)
                } else {
                    wildcard_match_ci(pattern, &t)
                }
            })
        })
    }
}

/// A wildcard match (`*`, `?`) that compares characters exactly.
fn wildcard_case_sensitive(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Whether a switch pattern is present, with a value pattern checked
/// against the inline value or, failing that, the next argument. Switch
/// names always compare case-insensitively; values honour `case_sensitive`.
fn switch_present(line: &LaunchCommandLine, p: &SwitchPattern, case_sensitive: bool) -> bool {
    let edition = PowerShellEdition::from_image(line.image_name());
    let wanted = match edition {
        Some(ed) => canonicalize_powershell_param(&format!("-{}", p.name), ed)
            .map_or_else(|| p.name.clone(), str::to_ascii_lowercase),
        None => p.name.clone(),
    };
    let tokens = line.tokens();
    tokens.iter().enumerate().any(|(i, t)| {
        let Some((name, inline)) = loose_switch(t) else {
            return false;
        };
        if !wildcard_match_ci(&wanted, &name) {
            return false;
        }
        match &p.value {
            None => true,
            Some(vp) => {
                let value = inline
                    .filter(|v| !v.is_empty())
                    .or_else(|| tokens.get(i + 1).cloned());
                value.is_some_and(|v| {
                    if case_sensitive {
                        wildcard_case_sensitive(vp, &v)
                    } else {
                        wildcard_match_ci(vp, &v)
                    }
                })
            }
        }
    })
}

/// A [`UserMatch`]. Unknown facts do not match.
pub(crate) fn user_matches(m: &UserMatch, user: &UserContext) -> bool {
    let sid_ok = m.sids.is_empty()
        || user
            .sid
            .as_deref()
            .is_some_and(|s| m.sids.iter().any(|w| w.eq_ignore_ascii_case(s)));
    let group_ok = m.groups.is_empty()
        || user.groups.as_ref().is_some_and(|gs| {
            gs.iter()
                .any(|g| m.groups.iter().any(|w| w.eq_ignore_ascii_case(g)))
        });
    sid_ok
        && group_ok
        && m.admin.is_none_or(|a| user.is_admin == Some(a))
        && m.elevated.is_none_or(|e| user.is_elevated == Some(e))
}
