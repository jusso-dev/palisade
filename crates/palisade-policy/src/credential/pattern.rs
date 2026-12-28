//! Credential-store path patterns and path normalisation (#181).
//!
//! A pattern is a Windows path whose first segment may be a variable
//! (`%LOCALAPPDATA%`, `%SYSTEMROOT%`, ...). Within a segment, `*` matches any
//! run of characters, `?` one character and `{name}` a non-empty run that is
//! *captured*: the same name must match the same text (case-insensitively)
//! everywhere it appears, including in the owner patterns checked after a
//! target matched. A whole segment of `**` matches zero or more segments.
//!
//! Per-user variables expand to `<users root>\{user}\...`, so a per-user
//! store only accepts an owner installed in the *same* profile.
//!
//! Paths are untrusted. [`normalise`] maps volume shadow copy device paths
//! onto the system drive (and says so), strips `\\?\` prefixes and alternate
//! data stream suffixes, resolves `.` and `..`, and folds case with the
//! NTFS upcase rules, so spelling a path differently does not escape a rule.
//! Matching is bounded by a step budget; a path that exhausts it is treated
//! as matching, so the rule fails closed.

#![forbid(unsafe_code)]

use std::fmt;

use palisade_core::upcase::fold;
use serde::{Deserialize, Serialize};

/// Most matching steps for one pattern against one path before the matcher
/// gives up and reports a match (fail closed).
pub const MATCH_STEP_BUDGET: usize = 100_000;

/// Where the OS folders are on the host. Defaults to a standard install.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathEnv {
    /// The system drive, for example `C:`.
    pub system_drive: String,
    /// The OS directory, for example `C:\Windows`.
    pub system_root: String,
    /// The 64-bit program files directory.
    pub program_files: String,
    /// The 32-bit program files directory.
    pub program_files_x86: String,
    /// The machine-wide application data directory.
    pub program_data: String,
    /// The directory that holds user profiles.
    pub users_root: String,
}

impl Default for PathEnv {
    fn default() -> Self {
        Self {
            system_drive: "C:".to_owned(),
            system_root: r"C:\Windows".to_owned(),
            program_files: r"C:\Program Files".to_owned(),
            program_files_x86: r"C:\Program Files (x86)".to_owned(),
            program_data: r"C:\ProgramData".to_owned(),
            users_root: r"C:\Users".to_owned(),
        }
    }
}

impl PathEnv {
    fn expand(&self, var: &str) -> Option<String> {
        let profile = format!(r"{}\{{user}}", self.users_root);
        Some(match fold(var).as_str() {
            "SYSTEMDRIVE" => self.system_drive.clone(),
            "SYSTEMROOT" | "WINDIR" => self.system_root.clone(),
            "PROGRAMFILES" => self.program_files.clone(),
            "PROGRAMFILES(X86)" => self.program_files_x86.clone(),
            "PROGRAMDATA" => self.program_data.clone(),
            "USERPROFILE" => profile,
            "APPDATA" => format!(r"{profile}\AppData\Roaming"),
            "LOCALAPPDATA" => format!(r"{profile}\AppData\Local"),
            _ => return None,
        })
    }
}

/// A path after [`normalise`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalisedPath {
    /// The case-folded path, `\` separated, with no trailing separator.
    pub folded: String,
    /// The original path named a volume shadow copy.
    pub via_shadow_copy: bool,
}

const SHADOW_DEVICE: &str = r"GLOBALROOT\DEVICE\HARDDISKVOLUMESHADOWCOPY";
const SHADOW_DEVICE_KERNEL: &str = r"\DEVICE\HARDDISKVOLUMESHADOWCOPY";

/// Most normalisation passes. Each pass removes at least one prefix,
/// segment or stream, so real paths settle in one or two.
const MAX_NORMALISE_PASSES: usize = 8;

/// Normalises an untrusted path for matching (see the module docs). The
/// result is a fixed point: normalising it again changes nothing.
#[must_use]
pub fn normalise(path: &str, env: &PathEnv) -> NormalisedPath {
    let mut out = normalise_once(path, env);
    for _ in 1..MAX_NORMALISE_PASSES {
        let next = normalise_once(&out.folded, env);
        if next.folded == out.folded {
            break;
        }
        out = NormalisedPath {
            folded: next.folded,
            via_shadow_copy: out.via_shadow_copy || next.via_shadow_copy,
        };
    }
    out
}

fn collapse_separators(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw
        .chars()
        .map(|c| if c == '/' { '\\' } else { c })
        .peekable();
    let mut leading = 0usize;
    while chars.peek() == Some(&'\\') {
        chars.next();
        leading += 1;
    }
    out.push_str(match leading {
        0 => "",
        1 => "\\",
        _ => "\\\\",
    });
    let mut previous_was_separator = leading > 0;
    for c in chars {
        let is_separator = c == '\\';
        if !(is_separator && previous_was_separator) {
            out.push(c);
        }
        previous_was_separator = is_separator;
    }
    out
}

fn strip_index_type(mut seg: &str) -> &str {
    loop {
        if let Some(s) = seg.strip_suffix("::$INDEX_ALLOCATION") {
            seg = s;
        } else if let Some(s) = seg.strip_suffix(":$I30:$INDEX_ALLOCATION") {
            seg = s;
        } else {
            return seg;
        }
    }
}

fn normalise_once(path: &str, env: &PathEnv) -> NormalisedPath {
    let mut text = fold(&collapse_separators(path));
    let mut via_shadow_copy = false;
    let mut in_nt_prefix = false;
    let mut shadow_rewrites = 0u8;
    // Strip device and NT object-manager prefixes until none is left, so a
    // nested prefix cannot survive one pass and change the result of the next.
    loop {
        if let Some(rest) = [
            r"\\?\",
            r"\??\",
            r"\\.\",
            r"\GLOBAL??\",
            r"\DOSDEVICES\",
            r"GLOBALROOT\??\",
            r"GLOBALROOT\GLOBAL??\",
            r"GLOBALROOT\DOSDEVICES\",
        ]
        .iter()
        .find_map(|p| text.strip_prefix(p))
        {
            text = rest.to_owned();
            in_nt_prefix = true;
            continue;
        }
        if in_nt_prefix {
            if let Some(rest) = [r"??\", r"GLOBAL??\", r"DOSDEVICES\", r"GLOBAL\"]
                .iter()
                .find_map(|p| text.strip_prefix(p))
            {
                text = rest.to_owned();
                continue;
            }
            if let Some(rest) = text.strip_prefix(r"UNC\") {
                text = format!(r"\\{rest}");
                in_nt_prefix = false;
                continue;
            }
        }
        let shadow_rest = text
            .strip_prefix(SHADOW_DEVICE)
            .or_else(|| text.strip_prefix(SHADOW_DEVICE_KERNEL));
        if let Some(rest) = shadow_rest
            && shadow_rewrites < 4
        {
            let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            via_shadow_copy = true;
            shadow_rewrites += 1;
            in_nt_prefix = false;
            text = format!("{}{}", fold(&env.system_drive), rest);
            continue;
        }
        break;
    }
    let unc = text.starts_with(r"\\");
    let min_root = if unc { 2 } else { 1 };
    let mut segments: Vec<&str> = Vec::new();
    for raw_seg in text.split('\\') {
        let seg = strip_index_type(raw_seg);
        match seg {
            "" | "." => {}
            ".." => {
                // Never climb above the drive or share root.
                if segments.len() > min_root {
                    segments.pop();
                }
            }
            s => {
                // The OS ignores trailing dots and spaces in a name.
                let t = s.trim_end_matches(['.', ' ']);
                if !t.is_empty() {
                    segments.push(t);
                }
            }
        }
    }
    // An alternate data stream on the last segment names the same file. The
    // root segment(s) (`C:` or `\\server\share`) are left alone.
    while segments.len() > min_root
        && let Some(last) = segments.last_mut()
        && let Some((name, _stream)) = last.split_once(':')
    {
        let name = name.trim_end_matches(['.', ' ']);
        if name.is_empty() {
            segments.pop();
        } else {
            *last = name;
            break;
        }
    }
    let mut folded = segments.join("\\");
    if unc {
        folded.insert_str(0, r"\\");
    }
    NormalisedPath {
        folded,
        via_shadow_copy,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Lit(char),
    Star,
    One,
    Cap(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Seg {
    Deep,
    Toks(Vec<Tok>),
}

/// Why a pattern did not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatternError {
    /// The pattern is empty.
    Empty,
    /// `%NAME%` is not a known variable, or is not at the start.
    UnknownVariable(String),
    /// A `{` has no matching `}`, or the name is not `[a-z_]+`.
    BadCapture(String),
    /// `**` must be a whole segment.
    BadDeepWildcard,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the pattern is empty"),
            Self::UnknownVariable(v) => write!(f, "`{v}` is not a known path variable"),
            Self::BadCapture(c) => write!(f, "`{c}` is not a valid capture"),
            Self::BadDeepWildcard => f.write_str("`**` must be a whole path segment"),
        }
    }
}

impl std::error::Error for PatternError {}

/// Captured values, by name.
pub type Captures = Vec<(String, String)>;

/// A compiled path pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathPattern {
    source: String,
    segs: Vec<Seg>,
}

impl PathPattern {
    /// Compiles `pattern`, expanding a leading variable with `env`.
    pub fn compile(pattern: &str, env: &PathEnv) -> Result<Self, PatternError> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Err(PatternError::Empty);
        }
        let mut text = trimmed.replace('/', "\\");
        if let Some(rest) = text.strip_prefix('%') {
            let Some((var, tail)) = rest.split_once('%') else {
                return Err(PatternError::UnknownVariable(text.clone()));
            };
            let expanded = env
                .expand(var)
                .ok_or_else(|| PatternError::UnknownVariable(format!("%{var}%")))?;
            text = format!("{expanded}{tail}");
        }
        if text.contains('%') {
            return Err(PatternError::UnknownVariable(text));
        }
        let mut segs = Vec::new();
        for raw in text.split('\\').filter(|s| !s.is_empty()) {
            if raw == "**" {
                segs.push(Seg::Deep);
                continue;
            }
            if raw.contains("**") {
                return Err(PatternError::BadDeepWildcard);
            }
            segs.push(Seg::Toks(tokenise(raw)?));
        }
        if segs.is_empty() {
            return Err(PatternError::Empty);
        }
        Ok(Self {
            source: pattern.to_owned(),
            segs,
        })
    }

    /// The pattern as written.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Matches a normalised path. `bound` holds captures that must agree.
    /// Returns every capture (the bound ones included) on a match.
    #[must_use]
    pub fn matches(&self, path: &NormalisedPath, bound: &Captures) -> Option<Captures> {
        let parts: Vec<&str> = path.folded.split('\\').filter(|s| !s.is_empty()).collect();
        let mut budget = MATCH_STEP_BUDGET;
        let mut caps = bound.clone();
        if match_segs(&self.segs, &parts, &mut caps, &mut budget) || budget == 0 {
            Some(caps)
        } else {
            None
        }
    }
}

fn tokenise(raw: &str) -> Result<Vec<Tok>, PatternError> {
    let mut toks = Vec::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' => toks.push(Tok::Star),
            '?' => toks.push(Tok::One),
            '{' => {
                let mut name = String::new();
                let mut closed = false;
                for n in chars.by_ref() {
                    if n == '}' {
                        closed = true;
                        break;
                    }
                    name.push(n);
                }
                if !closed
                    || name.is_empty()
                    || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                {
                    return Err(PatternError::BadCapture(raw.to_owned()));
                }
                toks.push(Tok::Cap(name));
            }
            '}' => return Err(PatternError::BadCapture(raw.to_owned())),
            other => toks.extend(fold(&other.to_string()).chars().map(Tok::Lit)),
        }
    }
    Ok(toks)
}

fn match_segs(segs: &[Seg], parts: &[&str], caps: &mut Captures, budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some((first, rest)) = segs.split_first() else {
        return parts.is_empty();
    };
    match first {
        Seg::Deep => {
            for skip in 0..=parts.len() {
                let saved = caps.clone();
                if match_segs(rest, parts.get(skip..).unwrap_or_default(), caps, budget) {
                    return true;
                }
                *caps = saved;
                if *budget == 0 {
                    return false;
                }
            }
            false
        }
        Seg::Toks(toks) => {
            let Some((part, tail)) = parts.split_first() else {
                return false;
            };
            let chars: Vec<char> = part.chars().collect();
            let saved = caps.clone();
            if match_toks(toks, &chars, caps, budget) && match_segs(rest, tail, caps, budget) {
                return true;
            }
            *caps = saved;
            false
        }
    }
}

fn match_toks(toks: &[Tok], text: &[char], caps: &mut Captures, budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some((first, rest)) = toks.split_first() else {
        return text.is_empty();
    };
    match first {
        Tok::Lit(c) => text
            .split_first()
            .is_some_and(|(t, tail)| t == c && match_toks(rest, tail, caps, budget)),
        Tok::One => text
            .split_first()
            .is_some_and(|(_, tail)| match_toks(rest, tail, caps, budget)),
        Tok::Star => (0..=text.len()).any(|i| {
            let saved = caps.clone();
            let ok = match_toks(rest, text.get(i..).unwrap_or_default(), caps, budget);
            if !ok {
                *caps = saved;
            }
            ok
        }),
        Tok::Cap(name) => {
            if let Some(value) = caps.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()) {
                let want: Vec<char> = value.chars().collect();
                return text.starts_with(&want)
                    && match_toks(
                        rest,
                        text.get(want.len()..).unwrap_or_default(),
                        caps,
                        budget,
                    );
            }
            (1..=text.len()).any(|i| {
                let saved = caps.clone();
                caps.push((
                    name.clone(),
                    text.get(..i).unwrap_or_default().iter().collect(),
                ));
                let ok = match_toks(rest, text.get(i..).unwrap_or_default(), caps, budget);
                if !ok {
                    *caps = saved;
                }
                ok
            })
        }
    }
}
