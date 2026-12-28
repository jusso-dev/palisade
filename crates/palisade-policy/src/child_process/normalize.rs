//! Command-line normalisation for child-process rules (#175).
//!
//! Builds on [`crate::context::cmdline`] (#329, #99) rather than parsing
//! again: the arguments come from [`cmdline::normalize_cmdline`], which
//! splits as `CommandLineToArgvW` does (or as `cmd.exe` does, with its caret
//! escapes, for `cmd`), and canonicalises PowerShell host parameters. On top
//! of that this module:
//!
//! - folds Unicode dashes to `-` in every argument;
//! - rewrites switch prefixes for binaries that accept `/` and `-` alike
//!   ([`SWITCH_BINARIES`]): `/urlcache`, `-urlcache` and `–urlcache` all
//!   become `-urlcache`, and `/i:http://x` becomes `-i:http://x`;
//! - rewrites PowerShell host parameters to their full name, so `-e`,
//!   `-enc` and `/EncodedCommand` all become `-encodedcommand`;
//! - builds a lower-case canonical text, the image stem followed by the
//!   arguments, for `contains` and regex matching;
//! - splits the command a `cmd /c`, `/k` or `/r` runs into its `&`, `&&`,
//!   `|` and `||` segments, each normalised again as a launch of its own
//!   ([`LaunchCommandLine::segments`]), up to [`MAX_NESTING`] levels and
//!   [`MAX_SEGMENTS`] commands each. Commands past either cap are not read;
//!   [`LaunchCommandLine::segments_truncated`] says so, and the matchers
//!   fail closed on it.
//!
//! The command line is chosen by whoever starts the process, so it is
//! untrusted: normalisation never panics, reads at most
//! [`MAX_COMMAND_LINE_CHARS`] characters, and bounds nesting and segments.
//! `fuzz_child_cmdline_normalize` fuzzes it.

use std::borrow::Cow;

use crate::context::cmdline::{
    self, NormalizedCommandLine, PowerShellEdition, canonicalize_powershell_param, normalize_dashes,
};

/// The longest command line read, in characters: the `CreateProcess` limit.
pub const MAX_COMMAND_LINE_CHARS: usize = 32_767;

/// How deep `cmd /c` commands are followed: `cmd /c cmd /c ...`.
pub const MAX_NESTING: usize = 4;

/// The most segments read from one `cmd /c` command.
pub const MAX_SEGMENTS: usize = 16;

/// Binaries whose switches accept `/` and `-` alike, by image stem. Their
/// switch prefixes are rewritten to `-`. PowerShell hosts are handled by
/// their own parameter table.
pub const SWITCH_BINARIES: &[&str] = &[
    "bitsadmin",
    "certutil",
    "cmd",
    "cscript",
    "forfiles",
    "installutil",
    "msbuild",
    "msiexec",
    "odbcconf",
    "reg",
    "regasm",
    "regsvcs",
    "regsvr32",
    "schtasks",
    "wmic",
    "wscript",
];

/// One switch, with its prefix removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    /// The switch name, lower case, without prefix or value: `urlcache`.
    pub name: String,
    /// A value attached with `:` or `=`: `http://x` in `/i:http://x`.
    pub value: Option<String>,
    /// The argument as it was written.
    pub raw: String,
}

impl Switch {
    /// The canonical argument: `-name`, or `-name:value`.
    #[must_use]
    pub fn token(&self) -> String {
        match &self.value {
            Some(v) => format!("-{}:{v}", self.name),
            None => format!("-{}", self.name),
        }
    }
}

/// A process command line, normalised for child-process matching.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchCommandLine {
    raw: String,
    truncated: bool,
    segments_truncated: bool,
    image: String,
    image_name: String,
    tokens: Vec<String>,
    switches: Vec<Switch>,
    canonical: String,
    canonical_folded: String,
    base: NormalizedCommandLine,
    segments: Vec<LaunchCommandLine>,
}

impl LaunchCommandLine {
    /// Normalises `command_line`. `image` is the path or file name of the
    /// image being started, if known; it is trusted over `argv[0]`, which
    /// the caller chooses.
    #[must_use]
    pub fn parse(command_line: &str, image: Option<&str>) -> Self {
        Self::parse_at(command_line, image, 0)
    }

    fn parse_at(command_line: &str, image_hint: Option<&str>, level: usize) -> Self {
        let (line, truncated) = truncate_chars(command_line, MAX_COMMAND_LINE_CHARS);
        let base = cmdline::normalize_cmdline(&line, image_hint);
        let image_source = image_hint
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let argv0 = base.args.first()?.as_str();
                Some(if argv0_is_quoted(&line) {
                    argv0
                } else {
                    strip_compact_cmd_switch(argv0)
                })
            })
            .unwrap_or("");
        let image_name = file_name_of(image_source);
        let image = stem_of(&image_name).to_owned();
        let edition = PowerShellEdition::from_image(&image_name);
        let switch_binary = SWITCH_BINARIES.contains(&image.as_str());

        let mut tokens = Vec::with_capacity(base.args.len().saturating_sub(1));
        let mut switches = Vec::new();
        for arg in base.args.iter().skip(1) {
            let arg = normalize_dashes(arg);
            match canonical_switch(&arg, edition, switch_binary) {
                Some(sw) => {
                    tokens.push(sw.token());
                    switches.push(sw);
                }
                None => tokens.push(arg),
            }
        }

        let mut canonical = image.clone();
        for t in &tokens {
            canonical.push(' ');
            canonical.push_str(t);
        }
        let canonical_folded = canonical.to_lowercase();

        let (segments, segments_truncated) = if image == "cmd" {
            let (split, dropped) = cmd_segments(&line);
            if level < MAX_NESTING {
                let parsed: Vec<Self> = split
                    .into_iter()
                    .map(|seg| Self::parse_at(&seg, None, level + 1))
                    .collect();
                let nested = parsed.iter().any(|s| s.segments_truncated);
                // A cut line may have lost commands after its last segment.
                let cut = truncated && !parsed.is_empty();
                (parsed, dropped || nested || cut)
            } else {
                // Past the nesting cap: whatever this runs is not read.
                (Vec::new(), !split.is_empty())
            }
        } else {
            (Vec::new(), false)
        };

        Self {
            raw: command_line.to_owned(),
            truncated,
            segments_truncated,
            image,
            image_name,
            tokens,
            switches,
            canonical,
            canonical_folded,
            base,
            segments,
        }
    }

    /// The command line as captured.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Whether the command line was longer than [`MAX_COMMAND_LINE_CHARS`]
    /// and only its start was read.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// Whether a `cmd` command line, here or in a nested `cmd`, runs commands
    /// that were not read: more than [`MAX_SEGMENTS`] of them, nesting deeper
    /// than [`MAX_NESTING`], or a line longer than
    /// [`MAX_COMMAND_LINE_CHARS`]. Rules must not treat what was read as all
    /// it runs.
    #[must_use]
    pub const fn segments_truncated(&self) -> bool {
        self.segments_truncated
    }

    /// The image stem, lower case, without directory or `.exe`: `certutil`.
    #[must_use]
    pub fn image(&self) -> &str {
        &self.image
    }

    /// The image file name, lower case, with `.exe` added when it has no
    /// extension: `certutil.exe`.
    #[must_use]
    pub fn image_name(&self) -> &str {
        &self.image_name
    }

    /// The arguments after the program name, with dashes folded and switch
    /// prefixes canonicalised, in their original case.
    #[must_use]
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// The switches, for binaries in [`SWITCH_BINARIES`] and PowerShell hosts.
    #[must_use]
    pub fn switches(&self) -> &[Switch] {
        &self.switches
    }

    /// The image stem and canonical arguments, separated by single spaces,
    /// in their original case.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    /// [`Self::canonical`], lower case.
    #[must_use]
    pub fn canonical_folded(&self) -> &str {
        &self.canonical_folded
    }

    /// The shared normalisation from [`cmdline::normalize_cmdline`]:
    /// PowerShell parameters and decoded `-EncodedCommand` payloads.
    #[must_use]
    pub const fn base(&self) -> &NormalizedCommandLine {
        &self.base
    }

    /// For `cmd /c`, `/k` or `/r`: each command it runs, normalised.
    #[must_use]
    pub fn segments(&self) -> &[Self] {
        &self.segments
    }

    /// Every launch this command line makes, itself first, then the
    /// segments depth first.
    #[must_use]
    pub fn launches(&self) -> Vec<&Self> {
        let mut out = vec![self];
        let mut i = 0;
        while i < out.len() {
            let next = out[i];
            out.extend(next.segments.iter());
            i += 1;
        }
        out
    }
}

/// Keeps the first `max` characters.
fn truncate_chars(s: &str, max: usize) -> (Cow<'_, str>, bool) {
    match s.char_indices().nth(max) {
        Some((at, _)) => (Cow::Owned(s[..at].to_owned()), true),
        None => (Cow::Borrowed(s), false),
    }
}

/// The lower-case file name of a path, quotes trimmed, with `.exe` added
/// when it has no extension.
fn file_name_of(path: &str) -> String {
    let base = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .trim_matches('"')
        .trim()
        .to_lowercase();
    if base.is_empty() || base.contains('.') {
        base
    } else {
        base + ".exe"
    }
}

fn stem_of(name: &str) -> &str {
    name.strip_suffix(".exe").unwrap_or(name)
}

/// The switch in `arg`, if it is one.
fn canonical_switch(
    arg: &str,
    edition: Option<PowerShellEdition>,
    switch_binary: bool,
) -> Option<Switch> {
    if let Some(edition) = edition {
        let name = canonicalize_powershell_param(arg, edition)?;
        let value = arg
            .split_once([':', '='])
            .map(|(_, v)| v.to_owned())
            .filter(|v| !v.is_empty());
        return Some(Switch {
            name: name.to_ascii_lowercase(),
            value,
            raw: arg.to_owned(),
        });
    }
    if !switch_binary {
        return None;
    }
    let rest = arg
        .strip_prefix("//")
        .or_else(|| arg.strip_prefix("--"))
        .or_else(|| arg.strip_prefix('-'))
        .or_else(|| arg.strip_prefix('/'))?;
    let first = rest.chars().next()?;
    if !(first.is_alphanumeric() || first == '?') {
        return None;
    }
    let (name, value) = match rest.split_once([':', '=']) {
        Some((n, v)) => (n, Some(v.to_owned())),
        None => (rest, None),
    };
    // A path (`/usr/x`, `-C:\x`) is not a switch.
    if name.contains(['\\', '/']) {
        return None;
    }
    Some(Switch {
        name: name.to_lowercase(),
        value,
        raw: arg.to_owned(),
    })
}

/// The commands a `cmd` command line runs with `/c`, `/k` or `/r`, split on
/// `&`, `&&`, `|` and `||` outside quotes, and whether commands past
/// [`MAX_SEGMENTS`] were dropped. As `cmd.exe` does, a caret outside quotes
/// escapes the next character (so `^&` is a literal `&`) and is removed, and
/// an empty `""` outside quotes is removed.
fn cmd_segments(line: &str) -> (Vec<String>, bool) {
    let Some(start) = run_switch_end(line) else {
        return (Vec::new(), false);
    };
    let rest = strip_outer_quotes(line[start..].trim());
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if !quoted && chars.peek() == Some(&'"') => {
                chars.next();
            }
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            '^' if !quoted => {
                if let Some(next) = chars.next() {
                    if matches!(next, '&' | '|' | '<' | '>' | '^' | '(' | ')') {
                        // A literal operator: quote it so the argument
                        // splitter keeps it.
                        current.push('"');
                        current.push(next);
                        current.push('"');
                    } else {
                        current.push(next);
                    }
                }
            }
            '&' | '|' | '\n' | '\r' if !quoted => {
                push_segment(&mut segments, &mut current);
                if segments.len() > MAX_SEGMENTS {
                    segments.truncate(MAX_SEGMENTS);
                    return (segments, true);
                }
            }
            _ => current.push(c),
        }
    }
    push_segment(&mut segments, &mut current);
    let dropped = segments.len() > MAX_SEGMENTS;
    segments.truncate(MAX_SEGMENTS);
    (segments, dropped)
}

/// Executable extensions `cmd.exe` runs directly.
const EXECUTABLE_EXTENSIONS: &[&str] = &[".exe", ".com", ".bat", ".cmd"];

/// The text after `cmd /c`, with `cmd.exe`'s quote rule applied. When the
/// text has exactly two quotes, with no `&<>()@^|` and some whitespace
/// between them, and between them is an executable path, it is kept as is.
/// Otherwise a leading quote and the last quote are removed and the text
/// after the last quote is kept.
fn strip_outer_quotes(rest: &str) -> Cow<'_, str> {
    if !rest.starts_with('"') {
        return Cow::Borrowed(rest);
    }
    let Some(last) = rest.rfind('"').filter(|&l| l > 0) else {
        return Cow::Borrowed(rest);
    };
    let inner = &rest[1..last];
    let two_quotes = !inner.contains('"');
    if two_quotes
        && !inner.contains(['&', '<', '>', '(', ')', '@', '^', '|'])
        && inner.contains(char::is_whitespace)
        && is_executable_path(inner)
    {
        return Cow::Borrowed(rest);
    }
    Cow::Owned(format!("{inner}{}", &rest[last + 1..]))
}

/// Whether `text` reads as one executable path: its file name has no
/// whitespace and ends in an executable extension. `cmd.exe` checks the
/// file exists; a policy engine cannot, so this is the shape test.
fn is_executable_path(text: &str) -> bool {
    let name = text.rsplit(['\\', '/']).next().unwrap_or(text);
    let lower = name.to_ascii_lowercase();
    !name.contains(char::is_whitespace)
        && EXECUTABLE_EXTENSIONS
            .iter()
            .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
}

fn push_segment(segments: &mut Vec<String>, current: &mut String) {
    let seg = current
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    if !seg.is_empty() {
        segments.push(seg.to_owned());
    }
    current.clear();
}

/// The byte offset just after the `/c`, `/k` or `/r` switch of a `cmd`
/// command line, skipping the program name.
///
/// Recognises Windows `cmd.exe` compact and chained switch syntax:
/// - immediately after the executable (`cmd.exe/c ...`, `"C:\Windows\System32\cmd.exe"/c ...`)
/// - chained switches without whitespace (`cmd /q/c ...`, `cmd /d/s/c ...`, `cmd /e:on/c ...`)
///
/// Ignores `/` inside quoted paths, forward-slash executable paths like
/// `C:/Windows/System32/cmd.exe /c ...`, and non-switch argument tokens.
fn run_switch_end(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0_usize;

    // Skip leading whitespace before argv[0].
    while i < len && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i >= len {
        return None;
    }

    // Advance past argv[0] (the `cmd` executable token).
    let argv0_start = i;
    if bytes[i] == b'"' {
        i += 1;
        while i < len && bytes[i] != b'"' {
            i += 1;
        }
        if i < len {
            i += 1; // closing quote
        }
        // If immediately followed by `/` (e.g. `"cmd.exe"/c`), stop here so
        // the switch loop sees `/`. Otherwise finish any remaining unquoted
        // suffix of argv[0] until whitespace.
        if i < len && bytes[i] != b'/' {
            i = argv0_end(line, argv0_start, i);
        }
    } else {
        i = argv0_end(line, argv0_start, i);
    }

    // Scan `cmd.exe` switch tokens until `/c`, `/k`, or `/r`.
    while i < len {
        while i < len && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= len || bytes[i] != b'/' {
            // Non-switch token: cmd.exe stops switch parsing here.
            return None;
        }
        // Within a switch token, switches may be chained without whitespace
        // (e.g. `/q/c`, `/e:on/c`, `/d/s/k"whoami"`).
        let mut quoted = false;
        while i < len {
            let b = bytes[i];
            if b == b'"' {
                quoted = !quoted;
                i += 1;
                continue;
            }
            if !quoted && matches!(b, b' ' | b'\t') {
                break;
            }
            if !quoted && b == b'/' {
                let next = bytes.get(i + 1)?;
                if matches!(next.to_ascii_lowercase(), b'c' | b'k' | b'r') {
                    return Some(i + 2);
                }
            }
            i += 1;
        }
    }
    None
}

/// The end of the unquoted `argv[0]` of a `cmd` command line that starts at
/// `start`: the `/` of a switch attached to the image name, or the next
/// whitespace. Bytes before `from` are inside quotes and are skipped.
fn argv0_end(line: &str, start: usize, from: usize) -> usize {
    let end = line[from..]
        .find([' ', '\t'])
        .map_or(line.len(), |at| from + at);
    // The last match, so a folder called `cmd` before the image
    // (`C:/cmd/cmd.exe/c`) is not taken for it.
    line[from..end]
        .rmatch_indices('/')
        .map(|(at, _)| from + at)
        .find(|&at| ends_with_cmd_image(&line[start..at]))
        .unwrap_or(end)
}

/// Whether `argv[0]` of `line` is one quoted string, so that every `/` in it
/// belongs to the path.
fn argv0_is_quoted(line: &str) -> bool {
    line.trim_start_matches([' ', '\t'])
        .strip_prefix('"')
        .and_then(|rest| rest.split_once('"'))
        .is_some_and(|(_, after)| after.is_empty() || after.starts_with([' ', '\t']))
}

/// Strips a compact `cmd.exe` switch attached directly to `argv[0]` without
/// whitespace (for example `cmd.exe/c` or `C:\Windows\System32\cmd.exe/c`) so
/// `file_name_of` still identifies `cmd.exe` when no external `image_hint` is
/// supplied (including inside nested `cmd /c` segments).
fn strip_compact_cmd_switch(argv0: &str) -> &str {
    argv0
        .rmatch_indices('/')
        .map(|(at, _)| (&argv0[..at], &argv0[at + 1..]))
        .find(|(image, rest)| ends_with_cmd_image(image) && is_attached_switch(image, rest))
        .map_or(argv0, |(image, _)| image)
}

/// Whether `rest`, the text after a `/` that follows the `cmd` image name
/// `image`, is a switch rather than the next component of a path such as
/// `C:/tools/cmd/tool.exe`.
fn is_attached_switch(image: &str, rest: &str) -> bool {
    let mut bytes = rest.bytes();
    let letter = bytes.next().map(|b| b.to_ascii_lowercase());
    let ends = bytes
        .next()
        .is_none_or(|b| matches!(b, b' ' | b'\t' | b'/' | b':' | b'"'));
    let runs = matches!(letter, Some(b'c' | b'k' | b'r'));
    if image.contains('/') {
        // `/` separates folders here, so only an unmistakable form counts.
        let has_extension = image.to_ascii_lowercase().ends_with(".exe");
        return has_extension && ends && runs;
    }
    // `/c` and its aliases may run straight into the command (`cmd/cwhoami`).
    runs || (ends
        && matches!(
            letter,
            Some(b'a' | b'd' | b'e' | b'f' | b'q' | b's' | b't' | b'u' | b'v' | b'x' | b'y')
        ))
}

/// Whether `prefix` ends in an image name of `cmd` or `cmd.exe` (ignoring
/// quotes and any leading drive/directory components).
fn ends_with_cmd_image(prefix: &str) -> bool {
    let trimmed = prefix.trim_matches('"');
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    base.eq_ignore_ascii_case("cmd") || base.eq_ignore_ascii_case("cmd.exe")
}

#[cfg(test)]
mod tests;
