//! Splitting a Windows command line into arguments (#33, #329).
//!
//! `process.argv` criteria test the arguments of the process being decided.
//! The agent supplies the raw command line, from process creation (#8),
//! and [`split_args`] splits it as `CommandLineToArgvW` does. A program
//! that parses its own command line may split it differently: the C
//! runtime since 2008 reads `""` inside quotes as a literal quote that
//! keeps quoting open, and honours quotes anywhere in the program name.
//! Interpreter-specific parsing, such as cmd.exe's carets or PowerShell's
//! parameter abbreviations, is #99 and #7.
//!
//! The rules, as Wine's tests record them against Windows:
//!
//! - The first argument, the program name, ends at the first space or tab,
//!   unless it starts with `"`; then it ends at the next `"`, even with no
//!   white space after it, and what follows starts the next argument.
//!   Backslashes and other quotes in it are literal.
//! - After it, spaces and tabs outside quotes separate arguments.
//! - `2n` backslashes followed by `"` give `n` backslashes, and the `"` is
//!   a quote; `2n + 1` backslashes followed by `"` give `n` backslashes and
//!   a literal `"`. Backslashes not followed by `"` are literal.
//! - A run of quotes is counted, with the quote that opened a quoted part
//!   if inside one: each third quote gives a literal `"`, and quoting is
//!   open after the run only if the count leaves one over. So outside
//!   quotes `"` opens, `""` gives nothing and `"""` gives `"`; inside,
//!   `"` closes, `""` gives `"` and closes, and `"""` gives `"` and stays
//!   open.
//!
//! The command line is untrusted input; splitting is linear in its length,
//! never panics, and gives at most one argument per byte, plus one.

/// The largest `arg_index` a policy may use, either way: positions -255
/// to 255.
pub const MAX_ARG_INDEX: i16 = 255;

/// The arguments of a command line, the program name first.
#[must_use]
pub fn split_args(command_line: &str) -> Vec<String> {
    let mut args = Vec::new();
    if command_line.is_empty() {
        return args;
    }
    let mut chars = command_line.chars().peekable();
    // The program name: no backslash or quote-run processing.
    let mut name = String::new();
    if chars.peek() == Some(&'"') {
        chars.next();
        // It ends at the closing quote, whatever follows it: in
        // `"a.exe"--x`, `--x` is the first argument.
        for c in chars.by_ref() {
            if c == '"' {
                break;
            }
            name.push(c);
        }
    } else {
        while let Some(&c) = chars.peek() {
            if is_space(c) {
                break;
            }
            name.push(c);
            chars.next();
        }
    }
    args.push(name);

    loop {
        while chars.peek().copied().is_some_and(is_space) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while let Some(&c) = chars.peek() {
            match c {
                '\\' => {
                    let mut slashes = 0usize;
                    while chars.peek() == Some(&'\\') {
                        slashes += 1;
                        chars.next();
                    }
                    if chars.peek() == Some(&'"') {
                        arg.extend(std::iter::repeat_n('\\', slashes / 2));
                        if slashes % 2 == 1 {
                            arg.push('"');
                            chars.next();
                        }
                        // An even count leaves the `"` to the quote rule.
                    } else {
                        arg.extend(std::iter::repeat_n('\\', slashes));
                    }
                }
                '"' => {
                    // A run of quotes, counted with the opening quote if
                    // inside one: every third gives a literal `"`, and the
                    // run leaves quoting open only if one is left over.
                    let mut count = u8::from(quoted);
                    while chars.peek() == Some(&'"') {
                        chars.next();
                        count += 1;
                        if count == 3 {
                            arg.push('"');
                            count = 0;
                        }
                    }
                    quoted = count == 1;
                }
                c if is_space(c) && !quoted => break,
                c => {
                    arg.push(c);
                    chars.next();
                }
            }
        }
        args.push(arg);
    }
    args
}

const fn is_space(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// The argument at `index`: from the start (0 is the program name), or from
/// the end when negative (-1 is the last). `None` if there is no such
/// argument.
#[must_use]
pub fn arg_at(args: &[String], index: i16) -> Option<&str> {
    let i = if index < 0 {
        args.len().checked_sub(usize::from(index.unsigned_abs()))?
    } else {
        usize::from(index.unsigned_abs())
    };
    args.get(i).map(String::as_str)
}

/// Maximum decoded payload size accepted from `-EncodedCommand` / `-EncodedArguments` (64 KiB).
pub const MAX_DECODED_PAYLOAD_BYTES: usize = 64 * 1024;

/// Which PowerShell host edition's parameter table to use for prefix canonicalisation (#99).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PowerShellEdition {
    /// Windows PowerShell 5.1 (`powershell.exe`, `powershell_ise.exe`).
    #[default]
    WindowsPowerShell51,
    /// PowerShell 7+ (`pwsh.exe`).
    PowerShell7,
}

impl PowerShellEdition {
    /// Detects the PowerShell edition from an image path, `OriginalFileName`,
    /// 8.3 short name (`POWERS~1.EXE`, `PWSH~1.EXE`), or `argv[0]`, if it is a
    /// PowerShell host.
    #[must_use]
    pub fn from_image(image: &str) -> Option<Self> {
        let base = image
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(image)
            .trim()
            .trim_matches('"')
            .trim_end_matches(['.', ' '])
            .to_ascii_lowercase();
        let stem = base
            .strip_suffix(".exe")
            .or_else(|| base.strip_suffix(".dll"))
            .unwrap_or(&base);
        match stem {
            "powershell" | "powershell_ise" => Some(Self::WindowsPowerShell51),
            "pwsh" => Some(Self::PowerShell7),
            s if is_83_short_name(s, "powershell", 4) => Some(Self::WindowsPowerShell51),
            s if is_83_short_name(s, "pwsh", 4) => Some(Self::PowerShell7),
            _ => None,
        }
    }
}

/// Whether `stem` (lowercase, without extension) is a Windows 8.3 short-name
/// form of `target` (e.g. `powers~1`, `power~12`, `pwsh~1`).
fn is_83_short_name(stem: &str, target: &str, min_prefix_len: usize) -> bool {
    let Some((prefix, digits)) = stem.split_once('~') else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && prefix.len() >= min_prefix_len
        && prefix.len() <= 6
        && target.starts_with(prefix)
}

/// Whether `image` refers to `cmd.exe` (or bare `cmd`).
#[must_use]
pub fn is_cmd_image(image: &str) -> bool {
    let base = image
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(image)
        .trim()
        .trim_matches('"')
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    stem == "cmd"
}

/// Replaces Unicode dash variants (`‒`, `–`, `—`, `―`, `−`) with ASCII `-` (#99).
#[must_use]
pub fn normalize_dashes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}' | '\u{2212}' => out.push('-'),
            other => out.push(other),
        }
    }
    out
}

/// Strips `cmd.exe` caret (`^`) escaping outside double quotes and collapses
/// paired empty quotes (`""`) used for obfuscation (e.g. `p^o^w^e^r^s^h^e^l^l` or `pow""ershell`).
#[must_use]
pub fn strip_cmd_obfuscation(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if !in_quotes && chars.peek() == Some(&'"') {
                    // Empty paired quotes outside quoting (`pow""ershell`) vanish.
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                    out.push('"');
                }
            }
            '^' if !in_quotes => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Tokenises a `cmd.exe` command line, honouring `^` escapes outside double
/// quotes, paired quote obfuscation, and whitespace delimiters (#99).
#[must_use]
pub fn split_cmd_args(command_line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut chars = command_line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_token = true;
                in_quotes = !in_quotes;
            }
            '^' if !in_quotes => {
                in_token = true;
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            c if (c == ' ' || c == '\t') && !in_quotes => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }
    if in_token {
        args.push(current);
    }
    args
}

/// PowerShell host parameters for Windows PowerShell 5.1.
const PS51_PARAMS: &[&str] = &[
    "Command",
    "EncodedArguments",
    "EncodedCommand",
    "ExecutionPolicy",
    "File",
    "Help",
    "InputFormat",
    "Mta",
    "NoExit",
    "NoLogo",
    "NonInteractive",
    "NoProfile",
    "OutputFormat",
    "PSConsoleFile",
    "Sta",
    "Version",
    "WindowStyle",
];

/// PowerShell host parameters for PowerShell 7+ (`pwsh`).
const PS7_PARAMS: &[&str] = &[
    "Command",
    "CommandWithArgs",
    "ConfigurationFile",
    "ConfigurationName",
    "CustomPipeName",
    "EncodedArguments",
    "EncodedCommand",
    "ExecutionPolicy",
    "File",
    "Help",
    "InputFormat",
    "Interactive",
    "Login",
    "Mta",
    "NoExit",
    "NoLogo",
    "NonInteractive",
    "NoProfile",
    "NoProfileLoadTime",
    "OutputFormat",
    "SettingsFile",
    "Sta",
    "Version",
    "WindowStyle",
    "WorkingDirectory",
];

/// Canonicalises a PowerShell host parameter (e.g. `-e`, `-enc`, `-ec`, `–enc`,
/// `/e`, `-nop`, `-ep`, `-w`, `-v`, `-c`, `-f`) to its canonical PascalCase
/// parameter name (without leading `-`) according to `edition` (#99).
#[must_use]
pub fn canonicalize_powershell_param(
    token: &str,
    edition: PowerShellEdition,
) -> Option<&'static str> {
    let norm = normalize_dashes(token);
    let stripped = norm
        .strip_prefix("--")
        .or_else(|| norm.strip_prefix('-'))
        .or_else(|| norm.strip_prefix('/'))?;
    if stripped.is_empty() {
        return None;
    }
    // Strip trailing `:` or `=...` if parameter value is attached inline.
    let name_part = stripped
        .split_once([':', '='])
        .map_or(stripped, |(head, _)| head);
    if name_part.is_empty() || !name_part.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let lower = name_part.to_ascii_lowercase();

    // Well-known PowerShell aliases and unambiguous short forms accepted by
    // powershell.exe / pwsh.exe in the field.
    match lower.as_str() {
        "e" | "ec" | "en" | "enc" | "enco" | "encod" | "encode" | "encoded" | "encodedc"
        | "encodedco" | "encodedcom" | "encodedcomm" | "encodedcomma" | "encodedcomman"
        | "encodedcommand" => return Some("EncodedCommand"),
        "ea" | "encodeda" | "encodedarg" | "encodedargs" | "encodedarguments" => {
            return Some("EncodedArguments");
        }
        "ep" | "ex" | "exe" | "exec" | "executionpolicy" => return Some("ExecutionPolicy"),
        "nop" | "nopr" | "nopro" | "noprof" | "noprofi" | "noprofil" | "noprofile" => {
            return Some("NoProfile");
        }
        "noni" | "nonin" | "nonint" | "noninter" | "noninteractive" => {
            return Some("NonInteractive");
        }
        "nol" | "nolo" | "nolog" | "nologo" => return Some("NoLogo"),
        s if s.len() >= 3 && "noexit".starts_with(s) => return Some("NoExit"),
        s if !s.is_empty() && "windowstyle".starts_with(s) => return Some("WindowStyle"),
        s if !s.is_empty() && "command".starts_with(s) => return Some("Command"),
        "f" | "fi" | "fil" | "file" => return Some("File"),
        s if !s.is_empty() && "version".starts_with(s) => return Some("Version"),
        "sta" => return Some("Sta"),
        "mta" => return Some("Mta"),
        _ => {}
    }

    let table = match edition {
        PowerShellEdition::WindowsPowerShell51 => PS51_PARAMS,
        PowerShellEdition::PowerShell7 => PS7_PARAMS,
    };

    // Exact match first, then unique prefix match.
    if let Some(&exact) = table.iter().find(|p| p.eq_ignore_ascii_case(&lower)) {
        return Some(exact);
    }
    let mut matches = table
        .iter()
        .copied()
        .filter(|p| p.to_ascii_lowercase().starts_with(&lower));
    let first = matches.next()?;
    if matches.next().is_none() {
        Some(first)
    } else {
        None
    }
}

/// Whether a canonical PowerShell host parameter consumes the next argument as its value.
#[must_use]
pub fn powershell_param_takes_value(canonical: &str) -> bool {
    matches!(
        canonical,
        "Command"
            | "CommandWithArgs"
            | "ConfigurationFile"
            | "ConfigurationName"
            | "CustomPipeName"
            | "EncodedArguments"
            | "EncodedCommand"
            | "ExecutionPolicy"
            | "File"
            | "InputFormat"
            | "OutputFormat"
            | "PSConsoleFile"
            | "SettingsFile"
            | "Version"
            | "WindowStyle"
            | "WorkingDirectory"
    )
}

/// Decodes a Base64 string representing UTF-16LE text (PowerShell `-EncodedCommand` format).
#[must_use]
pub fn decode_base64_utf16le(input: &str) -> Option<String> {
    let raw = decode_base64_bounded(input)?;
    if raw.is_empty() || raw.len() % 2 != 0 {
        return None;
    }
    let (chunks, _) = raw.as_chunks::<2>();
    let units: Vec<u16> = chunks.iter().map(|&c| u16::from_le_bytes(c)).collect();
    // Strip optional UTF-16LE BOM.
    let units = units.strip_prefix(&[0xFEFF]).unwrap_or(&units);
    String::from_utf16(units).ok()
}

/// Decodes a Base64 string representing UTF-8 text.
#[must_use]
pub fn decode_base64_utf8(input: &str) -> Option<String> {
    let raw = decode_base64_bounded(input)?;
    if raw.is_empty() {
        return None;
    }
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let text = std::str::from_utf8(raw).ok()?;
    // Reject strings containing embedded NUL bytes (likely UTF-16LE, not UTF-8).
    if text.contains('\0') {
        return None;
    }
    Some(text.to_owned())
}

fn decode_base64_bounded(input: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || cleaned.len() > MAX_DECODED_PAYLOAD_BYTES * 2 {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned))
        .ok()?;
    if decoded.len() > MAX_DECODED_PAYLOAD_BYTES {
        return None;
    }
    Some(decoded)
}

/// Encoding used to decode a command-line payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadEncoding {
    /// PowerShell standard Base64-encoded UTF-16LE.
    Base64Utf16Le,
    /// Base64-encoded UTF-8.
    Base64Utf8,
}

/// One canonicalised parameter extracted from a process command line (#99).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CanonicalParam {
    /// Canonical parameter name without leading `-` or `/` (e.g. `EncodedCommand`).
    pub name: String,
    /// Optional parameter value, when the parameter takes a value.
    pub value: Option<String>,
    /// Original raw flag token as it appeared on the command line.
    pub raw_flag: String,
}

/// One decoded Base64 payload found in a command line (#99).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DecodedPayload {
    /// Detected encoding.
    pub encoding: PayloadEncoding,
    /// Canonical parameter that carried the payload (e.g. `EncodedCommand`).
    pub source_param: String,
    /// Decoded text.
    pub text: String,
}

/// Fully tokenised and normalised representation of a process command line (#99).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NormalizedCommandLine {
    /// Original raw command line.
    pub raw: String,
    /// Normalised command line (Unicode dashes normalised, cmd obfuscation
    /// stripped for `cmd.exe`, whitespace collapsed).
    pub normalized: String,
    /// Tokenised arguments (`argv[0]` is program name).
    pub args: Vec<String>,
    /// Number of arguments after the program name (`args.len().saturating_sub(1)`).
    pub arg_count: u64,
    /// Detected PowerShell edition, if the image or `argv[0]` is PowerShell.
    pub powershell_edition: Option<PowerShellEdition>,
    /// Canonicalised named parameters (PowerShell or generic switch flags).
    pub params: Vec<CanonicalParam>,
    /// Flattened match strings for `process.param` (`Name` and `Name=Value`).
    pub param_keys: Vec<String>,
    /// Decoded Base64 payloads from `-EncodedCommand` / `-EncodedArguments`.
    pub decoded_payloads: Vec<DecodedPayload>,
    /// Joined decoded payload text for `process.decoded_cmdline`, if any.
    pub decoded_text: Option<String>,
}

/// Tokenises and normalises `command_line`, using `image_hint` (or `argv[0]`)
/// to select `cmd.exe` caret handling or version-aware PowerShell parameter
/// canonicalisation (#99).
#[must_use]
pub fn normalize_cmdline(command_line: &str, image_hint: Option<&str>) -> NormalizedCommandLine {
    normalize_cmdline_with_original_filename(command_line, image_hint, None)
}

/// Like [`normalize_cmdline`], also checking PE `OriginalFileName` metadata
/// (`original_filename`) before `image_hint` and `argv[0]` so renamed
/// PowerShell/cmd binaries still trigger edition-aware canonicalisation and
/// `-EncodedCommand` Base64 decoding.
#[must_use]
pub fn normalize_cmdline_with_original_filename(
    command_line: &str,
    image_hint: Option<&str>,
    original_filename: Option<&str>,
) -> NormalizedCommandLine {
    let initial_args = split_args(command_line);
    let argv0 = initial_args.first().map(String::as_str);
    let candidates = [
        original_filename.filter(|s| !s.is_empty()),
        image_hint.filter(|s| !s.is_empty()),
        argv0.filter(|s| !s.is_empty()),
    ];

    let is_cmd = candidates.into_iter().flatten().any(is_cmd_image);
    let ps_edition = candidates
        .into_iter()
        .flatten()
        .find_map(PowerShellEdition::from_image);

    let args = if is_cmd {
        split_cmd_args(command_line)
    } else {
        initial_args
    };

    // Build a quote-stripped, dash-normalised, whitespace-collapsed command
    // line from the tokenised arguments so downstream substring/LOLBin rules
    // cannot be evaded by extra whitespace, tabs, or inline quoting.
    let mut normalized = String::with_capacity(command_line.len());
    for arg in &args {
        let dashed = normalize_dashes(arg);
        for piece in dashed.split_whitespace() {
            if !normalized.is_empty() {
                normalized.push(' ');
            }
            normalized.push_str(piece);
        }
    }

    let mut params = Vec::new();
    let mut param_keys = Vec::new();
    let mut decoded_payloads = Vec::new();

    if let Some(edition) = ps_edition {
        let mut i = 1usize;
        while i < args.len() {
            let token = &args[i];
            let norm_tok = normalize_dashes(token);
            if let Some(canon) = canonicalize_powershell_param(&norm_tok, edition) {
                let inline_val = norm_tok
                    .strip_prefix("--")
                    .or_else(|| norm_tok.strip_prefix('-'))
                    .or_else(|| norm_tok.strip_prefix('/'))
                    .and_then(|s| s.split_once([':', '=']).map(|(_, v)| v.to_owned()));
                let val = if let Some(v) = inline_val {
                    Some(v)
                } else if powershell_param_takes_value(canon) && i + 1 < args.len() {
                    if canon == "Command" {
                        // Everything after `-Command` is part of the command.
                        let joined = args[i + 1..].join(" ");
                        i = args.len() - 1;
                        Some(joined)
                    } else {
                        i += 1;
                        Some(args[i].clone())
                    }
                } else {
                    None
                };

                if matches!(canon, "EncodedCommand" | "EncodedArguments")
                    && let Some(ref b64) = val
                {
                    if let Some(text) = decode_base64_utf16le(b64) {
                        decoded_payloads.push(DecodedPayload {
                            encoding: PayloadEncoding::Base64Utf16Le,
                            source_param: canon.to_owned(),
                            text,
                        });
                    } else if let Some(text) = decode_base64_utf8(b64) {
                        decoded_payloads.push(DecodedPayload {
                            encoding: PayloadEncoding::Base64Utf8,
                            source_param: canon.to_owned(),
                            text,
                        });
                    }
                }

                param_keys.push(canon.to_owned());
                if let Some(ref v) = val {
                    param_keys.push(format!("{canon}={v}"));
                }
                params.push(CanonicalParam {
                    name: canon.to_owned(),
                    value: val,
                    raw_flag: token.clone(),
                });
            }
            i += 1;
        }
    } else {
        // Generic switch normalisation for non-PowerShell binaries (e.g. certutil, msiexec, regsvr32).
        let mut i = 1usize;
        while i < args.len() {
            let token = &args[i];
            let norm_tok = normalize_dashes(token);
            let stripped = norm_tok
                .strip_prefix("//")
                .or_else(|| norm_tok.strip_prefix("--"))
                .or_else(|| norm_tok.strip_prefix('-'))
                .or_else(|| norm_tok.strip_prefix('/'));
            if let Some(rest) = stripped
                && !rest.is_empty()
            {
                let (name, inline_val) = match rest.split_once([':', '=']) {
                    Some((k, v)) if !k.is_empty() => (k.to_owned(), Some(v.to_owned())),
                    _ => (rest.to_owned(), None),
                };
                if !name.contains(['\\', '/']) {
                    let val = inline_val.or_else(|| {
                        args.get(i + 1)
                            .filter(|next| {
                                let n = normalize_dashes(next);
                                !n.starts_with('-') && !n.starts_with('/')
                            })
                            .cloned()
                    });
                    param_keys.push(name.clone());
                    if let Some(ref v) = val {
                        param_keys.push(format!("{name}={v}"));
                    }
                    params.push(CanonicalParam {
                        name,
                        value: val,
                        raw_flag: token.clone(),
                    });
                }
            }
            i += 1;
        }
    }

    let decoded_text = if decoded_payloads.is_empty() {
        None
    } else {
        Some(
            decoded_payloads
                .iter()
                .map(|p| p.text.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        )
    };

    let arg_count = u64::try_from(args.len().saturating_sub(1)).unwrap_or(u64::MAX);
    NormalizedCommandLine {
        raw: command_line.to_owned(),
        normalized,
        args,
        arg_count,
        powershell_edition: ps_edition,
        params,
        param_keys,
        decoded_payloads,
        decoded_text,
    }
}

#[cfg(test)]
mod tests;
