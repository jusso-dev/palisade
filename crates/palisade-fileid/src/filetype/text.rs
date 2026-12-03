//! Text encoding detection and marker/keyword classification for scripts, HTA, and `.reg` files.

#![forbid(unsafe_code)]

use std::io::{Read, Seek};

use super::name::NameInfo;
use super::source::{HEAD_LEN, Source};
use super::{
    Classification, Confidence, ExtensionKind, FileKind, ParseError, ScriptKind, TextEncoding,
};

const TAIL_LEN: usize = 64 * 1024;
const MIN_PRINTABLE_PREFIX: usize = 8;
const STRAY_RATIO: usize = 20;
const MAX_SHEBANG_LINE: usize = 512;
const LOW_HITS: usize = 2;
const MEDIUM_HITS: usize = 4;

pub(super) fn classify<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    name: &NameInfo,
    out: &mut Classification,
) {
    classify_within(src, name, out, HEAD_LEN);
}

pub(super) fn classify_within<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    name: &NameInfo,
    out: &mut Classification,
    limit: usize,
) {
    let head = src.head();
    let head = head.get(..limit.min(head.len())).unwrap_or_default();
    let Some((encoding, bom_len)) = detect_encoding(head) else {
        return;
    };
    let body = head.get(bom_len..).unwrap_or_default().to_vec();
    let body = body.as_slice();
    let text = decode(body, encoding);
    let view = eight_bit_view(body);
    let guessed = matches!(
        encoding,
        TextEncoding::Utf16LeNoBom | TextEncoding::Utf16BeNoBom
    );
    let is_text = looks_like_text(body, &text, encoding);
    let whole_head = limit >= HEAD_LEN;

    if let Some(found) = best_definite(&text, &view, name) {
        apply(out, encoding, &found);
        if !out.flags.script_signature_block && is_text && whole_head {
            match tail_signature(src, encoding, bom_len, guessed) {
                Ok(Some(_)) => out.flags.script_signature_block = true,
                Ok(None) => {}
                Err(e) => out.parse_error = Some(e),
            }
        }
        return;
    }

    if !is_text {
        if let Some(found) = script_prefix(&text)
            .or_else(|| script_prefix(&view))
            .or_else(|| lenient_script(body))
        {
            apply(out, encoding, &found);
        }
        return;
    }

    out.text_encoding = Some(encoding);
    out.content_kind = FileKind::Text;
    out.confidence = Confidence::High;
    let tail = if whole_head {
        tail_signature(src, encoding, bom_len, guessed).unwrap_or_else(|e| {
            out.parse_error = Some(e);
            None
        })
    } else {
        None
    };
    if let Some(kind) = tail {
        out.flags.script_signature_block = true;
        out.content_kind = FileKind::Script(kind);
        return;
    }
    let guess = keywords(&text.to_ascii_lowercase()).or_else(|| {
        guessed
            .then(|| keywords(&view.to_ascii_lowercase()))
            .flatten()
    });
    if let Some((kind, confidence)) = guess {
        out.content_kind = FileKind::Script(kind);
        out.confidence = confidence;
        out.heuristic = true;
    }
}

fn tail_signature<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    encoding: TextEncoding,
    bom_len: usize,
    guessed: bool,
) -> Result<Option<ScriptKind>, ParseError> {
    if src.len() <= u64::try_from(HEAD_LEN).unwrap_or(u64::MAX) {
        return Ok(None);
    }
    let raw = read_tail(src, encoding, bom_len)?;
    Ok(signature_marker(&decode(&raw, encoding)).or_else(|| {
        guessed
            .then(|| signature_marker(&eight_bit_view(&raw)))
            .flatten()
    }))
}

fn apply(out: &mut Classification, encoding: TextEncoding, found: &BinaryFind) {
    out.text_encoding = Some(encoding);
    out.content_kind = found.kind;
    out.confidence = found.confidence;
    out.extension_assisted = found.extension_assisted;
    out.heuristic = found.heuristic;
    out.flags.script_signature_block |= found.signature_block;
    out.flags.encoded_script |= found.encoded;
}

fn eight_bit_view(raw: &[u8]) -> String {
    let lead = (raw.first() == Some(&0)).then_some(char::REPLACEMENT_CHARACTER);
    lead.into_iter()
        .chain(raw.iter().filter(|b| **b != 0).map(|b| char::from(*b)))
        .collect()
}

fn is_binary_byte(b: u8) -> bool {
    let c = char::from(b);
    (c.is_ascii_control() && !is_text_control(c)) || b == 0x7f
}

fn lenient_script(raw: &[u8]) -> Option<BinaryFind> {
    let kept: Vec<u8> = raw.iter().copied().filter(|b| *b != 0).collect();
    let stray = kept.iter().filter(|b| is_binary_byte(**b)).count();
    if kept.len() < MIN_PRINTABLE_PREFIX || stray * STRAY_RATIO > kept.len() {
        return None;
    }
    let view: String = kept
        .iter()
        .filter(|b| !is_binary_byte(**b))
        .map(|b| char::from(*b))
        .collect();
    let (kind, confidence) = keywords(&view.to_ascii_lowercase())?;
    Some(BinaryFind::heuristic_script(kind, confidence))
}

fn printable_prefix(text: &str) -> &str {
    let end = text
        .char_indices()
        .find(|(_, c)| c.is_ascii_control() && !is_text_control(*c))
        .map_or(text.len(), |(i, _)| i);
    text.get(..end).unwrap_or_default()
}

fn script_prefix(text: &str) -> Option<BinaryFind> {
    let prefix = printable_prefix(text);
    if prefix.trim().chars().count() < MIN_PRINTABLE_PREFIX {
        return None;
    }
    let (kind, confidence) = keywords(&prefix.to_ascii_lowercase())?;
    Some(BinaryFind::heuristic_script(kind, confidence))
}

fn best_definite(text: &str, view: &str, name: &NameInfo) -> Option<BinaryFind> {
    match (
        definite_in_binary(text, name),
        definite_in_binary(view, name),
    ) {
        (Some(a), Some(b)) if b.confidence > a.confidence => Some(b),
        (Some(a), _) => Some(a),
        (None, b) => b,
    }
}

struct BinaryFind {
    kind: FileKind,
    confidence: Confidence,
    extension_assisted: bool,
    heuristic: bool,
    signature_block: bool,
    encoded: bool,
}

impl BinaryFind {
    fn heuristic_script(kind: ScriptKind, confidence: Confidence) -> Self {
        Self {
            kind: FileKind::Script(kind),
            confidence,
            extension_assisted: false,
            heuristic: true,
            signature_block: false,
            encoded: false,
        }
    }
}

fn definite_in_binary(text: &str, name: &NameInfo) -> Option<BinaryFind> {
    let lower = text.to_ascii_lowercase();
    let signed = signature_marker(text);
    let encoded = lower.contains("#@~^");
    let found = |kind, confidence, extension_assisted, heuristic| BinaryFind {
        kind,
        confidence,
        extension_assisted,
        heuristic,
        signature_block: signed.is_some(),
        encoded,
    };
    if let Some((kind, confidence)) = markers(text, &lower, name) {
        let assisted = kind == FileKind::Hta && confidence < Confidence::High;
        return Some(found(kind, confidence, assisted, false));
    }
    if let Some(kind) = signed {
        return Some(found(
            FileKind::Script(kind),
            Confidence::High,
            false,
            false,
        ));
    }
    encoded.then(|| {
        let kind = match name.extension_kind() {
            ExtensionKind::Kind(FileKind::Script(ScriptKind::JScript)) => ScriptKind::JScript,
            _ => ScriptKind::VbScript,
        };
        found(FileKind::Script(kind), Confidence::Medium, false, true)
    })
}

pub(super) fn system_area_is_script(area: &[u8], name: &NameInfo) -> bool {
    if matches!(
        name.extension_kind(),
        ExtensionKind::Kind(FileKind::Script(_) | FileKind::Hta)
    ) {
        return true;
    }
    let Some((encoding, bom_len)) = detect_encoding(area) else {
        return false;
    };
    let body = area.get(bom_len..).unwrap_or_default();
    let text = decode(body, encoding);
    let view = eight_bit_view(body);
    looks_like_text(body, &text, encoding)
        || definite_in_binary(&text, name).is_some()
        || definite_in_binary(&view, name).is_some()
        || script_prefix(&text).is_some()
        || script_prefix(&view).is_some()
        || lenient_script(body).is_some()
}

pub(super) fn shebang_zip(head: &[u8]) -> Option<ScriptKind> {
    let nl = head
        .iter()
        .take(MAX_SHEBANG_LINE)
        .position(|b| *b == b'\n')?;
    let interpreter = head.get(..nl)?.strip_prefix(b"#!")?;
    head.get(nl + 1..)?
        .starts_with(b"PK\x03\x04")
        .then(|| shebang(&String::from_utf8_lossy(interpreter)))
}

fn detect_encoding(head: &[u8]) -> Option<(TextEncoding, usize)> {
    if head.is_empty() {
        return None;
    }
    const BOMS: [(&[u8], TextEncoding); 5] = [
        (&[0xff, 0xfe, 0, 0], TextEncoding::Utf32Le),
        (&[0, 0, 0xfe, 0xff], TextEncoding::Utf32Be),
        (&[0xef, 0xbb, 0xbf], TextEncoding::Utf8Bom),
        (&[0xff, 0xfe], TextEncoding::Utf16Le),
        (&[0xfe, 0xff], TextEncoding::Utf16Be),
    ];
    if let Some((bom, enc)) = BOMS.iter().find(|(bom, _)| head.starts_with(bom)) {
        return Some((*enc, bom.len()));
    }
    let pairs = head.len() / 2;
    if pairs >= 4 {
        let zeros = |p: usize| {
            head.iter()
                .skip(p)
                .step_by(2)
                .take(pairs)
                .filter(|b| **b == 0)
                .count()
        };
        let (even, odd) = (zeros(0), zeros(1));
        if odd * 10 >= pairs * 9 && even * 10 <= pairs {
            return Some((TextEncoding::Utf16LeNoBom, 0));
        }
        if even * 10 >= pairs * 9 && odd * 10 <= pairs {
            return Some((TextEncoding::Utf16BeNoBom, 0));
        }
    }
    Some((TextEncoding::EightBit, 0))
}

fn decode(data: &[u8], encoding: TextEncoding) -> String {
    let u16s = |f: fn([u8; 2]) -> u16| -> String {
        char::decode_utf16(data.as_chunks::<2>().0.iter().map(|c| f(*c)))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    };
    let u32s = |f: fn([u8; 4]) -> u32| -> String {
        data.as_chunks::<4>()
            .0
            .iter()
            .map(|c| char::from_u32(f(*c)).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    };
    match encoding {
        TextEncoding::EightBit | TextEncoding::Utf8Bom => {
            String::from_utf8_lossy(data).into_owned()
        }
        TextEncoding::Utf16Le | TextEncoding::Utf16LeNoBom => u16s(u16::from_le_bytes),
        TextEncoding::Utf16Be | TextEncoding::Utf16BeNoBom => u16s(u16::from_be_bytes),
        TextEncoding::Utf32Le => u32s(u32::from_le_bytes),
        TextEncoding::Utf32Be => u32s(u32::from_be_bytes),
    }
}

fn looks_like_text(raw: &[u8], text: &str, encoding: TextEncoding) -> bool {
    let (total, control) = if matches!(encoding, TextEncoding::EightBit | TextEncoding::Utf8Bom) {
        if raw.contains(&0) {
            return false;
        }
        (
            raw.len(),
            raw.iter().filter(|b| is_binary_byte(**b)).count(),
        )
    } else {
        let (mut total, mut control) = (0_usize, 0_usize);
        for c in text.chars() {
            total += 1;
            if (c.is_control() && !is_text_control(c)) || c == char::REPLACEMENT_CHARACTER {
                control += 1;
            }
        }
        (total, control)
    };
    total > 0 && control * 100 <= total
}

const fn is_text_control(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0c' | '\r' | '\x1b' | '\x1a')
}

fn read_tail<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    encoding: TextEncoding,
    bom_len: usize,
) -> Result<Vec<u8>, ParseError> {
    let unit: u64 = match encoding {
        TextEncoding::EightBit | TextEncoding::Utf8Bom => 1,
        TextEncoding::Utf32Le | TextEncoding::Utf32Be => 4,
        _ => 2,
    };
    let bom = u64::try_from(bom_len).unwrap_or(u64::MAX);
    let tail = u64::try_from(TAIL_LEN).unwrap_or(u64::MAX);
    let start = src.len().saturating_sub(tail).max(bom);
    let start = start + (unit - (start - bom) % unit) % unit;
    Ok(src.read_at(start, TAIL_LEN)?)
}

const SIGNATURE_MARKERS: [(&str, ScriptKind); 4] = [
    ("# SIG # Begin signature block", ScriptKind::PowerShell),
    ("'' SIG '' Begin signature block", ScriptKind::VbScript),
    ("// SIG // Begin signature block", ScriptKind::JScript),
    ("** SIG ** Begin signature block", ScriptKind::Wsf),
];

fn signature_marker(text: &str) -> Option<ScriptKind> {
    SIGNATURE_MARKERS
        .iter()
        .find(|(m, _)| text.contains(m))
        .map(|(_, k)| *k)
}

fn markers(text: &str, lower: &str, name: &NameInfo) -> Option<(FileKind, Confidence)> {
    let high = |kind| Some((kind, Confidence::High));
    let first_line = text
        .lines()
        .next()
        .unwrap_or_default()
        .trim_start_matches('\u{feff}');
    if let Some(interpreter) = first_line.strip_prefix("#!")
        && !interpreter.trim_start().starts_with('[')
    {
        return high(FileKind::Script(shebang(interpreter)));
    }
    let start = lower.trim_start();
    if start.starts_with("windows registry editor version 5.00") || start.starts_with("regedit4") {
        return high(FileKind::Reg);
    }
    if lower.contains("<hta:application") {
        return high(FileKind::Hta);
    }
    if lower.contains("<?php") {
        return high(FileKind::Script(ScriptKind::Php));
    }
    if lower.contains("<scriptlet")
        || (lower.contains("<component") && lower.contains("<registration"))
    {
        return high(FileKind::Script(ScriptKind::Wsc));
    }
    if lower.contains("<job") && lower.contains("<script") {
        return high(FileKind::Script(ScriptKind::Wsf));
    }
    let xsl = lower.contains("<xsl:stylesheet") || lower.contains("<xsl:transform");
    if xsl && (lower.contains(":script") || lower.contains("<script")) {
        return high(FileKind::Script(ScriptKind::Xsl));
    }
    if lower.contains("<pcsettings") && lower.contains("<deeplink") {
        return high(FileKind::Script(ScriptKind::SettingContent));
    }
    if lower.contains("[version]")
        && (lower.contains("$windows nt$") || lower.contains("$chicago$"))
    {
        return high(FileKind::Script(ScriptKind::Inf));
    }
    const HTML_TAGS: [&str; 10] = [
        "<html",
        "<!doctype html",
        "<head",
        "<body",
        "<script",
        "<svg",
        "<iframe",
        "<object",
        "<embed",
        "<img",
    ];
    (HTML_TAGS.iter().any(|tag| lower.contains(tag)) && name.is_ext(&["hta"]))
        .then_some((FileKind::Hta, Confidence::Medium))
}

fn shebang(line: &str) -> ScriptKind {
    let mut words = line.split_whitespace();
    let program = words.next().unwrap_or_default();
    let file = |path: &str| -> String {
        let base = path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        base.strip_suffix(".exe").map(str::to_owned).unwrap_or(base)
    };
    let mut base = file(program);
    if base == "env" {
        base = file(env_command(words).unwrap_or_default());
    }
    match base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
        "python" | "pypy" => ScriptKind::Python,
        "pwsh" | "powershell" => ScriptKind::PowerShell,
        "perl" => ScriptKind::Perl,
        "ruby" => ScriptKind::Ruby,
        "php" => ScriptKind::Php,
        "node" | "nodejs" | "deno" | "bun" => ScriptKind::JScript,
        _ => ScriptKind::Shell,
    }
}

fn env_command<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    const SHORT_WITH_OPERAND: [char; 4] = ['u', 'C', 'P', 'a'];
    const LONG_WITH_OPERAND: [&str; 3] = ["unset", "chdir", "argv0"];
    while let Some(word) = words.next() {
        if word == "--" {
            return words.find(|w| !w.contains('='));
        }
        if let Some(long) = word.strip_prefix("--") {
            if let Some(command) = long.strip_prefix("split-string=") {
                return Some(command);
            }
            if LONG_WITH_OPERAND.contains(&long) {
                words.next();
            }
            continue;
        }
        if let Some(cluster) = word.strip_prefix('-') {
            for (i, c) in cluster.char_indices() {
                let rest = cluster.get(i + c.len_utf8()..).unwrap_or_default();
                if c == 'S' && !rest.is_empty() {
                    return Some(rest);
                }
                if SHORT_WITH_OPERAND.contains(&c) {
                    if rest.is_empty() {
                        words.next();
                    }
                    break;
                }
            }
            continue;
        }
        if !word.contains('=') {
            return Some(word);
        }
    }
    None
}

const KEYWORDS: &[(ScriptKind, &str)] = &[
    (
        ScriptKind::PowerShell,
        "param(\0[cmdletbinding(\0write-host\0write-output\0get-childitem\0get-item\0set-item\0new-object\0invoke-\0$psscriptroot\0$env:\0-erroraction\0foreach-object\0where-object\0[string]$\0$true\0$false\0$null",
    ),
    (
        ScriptKind::Batch,
        "@echo off\0setlocal\0endlocal\0%~dp0\0%errorlevel%\0if errorlevel\0goto :\0goto end\0call :\0set /a\0set /p\0rem \0exit /b",
    ),
    (
        ScriptKind::VbScript,
        "dim \0end sub\0end function\0on error resume next\0createobject(\0wscript.echo\0wscript.shell\0msgbox\0end if\0set obj",
    ),
    (
        ScriptKind::JScript,
        "var \0new activexobject(\0function(\0function (\0===\0!==\0console.log(\0require(\0=> {\0wscript.createobject(",
    ),
    (
        ScriptKind::Python,
        "import os\0import sys\0if __name__ == '__main__'\0if __name__ == \"__main__\"\0def __init__(self\0elif \0print(\0self.\0except exception",
    ),
    (
        ScriptKind::Perl,
        "use strict;\0use warnings;\0my $\0my @\0my %\0sub {\0$_",
    ),
    (
        ScriptKind::Ruby,
        "require '\0puts \0.each do |\0attr_accessor\0end\n\0def initialize",
    ),
    (
        ScriptKind::Shell,
        "\nfi\n\0esac\0then\n\0export \0echo \"$\0${\0$(\0; do",
    ),
];

fn keywords(lower: &str) -> Option<(ScriptKind, Confidence)> {
    let mut scores: Vec<(ScriptKind, usize)> = KEYWORDS
        .iter()
        .map(|(kind, words)| {
            (
                *kind,
                words.split('\0').filter(|w| lower.contains(w)).count(),
            )
        })
        .collect();
    scores.sort_by_key(|s| std::cmp::Reverse(s.1));
    let (kind, best) = *scores.first()?;
    let runner_up = scores.get(1).map_or(0, |s| s.1);
    if best < LOW_HITS || best == runner_up {
        return None;
    }
    let confidence = if best >= MEDIUM_HITS && best >= runner_up * 2 {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    Some((kind, confidence))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shebangs_and_env_options() {
        for (line, want) in [
            ("/usr/bin/env python3", ScriptKind::Python),
            ("/usr/bin/python3.12 -u", ScriptKind::Python),
            ("/usr/bin/env -S pwsh -NoProfile", ScriptKind::PowerShell),
            ("/usr/bin/env LANG=C perl", ScriptKind::Perl),
            ("/bin/sh", ScriptKind::Shell),
            (" /usr/local/bin/node", ScriptKind::JScript),
            ("", ScriptKind::Shell),
            ("/usr/bin/env", ScriptKind::Shell),
            (r"C:\Python312\python.exe", ScriptKind::Python),
            (r"C:\tools\PWSH.EXE -File", ScriptKind::PowerShell),
            ("/usr/bin/env -S -u PYTHONPATH python3", ScriptKind::Python),
            ("/usr/bin/env -uPYTHONPATH python3", ScriptKind::Python),
            ("/usr/bin/env -iu X perl", ScriptKind::Perl),
            ("/usr/bin/env -C /tmp ruby", ScriptKind::Ruby),
            ("/usr/bin/env -P /opt/bin node", ScriptKind::JScript),
            ("/usr/bin/env --unset PERL5LIB perl", ScriptKind::Perl),
            ("/usr/bin/env --unset=PERL5LIB perl", ScriptKind::Perl),
            ("/usr/bin/env -Spython3 -u", ScriptKind::Python),
            (
                "/usr/bin/env --split-string=pwsh -NoProfile",
                ScriptKind::PowerShell,
            ),
            ("/usr/bin/env -i -- A=1 php", ScriptKind::Php),
            ("/usr/bin/env -S python3", ScriptKind::Python),
            ("/usr/bin/env -u", ScriptKind::Shell),
        ] {
            assert_eq!(shebang(line), want, "{line}");
        }
    }

    #[test]
    fn encodings_text_and_keywords() {
        assert_eq!(detect_encoding(b""), None);
        assert_eq!(
            detect_encoding(&[0xff, 0xfe, 0, 0, b'a', 0, 0, 0]),
            Some((TextEncoding::Utf32Le, 4))
        );
        assert_eq!(
            detect_encoding(&[0xff, 0xfe, b'a', 0]),
            Some((TextEncoding::Utf16Le, 2))
        );
        let le: Vec<u8> = "hello world"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let be: Vec<u8> = "hello world"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(detect_encoding(&le), Some((TextEncoding::Utf16LeNoBom, 0)));
        assert_eq!(detect_encoding(&be), Some((TextEncoding::Utf16BeNoBom, 0)));
        assert_eq!(decode(&le, TextEncoding::Utf16LeNoBom), "hello world");
        assert_eq!(decode(&[0, 0, 0, b'x', 0, 0], TextEncoding::Utf32Be), "x");
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0x7f], TextEncoding::Utf32Le),
            "\u{fffd}"
        );

        let eight = |s: &str| looks_like_text(s.as_bytes(), s, TextEncoding::EightBit);
        let noisy: String = (0..100)
            .map(|i| if i % 10 == 0 { '\x01' } else { 'a' })
            .collect();
        assert!(
            !eight("ab\0cd") && !eight(&noisy) && !eight("") && eight("line one\r\nline two\t\x1a")
        );
        assert!(looks_like_text(
            b"caf\xe9",
            "caf\u{fffd}",
            TextEncoding::EightBit
        ));
        assert!(!looks_like_text(
            &[],
            &"\u{fffd}".repeat(10),
            TextEncoding::Utf16Le
        ));

        for (src, want) in [
            (
                "@echo off\nsetlocal\nset /a x=1\ngoto :eof\nexit /b 0",
                Some((ScriptKind::Batch, Confidence::Medium)),
            ),
            (
                "dim x\nmsgbox x",
                Some((ScriptKind::VbScript, Confidence::Low)),
            ),
            ("hello world", None),
            ("print(1)", None),
        ] {
            assert_eq!(keywords(src), want, "{src}");
        }
    }
}
