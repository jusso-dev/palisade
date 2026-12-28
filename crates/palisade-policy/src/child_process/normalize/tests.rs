//! Command-line normaliser tests (#175).

use proptest::prelude::*;

use super::*;

fn parse(line: &str) -> LaunchCommandLine {
    LaunchCommandLine::parse(line, None)
}

#[test]
fn switch_prefixes_are_canonical_for_known_binaries() {
    for line in [
        "certutil -urlcache -f http://x/a out.exe",
        "certutil /urlcache /f http://x/a out.exe",
        "CERTUTIL.EXE \u{2013}urlcache \u{2014}f http://x/a out.exe",
        r#""C:\Windows\System32\certutil.exe" --urlcache -f http://x/a out.exe"#,
    ] {
        let l = parse(line);
        assert_eq!(l.image(), "certutil", "{line}");
        assert_eq!(
            l.canonical_folded(),
            "certutil -urlcache -f http://x/a out.exe",
            "{line}"
        );
        assert_eq!(l.switches()[0].name, "urlcache");
    }
}

#[test]
fn switch_values_keep_their_case_and_separator() {
    let l = parse("regsvr32 /s /n /u /i:HTTP://x/a.sct scrobj.dll");
    let sw: Vec<String> = l.switches().iter().map(Switch::token).collect();
    assert_eq!(sw, ["-s", "-n", "-u", "-i:HTTP://x/a.sct"]);
    assert_eq!(
        l.canonical(),
        "regsvr32 -s -n -u -i:HTTP://x/a.sct scrobj.dll"
    );
}

#[test]
fn unknown_binaries_keep_their_slashes() {
    let l = parse("tool.exe /urlcache -x");
    assert!(l.switches().is_empty());
    assert_eq!(l.canonical(), "tool /urlcache -x");
}

#[test]
fn paths_are_not_switches() {
    let l = parse(r"msiexec /i C:\x\a.msi /qn");
    assert_eq!(l.canonical(), r"msiexec -i C:\x\a.msi -qn");
    let l = parse("certutil -decode /tmp/a /tmp/b");
    assert_eq!(l.tokens(), ["-decode", "/tmp/a", "/tmp/b"]);
}

#[test]
fn powershell_parameters_get_their_full_name() {
    for line in [
        "powershell -e SQBFAFgA",
        "powershell -enc SQBFAFgA",
        "powershell /EncodedCommand SQBFAFgA",
        "pwsh.exe -ec SQBFAFgA",
        "powershell \u{2013}eNc SQBFAFgA",
    ] {
        let l = parse(line);
        assert_eq!(l.switches()[0].name, "encodedcommand", "{line}");
        assert!(
            l.canonical_folded().contains("-encodedcommand sqbfafga"),
            "{line}"
        );
    }
}

#[test]
fn cmd_carets_and_empty_quotes_are_removed() {
    let l = LaunchCommandLine::parse("c^m^d /c p^o^w^e^r^s^h^e^l^l -c whoami", Some("cmd.exe"));
    assert_eq!(l.image(), "cmd");
    assert_eq!(l.segments().len(), 1);
    assert_eq!(l.segments()[0].image(), "powershell");
    let l = parse(r#"cmd.exe /c pow""ershell -nop -c x"#);
    assert_eq!(l.segments()[0].image(), "powershell");
}

#[test]
fn cmd_segments_split_on_operators_outside_quotes() {
    let l = parse(
        r#"cmd /c "whoami & net user && certutil -urlcache -f http://x a | findstr "a&b" ^& x""#,
    );
    let images: Vec<&str> = l.segments().iter().map(LaunchCommandLine::image).collect();
    assert_eq!(images, ["whoami", "net", "certutil", "findstr"]);
    assert_eq!(l.segments()[3].tokens(), ["a&b", "&", "x"]);
    assert!(
        l.segments()[2]
            .canonical_folded()
            .starts_with("certutil -urlcache")
    );
}

#[test]
fn cmd_without_run_switch_has_no_segments() {
    assert!(parse("cmd.exe").segments().is_empty());
    assert!(parse("cmd.exe /q").segments().is_empty());
    // `/c` must not be found inside the program name.
    assert!(parse(r#""C:\a /c\cmd.exe""#).segments().is_empty());
}

#[test]
fn cmd_nesting_is_bounded() {
    let mut line = "whoami".to_owned();
    for _ in 0..(MAX_NESTING + 3) {
        line = format!("cmd /c {line}");
    }
    let l = parse(&line);
    assert!(l.launches().len() <= MAX_NESTING + 1);
}

#[test]
fn segments_are_bounded() {
    let line = format!("cmd /c {}", "a&".repeat(100));
    assert_eq!(parse(&line).segments().len(), MAX_SEGMENTS);
}

#[test]
fn image_hint_wins_over_argv0() {
    let l = LaunchCommandLine::parse(
        "notepad.exe -urlcache",
        Some(r"C:\Windows\System32\certutil.exe"),
    );
    assert_eq!(l.image(), "certutil");
    assert_eq!(l.image_name(), "certutil.exe");
    assert_eq!(l.switches()[0].name, "urlcache");
}

#[test]
fn long_lines_are_truncated() {
    let line = format!("certutil {}", "a".repeat(MAX_COMMAND_LINE_CHARS));
    let l = parse(&line);
    assert!(l.truncated());
    assert_eq!(l.raw(), line);
}

#[test]
fn empty_input() {
    let l = parse("");
    assert_eq!(l.image(), "");
    assert!(l.tokens().is_empty());
    assert!(l.segments().is_empty());
}

#[test]
fn encoded_command_is_decoded_by_the_shared_parser() {
    // "whoami" in UTF-16LE.
    let l = parse("powershell -enc dwBoAG8AYQBtAGkA");
    assert_eq!(l.base().decoded_text.as_deref(), Some("whoami"));
}

#[test]
fn powershell_inline_parameter_values() {
    let l = parse("powershell -ExecutionPolicy:Bypass -NoProfile -File: x.ps1");
    let sw: Vec<(&str, Option<&str>)> = l
        .switches()
        .iter()
        .map(|s| (s.name.as_str(), s.value.as_deref()))
        .collect();
    assert_eq!(
        sw,
        [
            ("executionpolicy", Some("Bypass")),
            ("noprofile", None),
            ("file", None),
        ]
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Never panics on arbitrary input; the work and output are bounded.
    #[test]
    fn never_panics_and_stays_bounded(line in "\\PC{0,256}") {
        let l = parse(&line);
        prop_assert!(l.tokens().len() <= line.len() + 1);
        prop_assert!(l.launches().len() <= 1 + MAX_SEGMENTS * (MAX_NESTING + 1) * MAX_SEGMENTS);
    }

    /// cmd-flavoured input: carets, quotes, operators.
    #[test]
    fn cmd_like_input(body in "[a-z ^\"&|/\\-]{0,128}") {
        let l = parse(&format!("cmd /c {body}"));
        prop_assert!(l.segments().len() <= MAX_SEGMENTS);
        for seg in l.launches() {
            prop_assert_eq!(seg.canonical_folded(), seg.canonical().to_lowercase());
        }
    }

    /// `/x` and `-x` give the same canonical form for known binaries.
    #[test]
    fn slash_and_dash_agree(names in proptest::collection::vec("[a-z]{1,10}", 0..6)) {
        let dash: Vec<String> = names.iter().map(|n| format!("-{n}")).collect();
        let slash: Vec<String> = names.iter().map(|n| format!("/{n}")).collect();
        let a = parse(&format!("certutil {}", dash.join(" ")));
        let b = parse(&format!("certutil {}", slash.join(" ")));
        prop_assert_eq!(a.canonical(), b.canonical());
    }

    /// Normalisation is idempotent on the canonical text.
    #[test]
    fn canonical_is_a_fixed_point(names in proptest::collection::vec("[a-z]{1,8}", 0..6)) {
        let line = format!("certutil /{}", names.join(" /"));
        let once = parse(&line);
        let twice = parse(once.canonical());
        prop_assert_eq!(once.canonical(), twice.canonical());
    }
}

// --- Review regressions (#632) -------------------------------------------------

#[test]
fn cmd_keeps_text_after_the_closing_quote() {
    let l = parse(
        r#"cmd /d /c "C:\Program Files\Vendor\host.exe" a \\.\pipe\x.nativeMessaging & powershell -c whoami"#,
    );
    let images: Vec<&str> = l.segments().iter().map(LaunchCommandLine::image).collect();
    assert_eq!(images, ["host", "powershell"]);
    // `cmd /c "a b" c` (not one executable path): the outer quotes go,
    // the tail stays.
    let l = parse(r#"cmd /c "whoami & net user" & certutil -urlcache"#);
    let images: Vec<&str> = l.segments().iter().map(LaunchCommandLine::image).collect();
    assert_eq!(images, ["whoami", "net", "certutil"]);
}

#[test]
fn cmd_keeps_a_lone_quoted_executable_path() {
    // Exactly two quotes around an executable path with a space: kept, so
    // the path is one argument.
    let l = parse(r#"cmd /c "C:\Program Files\Vendor\tool.exe""#);
    assert_eq!(l.segments().len(), 1);
    assert_eq!(l.segments()[0].image_name(), "tool.exe");
    // No space inside: the quotes go.
    let l = parse(r#"cmd /c "C:\Tools\tool.exe""#);
    assert_eq!(l.segments()[0].image_name(), "tool.exe");
    // A special character inside: the quotes go, and it splits.
    let l = parse(r#"cmd /c "C:\Program Files\a.exe & b.exe""#);
    let images: Vec<&str> = l.segments().iter().map(LaunchCommandLine::image).collect();
    assert_eq!(images, ["program", "b"]);
    // Not an executable name: the quotes go.
    let l = parse(r#"cmd /c "C:\Program Files\notes.txt""#);
    assert_ne!(l.segments()[0].image_name(), "notes.txt");
    // An unpaired quote is left alone.
    assert_eq!(parse(r#"cmd /c "whoami"#).segments()[0].image(), "whoami");
}

#[test]
fn dropped_segments_are_recorded() {
    let within = format!("cmd /c {}", "a&".repeat(MAX_SEGMENTS - 1) + "a");
    let l = parse(&within);
    assert_eq!(l.segments().len(), MAX_SEGMENTS);
    assert!(!l.segments_truncated());
    let over = format!("cmd /c {}", "a&".repeat(MAX_SEGMENTS) + "a");
    let l = parse(&over);
    assert_eq!(l.segments().len(), MAX_SEGMENTS);
    assert!(l.segments_truncated());
    // Through an operator at the end, too.
    let over_amp = format!("cmd /c {}", "a&".repeat(MAX_SEGMENTS + 1));
    assert!(parse(&over_amp).segments_truncated());
    // Not a `cmd`: nothing to drop.
    assert!(!parse(&format!("tool {}", "a&".repeat(40))).segments_truncated());
}

#[test]
fn nesting_past_the_cap_is_recorded() {
    let mut line = "whoami".to_owned();
    for _ in 0..MAX_NESTING {
        line = format!("cmd /c {line}");
    }
    assert!(!parse(&line).segments_truncated(), "at the cap");
    let deeper = format!("cmd /c {line}");
    assert!(parse(&deeper).segments_truncated(), "past the cap");
    // A bare `cmd` at the cap runs nothing.
    let mut bare = "cmd".to_owned();
    for _ in 0..MAX_NESTING {
        bare = format!("cmd /c {bare}");
    }
    assert!(!parse(&bare).segments_truncated());
}

#[test]
fn a_cut_cmd_line_is_recorded() {
    let line = format!("cmd /c whoami & {}", "a".repeat(MAX_COMMAND_LINE_CHARS));
    let l = parse(&line);
    assert!(l.truncated());
    assert!(l.segments_truncated());
}

#[test]
fn cmd_compact_and_chained_switches_are_parsed() {
    for line in [
        "cmd.exe/c whoami",
        r#""C:\Windows\System32\cmd.exe"/c whoami"#,
        "cmd/k whoami",
        "cmd /q/c whoami",
        "cmd /d/c whoami",
        "cmd /s/c whoami",
        "cmd /e:on/c whoami",
        "cmd /a /u /q/d/r whoami",
        r#"cmd.exe/c"whoami""#,
        "C:/Windows/System32/cmd.exe /c whoami",
        "C:/Windows/System32/cmd.exe/c whoami",
    ] {
        let parsed = parse(line);
        assert_eq!(
            parsed.segments().len(),
            1,
            "expected 1 segment for `{line}`, got {:?}",
            parsed.segments()
        );
        assert_eq!(parsed.segments()[0].image(), "whoami", "line: `{line}`");
    }

    // Nested compact cmd switch inside cmd /c is also unwrapped.
    let nested = parse("cmd /c cmd.exe/c whoami");
    assert_eq!(nested.segments().len(), 1);
    assert_eq!(nested.segments()[0].image(), "cmd");
    assert_eq!(nested.segments()[0].segments().len(), 1);
    assert_eq!(nested.segments()[0].segments()[0].image(), "whoami");

    // A chained first switch and a command that runs into `/c` still count.
    for line in ["cmd /c cmd/q/c whoami", "cmd /c cmd/cwhoami"] {
        let nested = parse(line);
        assert_eq!(nested.segments()[0].image(), "cmd", "line: `{line}`");
        assert_eq!(
            nested.segments()[0].segments()[0].image(),
            "whoami",
            "line: `{line}`"
        );
    }

    // A folder called `cmd` before the image is not the image.
    let folder = parse("C:/cmd/cmd.exe/c whoami");
    assert_eq!(folder.image(), "cmd");
    assert_eq!(folder.segments().len(), 1);
    assert_eq!(folder.segments()[0].image(), "whoami");
    let hinted = LaunchCommandLine::parse(
        r#""C:/cmd"/cmd.exe /c whoami"#,
        Some(r"C:\Windows\System32\cmd.exe"),
    );
    assert_eq!(hinted.image(), "cmd");

    // Non-switch paths containing `/c` after argv[0] are not misread as `/c`.
    let non_switch = parse("cmd some/path/cool.bat");
    assert!(non_switch.segments().is_empty());
}

#[test]
fn a_folder_called_cmd_does_not_hide_the_program_in_it() {
    for (line, image) in [
        (r#"cmd /c "C:/tools/cmd/tool.exe" --x"#, "tool"),
        ("cmd /c C:/tools/cmd/tool.exe --x", "tool"),
        (r#"cmd /c "C:/tools/cmd/crack.exe" --x"#, "crack"),
        ("cmd /c C:/tools/cmd/crack.exe --x", "crack"),
        (r#"cmd /c "C:/tools/cmd.exe/tool.exe" --x"#, "tool"),
        ("cmd /c C:/tools/cmd.exe/crack.exe --x", "crack"),
        ("cmd /c cmd/tool.exe", "tool"),
    ] {
        let parsed = parse(line);
        assert_eq!(parsed.segments().len(), 1, "line: `{line}`");
        assert_eq!(parsed.segments()[0].image(), image, "line: `{line}`");
    }

    assert_eq!(super::run_switch_end("   "), None);
    assert!(super::run_switch_end("   cmd /c whoami").is_some());
    for line in [r#""cmd".exe /c whoami"#, r#"cmd /d"foo"/c whoami"#] {
        let parsed = parse(line);
        assert_eq!(parsed.segments().len(), 1, "line: `{line}`");
        assert_eq!(parsed.segments()[0].image(), "whoami", "line: `{line}`");
    }
}
