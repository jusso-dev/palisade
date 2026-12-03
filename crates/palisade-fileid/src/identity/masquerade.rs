//! Renamed and masquerading binary detection.

#![forbid(unsafe_code)]

use crate::authenticode::TrustConfig;
use crate::fsctx::{KnownFolders, NormalizedPath, PathVariable, fold_case, normalize_win32};

use super::protected::{
    ExpectedDir, ExpectedSigner, ProtectedBinary, ProtectedList, original_name_key,
};
use super::record::{
    Field, FileIdentity, Masquerade, MasqueradeReason, SigningStateKind, TrustedSigner,
};

const PE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "com", "efi", "mui", "mun", "ax", "acm",
    "tsp", "ime", "winmd", "node", "pyd", "xll", "rll", "fon", "tlb", "olb",
];

const CONFUSABLES: &[(char, char)] = &[
    ('\u{0430}', 'a'),
    ('\u{0435}', 'e'),
    ('\u{043e}', 'o'),
    ('\u{0440}', 'p'),
    ('\u{0441}', 'c'),
    ('\u{0443}', 'y'),
    ('\u{0445}', 'x'),
    ('\u{0455}', 's'),
    ('\u{0456}', 'i'),
    ('\u{0458}', 'j'),
    ('\u{04bb}', 'h'),
    ('\u{0501}', 'd'),
    ('\u{0410}', 'A'),
    ('\u{0412}', 'B'),
    ('\u{0415}', 'E'),
    ('\u{041a}', 'K'),
    ('\u{041c}', 'M'),
    ('\u{041d}', 'H'),
    ('\u{041e}', 'O'),
    ('\u{0420}', 'P'),
    ('\u{0421}', 'C'),
    ('\u{0422}', 'T'),
    ('\u{0425}', 'X'),
    ('\u{0405}', 'S'),
    ('\u{0406}', 'I'),
    ('\u{0408}', 'J'),
    ('\u{03bf}', 'o'),
    ('\u{03bd}', 'v'),
    ('\u{0391}', 'A'),
    ('\u{0392}', 'B'),
    ('\u{0395}', 'E'),
    ('\u{0396}', 'Z'),
    ('\u{0397}', 'H'),
    ('\u{0399}', 'I'),
    ('\u{039a}', 'K'),
    ('\u{039c}', 'M'),
    ('\u{039d}', 'N'),
    ('\u{039f}', 'O'),
    ('\u{03a1}', 'P'),
    ('\u{03a4}', 'T'),
    ('\u{03a5}', 'Y'),
    ('\u{03a7}', 'X'),
    ('\u{04cf}', 'l'),
    ('\u{0131}', 'i'),
    ('\u{0585}', 'o'),
];

fn confusable(c: char) -> Option<char> {
    if let Some((_, latin)) = CONFUSABLES.iter().find(|(k, _)| *k == c) {
        return Some(*latin);
    }
    let code = u32::from(c);
    match code {
        0xff21..=0xff3a | 0xff41..=0xff5a => char::from_u32(code - 0xff21 + u32::from(b'A')),
        _ => None,
    }
}

const fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn code_point(c: char) -> String {
    format!("U+{:04X}", u32::from(c))
}

struct TrustView<'a> {
    trusted_signer: Option<&'a TrustedSigner>,
    trust_known: bool,
    unsigned: bool,
    trust: &'a TrustConfig,
}

impl<'a> TrustView<'a> {
    fn new(id: &'a FileIdentity, trust: &'a TrustConfig) -> Self {
        let signing = id.signing_state.computed();
        Self {
            trusted_signer: signing
                .filter(|s| s.state == SigningStateKind::Trusted)
                .and_then(|s| s.signer.as_ref()),
            trust_known: signing.is_some_and(|s| s.state != SigningStateKind::Unverified),
            unsigned: signing.is_some_and(|s| {
                matches!(
                    s.state,
                    SigningStateKind::Unsigned | SigningStateKind::Invalid
                )
            }),
            trust,
        }
    }

    fn judgeable(&self, signer: &ExpectedSigner) -> bool {
        self.unsigned || signer.checkable(self.trust)
    }

    fn vouched(&self, signer: &ExpectedSigner) -> bool {
        self.trusted_signer.is_some_and(|s| signer.matches(s))
    }
}

/// Assesses `id` for masquerading and renaming signals against `list`, `trust` and `folders`.
#[must_use]
pub fn assess(
    id: &FileIdentity,
    list: &ProtectedList,
    trust: &TrustConfig,
    folders: Option<&KnownFolders>,
) -> Masquerade {
    let mut m = Masquerade::default();
    let mut add = |reason: MasqueradeReason| {
        if !m
            .reasons
            .iter()
            .any(|r| std::mem::discriminant(r) == std::mem::discriminant(&reason))
        {
            m.reasons.push(reason);
        }
    };

    if let Some(raw) = id.path.as_deref().or(id.name_hint.as_deref()) {
        unicode_checks(raw, &mut add);
    }

    let on_disk = id.name.file_name.as_deref();
    if let Some(name) = on_disk {
        let reduced: String = name.chars().map(|c| confusable(c).unwrap_or(c)).collect();
        if reduced != name
            && list.binaries_named(&reduced).next().is_some()
            && let Some(c) = name.chars().find(|c| confusable(*c).is_some())
        {
            add(MasqueradeReason::Homoglyph {
                component: name.to_owned(),
                code_point: code_point(c),
                looks_like: confusable(c).unwrap_or(c),
            });
        }
    }
    if let (Some(host), Some(stream)) = (on_disk, id.name.stream.as_deref()) {
        add(MasqueradeReason::AlternateDataStream {
            host: host.to_owned(),
            stream: stream.to_owned(),
        });
    }

    let pe = id.pe.computed();
    if matches!(id.pe, Field::NotRequested | Field::Unavailable(_)) {
        m.unassessed.extend([
            "name_mismatch",
            "known_binary_relocated",
            "signer_impersonation",
        ]);
    }

    let ext = id.name.extension.as_deref().unwrap_or_default();
    match (id.kind.computed(), on_disk) {
        (Some(k), Some(_)) => {
            let content = match &k.script_kind {
                Some(script) => format!("script:{script}"),
                None => k.content_kind.clone(),
            };
            let deceptive = k.executable_content
                && matches!(k.mismatch_severity.as_str(), "suspicious" | "critical")
                && k.extension_kind != content;
            let pe_elsewhere =
                (pe.is_some() || k.content_kind == "pe") && !PE_EXTENSIONS.contains(&ext);
            if deceptive || pe_elsewhere {
                add(MasqueradeReason::ExtensionMismatch {
                    extension: ext.to_owned(),
                    content_kind: k.content_kind.clone(),
                });
            }
        }
        (None, Some(_)) => m.unassessed.push("extension_mismatch"),
        (_, None) => {}
    }

    let tv = TrustView::new(id, trust);
    if let Some(pe) = pe {
        if on_disk.is_none() && pe.version.is_some() {
            m.unassessed.push("name_mismatch");
        }
        if let (Some(name), Some(v)) = (on_disk, pe.version.as_ref())
            && name_mismatch(
                name,
                v.original_file_name.as_deref(),
                v.internal_name.as_deref(),
            )
        {
            add(MasqueradeReason::NameMismatch {
                on_disk: name.to_owned(),
                original_file_name: v.original_file_name.clone(),
                internal_name: v.internal_name.clone(),
            });
        }

        if let Some(v) = pe.version.as_ref() {
            if let Some(original) = v.original_file_name.as_deref() {
                let claimed: Vec<&ProtectedBinary> = list.binaries_named(original).collect();
                if !claimed.is_empty() {
                    m.claims_protected = Some(original.to_owned());
                    if !tv.trust_known {
                        m.unassessed.push("known_binary_relocated");
                    } else if let Some(binary) = claimed.iter().find(|b| tv.vouched(&b.signer)) {
                        let renamed = on_disk.is_some_and(|n| {
                            !binary
                                .file_names
                                .iter()
                                .any(|f| fold_case(f) == fold_case(n.trim_end_matches(['.', ' '])))
                        });
                        let moved = match located(id, binary, folders) {
                            Some(inside) => !inside,
                            None => {
                                if !binary.expected_dirs.is_empty() {
                                    m.unassessed.push("known_binary_location");
                                }
                                false
                            }
                        };
                        if renamed || moved {
                            add(MasqueradeReason::KnownBinaryRelocated {
                                binary: original.to_owned(),
                                renamed,
                                moved,
                            });
                        }
                    } else if !claimed.iter().any(|b| tv.judgeable(&b.signer)) {
                        m.unassessed.push("known_binary_relocated");
                    } else {
                        add(MasqueradeReason::ProtectedNameClaimed {
                            binary: original.to_owned(),
                        });
                    }
                }
            }
            if !list.vendors.is_empty() {
                if tv.trust_known {
                    for (field, value) in [
                        ("company_name", v.company_name.as_deref()),
                        ("product_name", v.product_name.as_deref()),
                    ] {
                        let Some(value) = value else { continue };
                        for vendor in &list.vendors {
                            let claims = vendor.names.iter().find(|n| contains_word(value, n));
                            let vouched = tv.vouched(&vendor.signer);
                            if claims.is_some() && !vouched && !tv.judgeable(&vendor.signer) {
                                m.unassessed.push("signer_impersonation");
                                continue;
                            }
                            if let (Some(name), false) = (claims, vouched) {
                                add(MasqueradeReason::SignerImpersonation {
                                    vendor: name.clone(),
                                    field,
                                });
                            }
                        }
                    }
                } else if v.company_name.is_some() || v.product_name.is_some() {
                    m.unassessed.push("signer_impersonation");
                }
            }
        }
    }

    non_pe_claims(
        id,
        list,
        &tv,
        &mut m.unassessed,
        &mut m.claims_protected,
        &mut add,
    );
    m.unassessed.sort_unstable();
    m.unassessed.dedup();
    m.score = score(&m.reasons);
    m
}

fn non_pe_claims(
    id: &FileIdentity,
    list: &ProtectedList,
    tv: &TrustView<'_>,
    unassessed: &mut Vec<&'static str>,
    claims_protected: &mut Option<String>,
    add: &mut impl FnMut(MasqueradeReason),
) {
    let content = id.kind.computed().map(|k| k.content_kind.as_str());
    let installer = matches!(content, Some("msi" | "msp" | "mst" | "msm"));
    let package = matches!(
        content,
        Some("msix" | "appx" | "msix_bundle" | "appx_bundle")
    );
    if !list.vendors.is_empty()
        && ((installer && !id.installer.is_computed()) || (package && !id.package.is_computed()))
    {
        unassessed.push("signer_impersonation");
    }
    let signed = id
        .signing_state
        .computed()
        .is_some_and(|s| s.embedded == super::record::EmbeddedState::Valid);
    if id.kind.computed().is_some_and(|k| k.script_kind.is_some())
        && signed
        && !id.script.is_computed()
    {
        unassessed.push("known_binary_relocated");
    }

    let script_original = id
        .script
        .computed()
        .and_then(|s| s.signed_metadata.as_ref())
        .and_then(|m| m.original_filename.as_deref());
    if let Some(original) = script_original
        && list.binaries_named(original).next().is_some()
    {
        *claims_protected = Some(original.to_owned());
        add(MasqueradeReason::ProtectedNameClaimed {
            binary: original.to_owned(),
        });
    }

    let pairs: [(&'static str, Option<&str>); 2] = if let Some(i) = id.installer.computed() {
        [
            ("manufacturer", i.manufacturer.as_deref()),
            ("product_name", i.product_name.as_deref()),
        ]
    } else if let Some(p) = id.package.computed() {
        [
            (
                "publisher_display_name",
                p.publisher_display_name.as_deref(),
            ),
            ("display_name", p.display_name.as_deref()),
        ]
    } else {
        [("", None), ("", None)]
    };
    for (field, value) in pairs.into_iter().filter_map(|(f, v)| v.map(|v| (f, v))) {
        for vendor in &list.vendors {
            let Some(name) = vendor.names.iter().find(|n| contains_word(value, n)) else {
                continue;
            };
            if tv.vouched(&vendor.signer) {
                continue;
            }
            if tv.trust_known && tv.judgeable(&vendor.signer) {
                add(MasqueradeReason::SignerImpersonation {
                    vendor: name.clone(),
                    field,
                });
            } else {
                unassessed.push("signer_impersonation");
            }
        }
    }
}

const fn weight(reason: &MasqueradeReason) -> u16 {
    match reason {
        MasqueradeReason::KnownBinaryRelocated { renamed: true, .. }
        | MasqueradeReason::ProtectedNameClaimed { .. } => 70,
        MasqueradeReason::SignerImpersonation { .. } | MasqueradeReason::BidiControl { .. } => 60,
        MasqueradeReason::DoubleExtension { .. } | MasqueradeReason::AlternateDataStream { .. } => {
            50
        }
        MasqueradeReason::KnownBinaryRelocated { .. } | MasqueradeReason::Homoglyph { .. } => 40,
        MasqueradeReason::ExtensionMismatch { .. }
        | MasqueradeReason::TrailingDotOrSpace { .. } => 30,
        MasqueradeReason::NameMismatch { .. } => 20,
    }
}

fn score(reasons: &[MasqueradeReason]) -> u8 {
    let total: u16 = reasons.iter().map(weight).sum();
    u8::try_from(total.min(100)).unwrap_or(100)
}

fn unicode_checks(raw: &str, add: &mut impl FnMut(MasqueradeReason)) {
    let mut components: Vec<&str> = super::record::without_drive(raw)
        .split(['\\', '/'])
        .filter(|c| !c.is_empty() && *c != "." && *c != ".." && *c != "?")
        .collect();
    let mut names: Vec<&str> = Vec::new();
    if let Some(last) = components.pop() {
        let (host, stream) =
            super::record::split_stream(super::record::without_default_stream(last));
        names.extend(host);
        names.extend(stream);
        components.extend(names.iter().copied());
    }
    for component in &components {
        if let Some(c) = component.chars().find(|c| is_bidi_control(*c)) {
            add(MasqueradeReason::BidiControl {
                component: (*component).to_owned(),
                code_point: code_point(c),
            });
        }
        let mixed = component.split('.').find_map(|label| {
            label
                .chars()
                .any(|c| c.is_ascii_alphabetic())
                .then(|| label.chars().find_map(|c| confusable(c).map(|l| (c, l))))?
        });
        if let Some((c, latin)) = mixed {
            add(MasqueradeReason::Homoglyph {
                component: (*component).to_owned(),
                code_point: code_point(c),
                looks_like: latin,
            });
        }
        if component.ends_with([' ', '.']) {
            add(MasqueradeReason::TrailingDotOrSpace {
                name: (*component).to_owned(),
            });
        }
    }
    for name in names {
        if crate::filetype::is_double_extension(std::ffi::OsStr::new(name)) {
            add(MasqueradeReason::DoubleExtension {
                name: name.to_owned(),
            });
        }
    }
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let (hay, needle) = (
        crate::pe::NormalizedName::new(haystack),
        crate::pe::NormalizedName::new(needle),
    );
    let (hay, needle) = (hay.folded(), needle.folded());
    if needle.is_empty() {
        return false;
    }
    hay.match_indices(needle).any(|(at, m)| {
        let before = hay.get(..at).and_then(|s| s.chars().next_back());
        let after = hay.get(at + m.len()..).and_then(|s| s.chars().next());
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

fn name_mismatch(on_disk: &str, original: Option<&str>, internal: Option<&str>) -> bool {
    let key_or_plain = |s: &str| {
        let k = stem_parts(s).0;
        if k.is_empty() { plain_stem(s) } else { k }
    };
    let disk = key_or_plain(on_disk);
    if disk.is_empty() {
        return false;
    }
    let non_blank: Vec<String> = [original, internal]
        .into_iter()
        .flatten()
        .map(original_name_key)
        .filter(|n| !n.trim().is_empty())
        .collect();
    let claimed: Vec<String> = non_blank
        .iter()
        .map(|n| key_or_plain(n))
        .filter(|k| !k.is_empty())
        .collect();
    if claimed.is_empty() || claimed.contains(&disk) || claimed.contains(&plain_stem(on_disk)) {
        return false;
    }
    !(is_installer_name(on_disk) && non_blank.iter().all(|n| is_installer_name(n)))
}

fn plain_stem(name: &str) -> String {
    let folded = fold_case(name.trim().trim_end_matches(['.', ' ']));
    super::record::split_extension(&folded)
        .map_or(folded.as_str(), |(s, _)| s)
        .to_owned()
}

fn is_installer_name(name: &str) -> bool {
    stem_parts(name).1
}

fn stem_parts(name: &str) -> (String, bool) {
    let mut installer = false;
    let folded = fold_case(name.trim().trim_end_matches(['.', ' ']));
    let mut s = super::record::split_extension(&folded).map_or(folded.as_str(), |(stem, _)| stem);
    loop {
        let before = s;
        s = s.trim_end_matches([' ', '.', '_', '-']);
        if let Some((t, i)) = s
            .strip_suffix(')')
            .and_then(|t| t.rfind('(').map(|i| (t, i)))
            && t.get(i + 1..)
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        {
            s = t.get(..i).unwrap_or_default();
        }
        for tag in ["AMD64", "ARM64", "WIN64", "WIN32", "X64", "X86", "64", "32"] {
            if let Some(t) = s.strip_suffix(tag) {
                s = t;
                break;
            }
        }
        let version_start = s
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_digit() || *c == '.' || *c == '_')
            .last()
            .map(|(i, _)| i);
        if let Some(i) = version_start
            && s.get(i..)
                .is_some_and(|v| v.bytes().any(|b| b.is_ascii_digit()))
        {
            s = s.get(..i).unwrap_or_default();
            s = s.strip_suffix('V').unwrap_or(s);
        }
        for word in ["INSTALLER", "INSTALL", "SETUP"] {
            if let Some(t) = s.strip_suffix(word) {
                s = t;
                installer = true;
                break;
            }
        }
        if s == before {
            break;
        }
    }
    (s.to_owned(), installer)
}

fn located(
    id: &FileIdentity,
    binary: &ProtectedBinary,
    folders: Option<&KnownFolders>,
) -> Option<bool> {
    let folders = folders?;
    if binary.expected_dirs.is_empty() {
        return None;
    }
    let parent = id.fs.path.computed()?.rule_path()?.parent()?.ok()?;
    if !parent.short_name_candidates().is_empty() {
        return None;
    }
    let parent_key = parent.case_folded();
    let mut all_resolved = true;
    for dir in &binary.expected_dirs {
        let bases = folders_for(folders, dir.variable);
        if bases.is_empty() {
            all_resolved = false;
        }
        for base in bases {
            match expected_key(base, dir) {
                Some(k) if k == parent_key => return Some(true),
                Some(_) => {}
                None => all_resolved = false,
            }
        }
    }
    all_resolved.then_some(false)
}

fn expected_key(base: &NormalizedPath, dir: &ExpectedDir) -> Option<String> {
    if !base.short_name_candidates().is_empty() {
        return None;
    }
    let mut text = base.to_win32_string();
    for part in &dir.below {
        if !text.ends_with('\\') {
            text.push('\\');
        }
        text.push_str(part);
    }
    normalize_win32(&text).ok().map(|p| p.case_folded())
}

fn folders_for(f: &KnownFolders, v: PathVariable) -> &[NormalizedPath] {
    match v {
        PathVariable::OsDrive => &f.os_drive,
        PathVariable::WinDir => &f.windir,
        PathVariable::System32 => &f.system32,
        PathVariable::ProgramFiles => &f.program_files,
        PathVariable::ProgramData => &f.program_data,
        PathVariable::UserProfile => &f.user_profile,
        PathVariable::AppData => &f.app_data,
        PathVariable::LocalAppData => &f.local_app_data,
        PathVariable::Temp => &f.temp,
        PathVariable::Removable | PathVariable::Hot | PathVariable::Network => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confusables_word_match_and_score() {
        for (c, expected) in [
            ('\u{04cf}', Some('l')),
            ('\u{0131}', Some('i')),
            ('\u{0585}', Some('o')),
            ('\u{ff41}', Some('a')),
            ('\u{ff3a}', Some('Z')),
            ('a', None),
        ] {
            assert_eq!(confusable(c), expected, "{c:?}");
        }
        assert!(contains_word("Example  Org Corporation", "example org"));
        assert!(!contains_word("Examples Organisation", "Example Org"));
        assert!(!contains_word("anything", ""));
        let reasons = vec![
            MasqueradeReason::ProtectedNameClaimed { binary: "a".into() },
            MasqueradeReason::BidiControl {
                component: "c".into(),
                code_point: "U+202E".into(),
            },
        ];
        assert_eq!(score(&reasons), 100);
        assert_eq!(score(&[]), 0);
    }

    #[test]
    fn name_mismatch_and_installer_rules() {
        for (disk, orig, int, expected) in [
            ("product-setup.exe", Some("SETUP.EXE.MUI"), None, false),
            ("notepad.exe", Some("NOTEPAD.EXE.MUI"), None, false),
            ("notepad.exe", Some("Notepad.exe.mui"), None, false),
            ("Notepad.EXE", Some("NOTEPAD.EXE.MUI"), None, false),
            ("explorer.exe", Some("EXPLORER.EXE.MUI"), None, false),
            ("shell32.dll", Some("SHELL32.DLL.MUI"), None, false),
            ("calc.exe", Some("NOTEPAD.EXE.MUI"), None, true),
            ("notepad.exe", Some("NOTEPAD.MUI.EXE"), None, true),
            ("notepad.exe.mui", Some("CALC.EXE.MUI"), None, true),
            ("powershell.exe", Some("PowerShell.EXE"), None, false),
            ("tool-0.81.exe", Some("Tool.exe"), None, false),
            ("tool_x64.exe", Some("tool.exe"), None, false),
            ("tool64.exe", Some("tool.exe"), None, false),
            ("Tool (1).exe", Some("tool.exe"), None, false),
            ("toolv2.exe", Some("tool.exe"), None, false),
            ("setup.exe", Some("ProductInstaller.exe"), None, false),
            ("product-setup-1.2.exe", Some("product.exe"), None, false),
            (
                "notepad.exe",
                Some("PowerShell.EXE"),
                Some("POWERSHELL"),
                true,
            ),
            (
                "powershell.exe",
                Some("other.exe"),
                Some("POWERSHELL"),
                false,
            ),
            ("x.exe", None, None, false),
            ("1234.exe", Some("tool.exe"), None, true),
            ("notepad.exe", Some("PowerShell.EXE"), Some(""), true),
            ("notepad.exe", Some(" "), Some("POWERSHELL"), true),
            ("notepad.exe", Some(""), Some("  "), false),
            ("svchost.exe", Some("setup.exe"), None, true),
            ("notepad.exe", Some("64.exe"), None, true),
            ("setup.exe", Some("setup.exe"), None, false),
            ("setup.exe", Some("InstallUtil.exe"), None, true),
            (
                "product-setup.exe",
                Some("ProductInstaller.exe"),
                None,
                false,
            ),
            ("product-setup_x64.exe", Some("setup.exe"), None, false),
            ("setup.exe", Some("64.exe"), None, true),
            ("1234.exe", Some("ProductInstaller.exe"), None, true),
            ("9999.exe", Some("1234.exe"), None, true),
            ("x86.exe", Some("64.exe"), None, true),
            ("x64.exe", Some("setup.exe"), None, true),
            ("v2.exe", Some("1234.exe"), None, true),
        ] {
            assert_eq!(
                name_mismatch(disk, orig, int),
                expected,
                "{disk} vs {orig:?}/{int:?}"
            );
        }
        for (name, inst) in [
            ("setup.exe", true),
            ("ProductInstaller.exe", true),
            ("product-setup_x64.exe", true),
            ("InstallUtil.exe", false),
            ("64.exe", false),
            ("1234.exe", false),
        ] {
            assert_eq!(is_installer_name(name), inst, "{name}");
        }
    }

    #[test]
    fn unicode_and_shape() {
        let check = |path: &str| {
            let mut found = Vec::new();
            unicode_checks(path, &mut |r| found.push(r));
            found
        };
        assert!(
            matches!(check("C:\\Users\\a\\invoice\u{202e}fdp.exe").as_slice(), [MasqueradeReason::BidiControl { code_point, .. }] if code_point == "U+202E")
        );
        assert!(matches!(
            check("C:\\t\\ex\u{0430}mple.exe").as_slice(),
            [MasqueradeReason::Homoglyph {
                looks_like: 'a',
                ..
            }]
        ));
        assert!(matches!(
            check("C:\\t\\ex\u{0430}mple.tar.gz").as_slice(),
            [MasqueradeReason::Homoglyph { .. }]
        ));
        for clean in [
            "C:\\t\\\u{043e}\u{0442}\u{0447}\u{0435}\u{0442}.tar.gz",
            "C:\\t\\\u{043e}\u{0442}\u{0447}\u{0435}\u{0442}.exe",
            "C:\\t\\.pdf.exe",
            "C:\u{043e}\u{0442}\u{0447}\u{0435}\u{0442}.exe",
            "C:\\t\\archive.tar.gz",
            "C:\\t\\v1.2.exe",
        ] {
            assert!(check(clean).is_empty(), "{clean}");
        }
        for dbl in [
            "C:\\t\\invoice.pdf   .exe",
            "C:\\t\\invoice.pdf..exe",
            "C:\\t\\invoice.pdf. .exe",
            "C:\\t\\photos.zip.exe",
            "C:\\t\\report.txt.ps1",
            "C:\\t\\invoice.pdf.exe::$DATA",
        ] {
            let found = check(dbl);
            assert!(
                found
                    .iter()
                    .any(|r| matches!(r, MasqueradeReason::DoubleExtension { .. })),
                "{dbl}: {found:?}"
            );
        }
        for trail in ["C:\\t\\run.exe. ::$DATA", "C:\\t\\run.exe. "] {
            assert!(
                matches!(
                    check(trail).as_slice(),
                    [MasqueradeReason::TrailingDotOrSpace { .. }]
                ),
                "{trail}"
            );
        }
    }
}
