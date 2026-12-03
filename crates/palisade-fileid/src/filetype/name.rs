//! Filename extension parsing, bidi detection, and double-extension checks.

#![forbid(unsafe_code)]

use std::ffi::OsStr;

use super::{ExtensionKind, FileKind, PeSubKind, ScriptKind};

const MAX_EXTENSION_LEN: usize = 32;
const TRAILING: [char; 2] = ['.', ' '];

#[derive(Debug, Clone, Default)]
pub(super) struct NameInfo {
    pub(super) extension: Option<String>,
    pub(super) long_extension: bool,
    pub(super) previous_extension: Option<String>,
    pub(super) bidi_control: bool,
}

const fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn split_extension(name: &str) -> Option<(&str, &str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty()).then_some((stem, ext))
}

impl NameInfo {
    pub(super) fn parse(name: &OsStr) -> Self {
        let name = name.to_string_lossy();
        let path = match name.as_bytes() {
            [drive, b':', ..] if drive.is_ascii_alphabetic() => name.get(2..).unwrap_or_default(),
            _ => &name,
        };
        let component = path.rsplit(['/', '\\']).next().unwrap_or_default();
        let bidi_control = component.chars().any(is_bidi_control);
        let base = component.split(':').next().unwrap_or_default();
        let mut info = Self {
            bidi_control,
            ..Self::default()
        };
        let Some((stem, ext)) = split_extension(base.trim_end_matches(TRAILING)) else {
            return info;
        };
        let ext = ext.to_ascii_lowercase();
        if ext.is_empty() {
            return info;
        }
        if ext.len() > MAX_EXTENSION_LEN {
            info.long_extension = true;
            return info;
        }
        info.extension = Some(ext);
        info.previous_extension = split_extension(stem.trim_end_matches(TRAILING))
            .map(|(_, prev)| prev.to_ascii_lowercase())
            .filter(|p| !p.is_empty() && p.len() <= MAX_EXTENSION_LEN);
        info
    }

    pub(super) fn is_ext(&self, exts: &[&str]) -> bool {
        self.extension.as_deref().is_some_and(|e| exts.contains(&e))
    }

    pub(super) fn extension_kind(&self) -> ExtensionKind {
        if self.long_extension {
            return ExtensionKind::Other;
        }
        self.extension.as_deref().map_or(ExtensionKind::None, claim)
    }

    pub(super) fn double_extension(&self) -> bool {
        let last_runs =
            matches!(self.extension_kind(), ExtensionKind::Kind(k) if k.is_executable_content());
        last_runs
            && self
                .previous_extension
                .as_deref()
                .is_some_and(|p| match claim(p) {
                    ExtensionKind::Inert => true,
                    ExtensionKind::Kind(k) => !k.is_executable_content(),
                    ExtensionKind::None | ExtensionKind::Other => false,
                })
    }
}

fn pe_fits(ext: &str) -> Option<&'static [PeSubKind]> {
    use PeSubKind::*;
    Some(match ext {
        "exe" => &[Exe],
        "dll" => &[Dll, Cpl, Ocx, ResourceOnly, Driver],
        "ocx" => &[Ocx],
        "cpl" => &[Cpl],
        "scr" => &[Scr],
        "sys" => &[Driver],
        "drv" => &[Driver, Dll],
        "efi" => &[Efi],
        "mui" => &[ResourceOnly, Dll],
        "ax" => &[Dll, Ocx],
        "acm" | "tsp" | "ime" | "pyd" => &[Dll],
        _ => return None,
    })
}

const INERT_EXTENSIONS: &[&str] = &[
    "txt", "log", "csv", "md", "rtf", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt",
    "ods", "odp", "htm", "html", "xml", "json", "svg", "jpg", "jpeg", "png", "gif", "bmp", "tif",
    "tiff", "ico", "webp", "heic", "mp3", "mp4", "wav", "avi", "mov", "mkv", "wmv", "flac",
];

fn claim(ext: &str) -> ExtensionKind {
    use FileKind::*;
    use ScriptKind as S;
    if pe_fits(ext).is_some() {
        return ExtensionKind::Kind(Pe);
    }
    let kind = match ext {
        "ps1" | "psm1" | "psd1" | "ps1xml" | "psc1" | "pssc" | "cdxml" => Script(S::PowerShell),
        "bat" | "cmd" => Script(S::Batch),
        "vbs" | "vbe" => Script(S::VbScript),
        "js" | "jse" => Script(S::JScript),
        "wsf" | "wsh" => Script(S::Wsf),
        "wsc" | "sct" => Script(S::Wsc),
        "py" | "pyw" | "pyc" | "pyo" | "pyz" | "pyzw" => Script(S::Python),
        "sh" | "bash" | "zsh" | "ksh" => Script(S::Shell),
        "pl" | "pm" => Script(S::Perl),
        "rb" => Script(S::Ruby),
        "php" => Script(S::Php),
        "xsl" | "xslt" => Script(S::Xsl),
        "inf" => Script(S::Inf),
        "settingcontent-ms" => Script(S::SettingContent),
        "com" => Com,
        "msi" => Msi,
        "msp" => Msp,
        "mst" => Mst,
        "msm" => Msm,
        "cab" => Cab,
        "zip" => Zip,
        "msix" => Msix,
        "appx" => Appx,
        "msixbundle" => MsixBundle,
        "appxbundle" => AppxBundle,
        "jar" => Jar,
        "chm" => Chm,
        "lnk" => Lnk,
        "hta" => Hta,
        "reg" => Reg,
        "iso" | "udf" => Iso,
        "7z" => SevenZip,
        "rar" => Rar,
        "gz" | "tgz" => Gzip,
        _ if INERT_EXTENSIONS.contains(&ext) => return ExtensionKind::Inert,
        _ => return ExtensionKind::Other,
    };
    ExtensionKind::Kind(kind)
}

pub(super) fn claim_matches(
    name: &NameInfo,
    claimed: FileKind,
    content: FileKind,
    sub_kind: Option<PeSubKind>,
) -> bool {
    let ext = name.extension.as_deref().unwrap_or_default();
    match (claimed, content) {
        (FileKind::Pe, FileKind::Pe) => pe_fits(ext)
            .zip(sub_kind)
            .is_some_and(|(fits, sub)| fits.contains(&sub)),
        (FileKind::Pe, FileKind::Mz16 | FileKind::Ne16 | FileKind::Le | FileKind::Lx) => {
            ext == "exe"
                || (content == FileKind::Ne16 && matches!(ext, "dll" | "drv" | "cpl" | "scr"))
        }
        (FileKind::Com, FileKind::Com | FileKind::Mz16) => true,
        (FileKind::Com, FileKind::Pe) => sub_kind == Some(PeSubKind::Exe),
        (FileKind::Msix | FileKind::Appx, FileKind::Msix | FileKind::Appx)
        | (
            FileKind::MsixBundle | FileKind::AppxBundle,
            FileKind::MsixBundle | FileKind::AppxBundle,
        )
        | (FileKind::Msm, FileKind::Msi) => true,
        (claimed, content) => claimed == content,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> NameInfo {
        NameInfo::parse(OsStr::new(s))
    }

    #[test]
    fn extensions() {
        for (input, ext, prev) in [
            ("a.EXE", Some("exe"), None),
            (r"C:\dir.d\file", None, None),
            ("/x/y/archive.tar.gz", Some("gz"), Some("tar")),
            (".profile", None, None),
            ("a.exe. . ", Some("exe"), None),
            ("a.txt:hidden.exe", Some("txt"), None),
            ("noext", None, None),
            ("a.", None, None),
            (r"C:\temp\a:hidden.exe", None, None),
            (r"C:\temp\a.txt:hidden.exe", Some("txt"), None),
            ("C:app.exe", Some("exe"), None),
            ("   .cmd", Some("cmd"), None),
            ("   .pdf.exe", Some("exe"), Some("pdf")),
        ] {
            let info = parse(input);
            assert_eq!(info.extension.as_deref(), ext, "{input}");
            if prev.is_some() {
                assert_eq!(info.previous_extension.as_deref(), prev, "{input}");
            }
        }
        let long = parse(&format!("a.{}", "x".repeat(40)));
        assert_eq!(
            (long.extension.as_deref(), long.extension_kind()),
            (None, ExtensionKind::Other)
        );
        assert!(parse("a.txt:x\u{202E}exe").bidi_control);
        assert_eq!(parse("app. exe").extension_kind(), ExtensionKind::Other);
        assert_eq!(
            parse("app.exe\u{a0}").extension_kind(),
            ExtensionKind::Other
        );
    }

    #[test]
    fn double_extensions_bidi_and_claims() {
        for (input, want) in [
            ("invoice.pdf.exe", true),
            ("invoice.pdf          .exe", true),
            ("report.txt.ps1", true),
            ("invoice.pdf..exe", true),
            ("invoice.pdf. .exe", true),
            ("photos.zip.exe", true),
            ("archive.tar.gz", false),
            ("setup.x64.exe", false),
            (".pdf.exe", false),
            ("a.exe.pdf", false),
        ] {
            assert_eq!(parse(input).double_extension(), want, "{input}");
        }
        for (input, want) in [
            ("invoice\u{202E}fdp.exe", true),
            ("a\u{2067}b.txt", true),
            ("plain.exe", false),
        ] {
            assert_eq!(parse(input).bidi_control, want, "{input}");
        }
        for (ext, want) in [
            ("dll", ExtensionKind::Kind(FileKind::Pe)),
            (
                "cmd",
                ExtensionKind::Kind(FileKind::Script(ScriptKind::Batch)),
            ),
            ("msixbundle", ExtensionKind::Kind(FileKind::MsixBundle)),
            ("jpg", ExtensionKind::Inert),
            ("xyz", ExtensionKind::Other),
        ] {
            assert_eq!(claim(ext), want, "{ext}");
        }
    }
}
