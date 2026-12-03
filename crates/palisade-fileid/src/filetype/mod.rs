//! Content-based file type detection using bounded magic, structure, and text heuristics.

#![forbid(unsafe_code)]

mod cfb;
mod magic;
mod name;
mod pe_kind;
mod source;
mod text;
mod zip;

use std::ffi::OsStr;
use std::io::{self, Cursor, Read, Seek};

use crate::pe::{Machine, PeErrorKind, Subsystem};

pub use source::{HEAD_LEN, MAX_TARGETED_READ};

use name::NameInfo;
use source::{ReadError, Source};

/// Classification rules version, bumped when heuristics change to invalidate caches.
pub const CLASSIFIER_VERSION: u16 = 1;
/// Maximum bytes of a ZIP central directory examined before reporting truncation.
pub const MAX_ZIP_DIRECTORY: usize = 4 * 1024 * 1024;
/// Maximum number of ZIP central directory entries examined.
pub const MAX_ZIP_ENTRIES: usize = 65_536;
/// Maximum DOS `.com` file size (64 KiB minus 256-byte PSP).
pub const MAX_COM_SIZE: u64 = 65_280;
/// Maximum PE import descriptors examined.
pub const MAX_IMPORT_DESCRIPTORS: usize = 256;
/// Maximum PE export names examined.
pub const MAX_EXPORT_NAMES: usize = 4096;

/// Detected file format based on content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileKind {
    /// PE32 or PE32+ executable image.
    Pe,
    /// 16-bit NE ("new executable") image.
    Ne16,
    /// Linear executable (`LE`) image.
    Le,
    /// Linear executable (`LX`) image.
    Lx,
    /// DOS `MZ` executable or an `MZ` file whose PE headers could not be parsed.
    Mz16,
    /// Heuristic DOS `.com` executable.
    Com,
    /// Windows Installer database (`.msi`).
    Msi,
    /// Windows Installer patch (`.msp`).
    Msp,
    /// Windows Installer transform (`.mst`).
    Mst,
    /// Windows Installer merge module (`.msm`).
    Msm,
    /// Other OLE compound binary file.
    OtherCfb,
    /// Cabinet archive (`MSCF`).
    Cab,
    /// Generic ZIP archive.
    Zip,
    /// MSIX app package.
    Msix,
    /// APPX app package (extension-distinguished from [`Self::Msix`]).
    Appx,
    /// MSIX app bundle.
    MsixBundle,
    /// APPX app bundle (extension-distinguished from [`Self::MsixBundle`]).
    AppxBundle,
    /// Java archive (`META-INF/MANIFEST.MF`).
    Jar,
    /// Compiled HTML Help file (`ITSF`).
    Chm,
    /// Windows shell link (`.lnk`).
    Lnk,
    /// HTML Application (`.hta`).
    Hta,
    /// Script executed by an interpreter.
    Script(ScriptKind),
    /// Windows Registry import file (`.reg`).
    Reg,
    /// ELF object or executable.
    Elf,
    /// Thin or fat Mach-O binary.
    MachO,
    /// ISO 9660 or UDF disc image.
    Iso,
    /// 7-Zip archive.
    SevenZip,
    /// RAR v4 or v5 archive.
    Rar,
    /// Gzip stream.
    Gzip,
    /// Plain text not recognized as a script.
    Text,
    /// Unrecognized content.
    Unknown,
}

impl FileKind {
    /// Whether this kind represents content capable of executing code.
    #[must_use]
    pub const fn is_executable_content(self) -> bool {
        matches!(
            self,
            Self::Pe
                | Self::Ne16
                | Self::Le
                | Self::Lx
                | Self::Mz16
                | Self::Com
                | Self::Msi
                | Self::Msp
                | Self::Mst
                | Self::Msm
                | Self::Msix
                | Self::Appx
                | Self::MsixBundle
                | Self::AppxBundle
                | Self::Jar
                | Self::Chm
                | Self::Lnk
                | Self::Hta
                | Self::Script(_)
                | Self::Reg
                | Self::Elf
                | Self::MachO
        )
    }
}

/// Script language for [`FileKind::Script`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ScriptKind {
    /// PowerShell script, module, data, or XML file.
    PowerShell,
    /// Windows batch script (`.bat`, `.cmd`).
    Batch,
    /// VBScript (`.vbs`, `.vbe`).
    VbScript,
    /// JScript / JavaScript (`.js`, `.jse`).
    JScript,
    /// Windows Script File (`.wsf`).
    Wsf,
    /// Windows Script Component (`.wsc`, `.sct`).
    Wsc,
    /// Python source, bytecode, or zipapp.
    Python,
    /// Unix shell script or unrecognized shebang interpreter.
    Shell,
    /// Perl script.
    Perl,
    /// Ruby script.
    Ruby,
    /// PHP script.
    Php,
    /// XSL stylesheet with embedded script.
    Xsl,
    /// Windows setup information file (`.inf`).
    Inf,
    /// Windows settings shortcut (`.settingcontent-ms`).
    SettingContent,
}

/// Sub-classification of a [`FileKind::Pe`] image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PeSubKind {
    /// Executable program.
    Exe,
    /// Dynamic-link library.
    Dll,
    /// Kernel-mode driver.
    Driver,
    /// UEFI image (subsystems 10..=13).
    Efi,
    /// Control Panel applet DLL exporting `CPlApplet`.
    Cpl,
    /// Screen saver executable (`.scr`).
    Scr,
    /// ActiveX control DLL exporting `DllRegisterServer` with a `TYPELIB` resource.
    Ocx,
    /// Resource-only image with no entry point and no code sections.
    ResourceOnly,
}

/// Managed code kind for a PE image with a CLR header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DotNetKind {
    /// Pure IL (`COMIMAGE_FLAGS_ILONLY`).
    IlOnly,
    /// Mixed native and managed code.
    Mixed,
    /// CLR header present but unreadable.
    Unknown,
}

/// Hybrid ARM64/x86 PE image layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HybridKind {
    /// ARM64X image containing both ARM64 and ARM64EC code.
    Arm64X,
    /// ARM64EC image.
    Arm64Ec,
    /// Compiled hybrid x86 (CHPE) image.
    Chpe,
}

/// Detailed PE sub-classification derived from headers and bounded directory probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeDetails {
    /// Specific PE sub-kind.
    pub sub_kind: PeSubKind,
    /// COFF machine architecture.
    pub machine: Machine,
    /// Optional header subsystem.
    pub subsystem: Subsystem,
    /// Whether `IMAGE_FILE_DLL` is set.
    pub is_dll: bool,
    /// CLR header kind, if present.
    pub dot_net: Option<DotNetKind>,
    /// Hybrid architecture layout, if any.
    pub hybrid: Option<HybridKind>,
    /// Whether the image imports from kernel modules (`ntoskrnl`, `hal.dll`, or `*.sys`).
    pub imports_kernel: bool,
    /// Whether the export table includes `CPlApplet`.
    pub exports_cpl_applet: bool,
    /// Whether the export table includes `DllRegisterServer`.
    pub exports_dll_register_server: bool,
    /// Whether the resource root contains a `TYPELIB` type.
    pub has_type_library: bool,
    /// Whether any directory probe was truncated or failed.
    pub incomplete: bool,
}

/// Confidence level of [`Classification::content_kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Confidence {
    /// Weak hint (few keywords or extension-assisted).
    Low,
    /// Multiple keywords of one script language.
    Medium,
    /// Definite magic number, container structure, or explicit marker.
    High,
}

/// Severity of disagreement between detected content and file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MismatchSeverity {
    /// No mismatch.
    None,
    /// Benign mismatch without clear deception.
    Benign,
    /// Executable content disguised under an inert extension.
    Suspicious,
    /// Executable content with a bidi override or disguising double extension.
    Critical,
}

/// What a file's extension claims about its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtensionKind {
    /// No name hint or no extension.
    None,
    /// Known extension mapping to a [`FileKind`].
    Kind(FileKind),
    /// Inert document, media, or data extension.
    Inert,
    /// Unrecognized extension.
    Other,
}

/// Detected encoding of text or script content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TextEncoding {
    /// BOM-less 8-bit text (ASCII, UTF-8, or legacy code page).
    EightBit,
    /// UTF-8 with BOM.
    Utf8Bom,
    /// UTF-16LE with BOM.
    Utf16Le,
    /// UTF-16BE with BOM.
    Utf16Be,
    /// BOM-less UTF-16LE detected from zero-byte pattern.
    Utf16LeNoBom,
    /// BOM-less UTF-16BE detected from zero-byte pattern.
    Utf16BeNoBom,
    /// UTF-32LE with BOM.
    Utf32Le,
    /// UTF-32BE with BOM.
    Utf32Be,
}

/// Informational content and filename flags that do not alter `content_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ContentFlags {
    /// Macro-capable Office CFB document or ZIP containing `vbaProject.bin`.
    pub macro_capable_container: bool,
    /// App package or bundle contains `AppxSignature.p7x`.
    pub package_signature_present: bool,
    /// ZIP archive with `__main__.py`/`.pyc` behind a shebang or `.pyz`/`.pyzw` name.
    pub python_zipapp: bool,
    /// Text contains a script signature block marker.
    pub script_signature_block: bool,
    /// Script contains the Windows Script Encoder marker (`#@~^`).
    pub encoded_script: bool,
    /// Filename contains a Unicode bidirectional control character.
    pub name_bidi_control: bool,
    /// Filename has a disguising double extension (e.g. `invoice.pdf.exe`).
    pub name_double_extension: bool,
}

/// Error recorded when part of a file could not be read or parsed cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// Underlying reader I/O failure.
    Io(io::ErrorKind),
    /// Targeted read exceeded [`MAX_TARGETED_READ`].
    ReadBudgetExceeded,
    /// PE signature found but PE headers could not be parsed.
    Pe(PeErrorKind),
    /// File truncated inside the declared PE optional header or section table.
    PeHeadersTruncated,
    /// Compound file header is invalid.
    CfbHeader,
    /// Compound file root directory entry is unreadable or truncated.
    CfbDirectory,
    /// ZIP end-of-central-directory record not found.
    ZipDirectoryMissing,
    /// ZIP central directory or extra field is malformed.
    ZipDirectoryMalformed,
    /// ZIP central directory exceeds size or entry limits.
    ZipDirectoryTruncated,
    /// ZIP end records or central directory layout is ambiguous across parsers.
    ZipDirectoryAmbiguous,
}

crate::impl_display_error!(ParseError => {
    Self::Io(kind) => "read failed: {kind}";
    Self::ReadBudgetExceeded => "targeted read budget exceeded";
    Self::Pe(kind) => "PE headers could not be read: {kind:?}";
    Self::PeHeadersTruncated => "file ends inside the PE optional header or section table";
    Self::CfbHeader => "compound file header is invalid";
    Self::CfbDirectory => "compound file root entry could not be read";
    Self::ZipDirectoryMissing => "no ZIP end of central directory record";
    Self::ZipDirectoryMalformed => "ZIP central directory is malformed";
    Self::ZipDirectoryTruncated => "ZIP central directory is over the size or entry limit";
    Self::ZipDirectoryAmbiguous => "ZIP end records or central directory are ambiguous";
});

impl From<ReadError> for ParseError {
    fn from(e: ReadError) -> Self {
        match e {
            ReadError::Io(kind) => Self::Io(kind),
            ReadError::Budget => Self::ReadBudgetExceeded,
        }
    }
}

/// Full content classification result returned by [`classify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    /// Classifier version used for this result.
    pub classifier_version: u16,
    /// Detected content kind.
    pub content_kind: FileKind,
    /// Kind claimed by the filename extension.
    pub extension_kind: ExtensionKind,
    /// Lowercased filename extension, if present and within length limit.
    pub extension: Option<String>,
    /// Whether content and filename disagree (`mismatch_severity != None`).
    pub mismatch: bool,
    /// Severity of any content/name mismatch.
    pub mismatch_severity: MismatchSeverity,
    /// Confidence in `content_kind`.
    pub confidence: Confidence,
    /// Whether `content_kind` rests on a heuristic rather than magic/structure.
    pub heuristic: bool,
    /// Whether the extension broke a tie where content alone was ambiguous.
    pub extension_assisted: bool,
    /// PE details when `content_kind == FileKind::Pe`.
    pub pe: Option<PeDetails>,
    /// Detected text encoding for text and script content.
    pub text_encoding: Option<TextEncoding>,
    /// Informational content and filename flags.
    pub flags: ContentFlags,
    /// Reported file length in bytes.
    pub file_size: u64,
    /// First parse or read error encountered, if any.
    pub parse_error: Option<ParseError>,
}

impl Classification {
    /// Whether the classified file can run code (failing closed for ZIPs with parse errors).
    #[must_use]
    pub const fn is_executable_content(&self) -> bool {
        self.content_kind.is_executable_content()
            || (self.parse_error.is_some() && matches!(self.content_kind, FileKind::Zip))
    }
}

/// Classifies a seekable stream from its content and optional filename hint.
pub fn classify<R: Read + Seek + ?Sized>(
    reader: &mut R,
    name_hint: Option<&OsStr>,
) -> Classification {
    let name = name_hint.map(NameInfo::parse).unwrap_or_default();
    let mut out = Classification {
        classifier_version: CLASSIFIER_VERSION,
        content_kind: FileKind::Unknown,
        extension_kind: name.extension_kind(),
        extension: name.extension.clone(),
        mismatch: false,
        mismatch_severity: MismatchSeverity::None,
        confidence: Confidence::Low,
        heuristic: false,
        extension_assisted: false,
        pe: None,
        text_encoding: None,
        flags: ContentFlags {
            name_bidi_control: name.bidi_control,
            name_double_extension: name.double_extension(),
            ..ContentFlags::default()
        },
        file_size: 0,
        parse_error: None,
    };
    match Source::open(reader) {
        Ok(mut src) => {
            out.file_size = src.len();
            detect(&mut src, &name, &mut out);
            if src.head_short() {
                out.parse_error = Some(ParseError::Io(io::ErrorKind::UnexpectedEof));
            }
            apply_name_hints(&name, &mut out);
        }
        Err(e) => out.parse_error = Some(e.into()),
    }
    let severity = mismatch_severity(&out, &name);
    out.mismatch_severity = severity;
    out.mismatch = severity != MismatchSeverity::None;
    out
}

/// Reports whether `name` has a disguising double extension (e.g. `invoice.pdf.exe`).
#[must_use]
pub fn is_double_extension(name: &OsStr) -> bool {
    NameInfo::parse(name).double_extension()
}

/// Classifies an in-memory byte slice using [`classify`].
#[must_use]
pub fn classify_bytes(data: &[u8], name_hint: Option<&OsStr>) -> Classification {
    classify(&mut Cursor::new(data), name_hint)
}

fn set(out: &mut Classification, kind: FileKind) {
    out.content_kind = kind;
    out.confidence = Confidence::High;
}

fn set_assisted(out: &mut Classification, kind: FileKind) {
    out.content_kind = kind;
    out.confidence = Confidence::Low;
    out.heuristic = true;
    out.extension_assisted = true;
}

fn detect<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    name: &NameInfo,
    out: &mut Classification,
) {
    let head = src.head();
    if head.starts_with(b"MZ") {
        pe_kind::classify(src, name, out);
    } else if let Some(kind) = magic::fixed(head) {
        set(out, kind);
    } else if head.starts_with(&cfb::SIGNATURE) {
        cfb::classify(src, name, out);
    } else if zip::starts_like_zip(head) {
        zip::classify(src, name, out, false);
    } else if let Some(script) = text::shebang_zip(head) {
        let mut probe = out.clone();
        if zip::classify(src, name, &mut probe, true) {
            *out = probe;
        } else {
            set(out, FileKind::Script(script));
            out.parse_error = probe.parse_error;
        }
    } else {
        detect_unstructured(src, name, out);
    }
}

fn detect_unstructured<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    name: &NameInfo,
    out: &mut Classification,
) {
    let head = src.head();
    if let Some(named) = magic::python_bytecode(head, name.extension.as_deref()) {
        set(out, FileKind::Script(ScriptKind::Python));
        out.extension_assisted = named;
        return;
    }
    if let Some(kind) = magic::disc_image(head) {
        let area = head.get(..magic::SYSTEM_AREA_LEN).unwrap_or_default();
        if !text::system_area_is_script(area, name) {
            set(out, kind);
            return;
        }
        let mut area_result = out.clone();
        text::classify_within(src, name, &mut area_result, magic::SYSTEM_AREA_LEN);
        apply_name_hints(name, &mut area_result);
        let mut head_result = out.clone();
        text::classify(src, name, &mut head_result);
        apply_name_hints(name, &mut head_result);
        let rank = |c: &Classification| (c.is_executable_content(), c.confidence);
        let (mut best, other) = if rank(&head_result) > rank(&area_result) {
            (head_result, area_result)
        } else {
            (area_result, head_result)
        };
        if best.parse_error.is_none() {
            best.parse_error = other.parse_error;
        }
        if best.is_executable_content() || best.content_kind == FileKind::Text {
            *out = best;
        } else {
            set(out, kind);
        }
        return;
    }
    text::classify(src, name, out);
}

fn apply_name_hints(name: &NameInfo, out: &mut Classification) {
    let weak = matches!(out.content_kind, FileKind::Unknown | FileKind::Text)
        || (matches!(out.content_kind, FileKind::Script(_)) && out.confidence < Confidence::High);
    if weak
        && out.parse_error.is_none()
        && name.is_ext(&["com"])
        && (1..=MAX_COM_SIZE).contains(&out.file_size)
    {
        set_assisted(out, FileKind::Com);
        return;
    }
    let readable = !matches!(out.parse_error, Some(ParseError::Io(_)));
    if let ExtensionKind::Kind(FileKind::Script(claimed)) = out.extension_kind {
        let overridable = match out.content_kind {
            FileKind::Text => true,
            FileKind::Unknown => readable && out.file_size > 0,
            FileKind::Script(_) => out.confidence < Confidence::High,
            _ => false,
        };
        if overridable && out.content_kind != FileKind::Script(claimed) {
            set_assisted(out, FileKind::Script(claimed));
        }
    }
    if out.extension_kind == ExtensionKind::Kind(FileKind::Hta)
        && out.content_kind == FileKind::Unknown
        && readable
        && out.file_size > 0
    {
        set_assisted(out, FileKind::Hta);
    }
}

fn mismatch_severity(out: &Classification, name: &NameInfo) -> MismatchSeverity {
    let content = out.content_kind;
    let executable = out.is_executable_content();
    if executable && (name.bidi_control || name.double_extension()) {
        return MismatchSeverity::Critical;
    }
    if content == FileKind::Unknown {
        return MismatchSeverity::None;
    }
    match out.extension_kind {
        ExtensionKind::None => MismatchSeverity::None,
        ExtensionKind::Inert if executable => MismatchSeverity::Suspicious,
        ExtensionKind::Other if executable => MismatchSeverity::Benign,
        ExtensionKind::Inert | ExtensionKind::Other => MismatchSeverity::None,
        ExtensionKind::Kind(claimed) => {
            let sub_kind = out.pe.as_ref().map(|p| p.sub_kind);
            if name::claim_matches(name, claimed, content, sub_kind) {
                MismatchSeverity::None
            } else if executable && !claimed.is_executable_content() {
                MismatchSeverity::Suspicious
            } else {
                MismatchSeverity::Benign
            }
        }
    }
}
