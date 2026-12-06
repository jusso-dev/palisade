//! Pure-Rust distlib / pip / pipx console-script launcher stub detection and
//! embedded script extraction (#98).
//!
//! On Windows, `pip` and `distlib` generate `Scripts\*.exe` console-script
//! shims by concatenating a small native PE launcher stub with:
//! 1. a `#!<interpreter>` shebang line, and
//! 2. an appended ZIP archive containing `__main__.py` (or, for legacy stubs,
//!    raw script bytes directly after the shebang).
//!
//! This module detects that layout without executing anything, extracts the
//! embedded script within bounded memory limits, and computes both its raw
//! SHA-256 and BOM-stripped LF-normalised SHA-256 so script hash rules apply.

#![forbid(unsafe_code)]

use std::io::Read;
use std::path::Path;

use serde::Serialize;

use crate::hash::{AlgorithmSet, Digest, HashAlgorithm, hash_bytes};
use crate::package::zip::Archive;
use crate::pe::{self, ParseOptions};

/// Default maximum launcher `.exe` size inspected (16 MiB).
pub const DEFAULT_MAX_STUB_FILE_SIZE: u64 = 16 * 1024 * 1024;
/// Maximum embedded script size extracted from the appended archive (4 MiB).
pub const MAX_EMBEDDED_SCRIPT_SIZE: usize = 4 * 1024 * 1024;
/// Maximum distance from the PE overlay start to search for `#!` or `PK\x03\x04`.
const MAX_OVERLAY_SCAN: usize = 4096;
/// Maximum length of a shebang line in bytes.
const MAX_SHEBANG_BYTES: usize = 1024;

/// How the embedded Python script was stored in the launcher overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PythonStubKind {
    /// Distlib / pip launcher: PE stub + `#!` shebang + appended ZIP containing `__main__.py`.
    DistlibZip,
    /// Appended ZIP containing `__main__.py` (or `__main__.pyc`) with no `#!` header.
    AppendedZip,
    /// PE stub + `#!` shebang followed directly by inline Python source.
    ShebangScript,
}

/// Inspection result for a candidate Python console-script launcher `.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PythonStubReport {
    /// Whether the file was identified as a Python console-script launcher stub.
    pub is_python_stub: bool,
    /// Detected stub layout, when [`Self::is_python_stub`] is `true`.
    pub stub_kind: Option<PythonStubKind>,
    /// File offset where the PE overlay begins.
    pub overlay_offset: Option<u64>,
    /// Extracted interpreter path/command from the `#!` line (trimmed of quotes/CRLF).
    pub shebang: Option<String>,
    /// Name of the embedded entry extracted (for example `__main__.py`).
    pub entry_name: Option<String>,
    /// Extracted embedded script bytes (bounded by [`MAX_EMBEDDED_SCRIPT_SIZE`]).
    #[serde(skip_serializing)]
    pub embedded_script: Option<Vec<u8>>,
    /// Raw SHA-256 of the embedded script bytes.
    #[serde(serialize_with = "serialize_opt_digest")]
    pub script_sha256: Option<Digest>,
    /// Normalised SHA-256 (UTF-8 BOM stripped, CRLF/CR converted to LF).
    #[serde(serialize_with = "serialize_opt_digest")]
    pub normalised_sha256: Option<Digest>,
    /// Non-fatal warnings encountered during inspection.
    pub warnings: Vec<String>,
}

fn serialize_opt_digest<S: serde::Serializer>(
    digest: &Option<Digest>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match digest {
        Some(d) => serializer.serialize_some(&d.to_string()),
        None => serializer.serialize_none(),
    }
}

impl PythonStubReport {
    const fn not_a_stub() -> Self {
        Self {
            is_python_stub: false,
            stub_kind: None,
            overlay_offset: None,
            shebang: None,
            entry_name: None,
            embedded_script: None,
            script_sha256: None,
            normalised_sha256: None,
            warnings: Vec::new(),
        }
    }
}

/// Inspects `data` for a distlib / pip Python launcher stub and extracts its embedded script.
#[must_use]
pub fn inspect_python_stub(data: &[u8]) -> PythonStubReport {
    let Ok(info) = pe::parse_with(data, &ParseOptions::metadata_only()) else {
        return PythonStubReport::not_a_stub();
    };
    let Some(overlay_range) = info.overlay else {
        return PythonStubReport::not_a_stub();
    };
    let Ok(overlay_start) = usize::try_from(overlay_range.offset) else {
        return PythonStubReport::not_a_stub();
    };
    let Some(overlay) = data.get(overlay_start..) else {
        return PythonStubReport::not_a_stub();
    };
    if overlay.is_empty() {
        return PythonStubReport::not_a_stub();
    }

    let scan_len = overlay.len().min(MAX_OVERLAY_SCAN);
    let shebang_pos = overlay.get(..scan_len).and_then(|s| find_bytes(s, b"#!"));
    let (shebang, after_shebang) = if let Some(pos) = shebang_pos
        && let Some(tail) = overlay.get(pos..)
    {
        parse_shebang(tail)
    } else {
        (None, overlay)
    };

    // Check for an appended ZIP archive (`PK\x03\x04`) at or near `after_shebang`.
    let zip_scan_len = after_shebang.len().min(MAX_OVERLAY_SCAN);
    if let Some(zip_pos) = after_shebang
        .get(..zip_scan_len)
        .and_then(|s| find_bytes(s, b"PK\x03\x04"))
        && let Some(zip_slice) = after_shebang.get(zip_pos..)
    {
        let mut warnings = Vec::new();
        match Archive::parse_standard(zip_slice) {
            Ok(archive) => {
                let entry = archive
                    .members
                    .iter()
                    .find(|m| m.name.eq_ignore_ascii_case("__main__.py"))
                    .or_else(|| {
                        archive
                            .members
                            .iter()
                            .find(|m| m.name.eq_ignore_ascii_case("__main__.pyc"))
                    });
                if let Some(member) = entry {
                    let kind = if shebang.is_some() {
                        PythonStubKind::DistlibZip
                    } else {
                        PythonStubKind::AppendedZip
                    };
                    if member.size > MAX_EMBEDDED_SCRIPT_SIZE as u64 {
                        warnings.push(format!(
                            "embedded {} exceeds {MAX_EMBEDDED_SCRIPT_SIZE} bytes",
                            member.name
                        ));
                        return PythonStubReport {
                            is_python_stub: true,
                            stub_kind: Some(kind),
                            overlay_offset: Some(overlay_range.offset),
                            shebang,
                            entry_name: Some(member.name.clone()),
                            embedded_script: None,
                            script_sha256: None,
                            normalised_sha256: None,
                            warnings,
                        };
                    }
                    match archive.read(member) {
                        Ok(script_bytes) => {
                            let is_text = member.name.eq_ignore_ascii_case("__main__.py");
                            let (raw_hash, norm_hash) = hash_embedded(&script_bytes, is_text);
                            return PythonStubReport {
                                is_python_stub: true,
                                stub_kind: Some(kind),
                                overlay_offset: Some(overlay_range.offset),
                                shebang,
                                entry_name: Some(member.name.clone()),
                                embedded_script: Some(script_bytes),
                                script_sha256: raw_hash,
                                normalised_sha256: norm_hash,
                                warnings,
                            };
                        }
                        Err(e) => {
                            warnings.push(format!("failed to read {}: {e}", member.name));
                            return PythonStubReport {
                                is_python_stub: true,
                                stub_kind: Some(kind),
                                overlay_offset: Some(overlay_range.offset),
                                shebang,
                                entry_name: Some(member.name.clone()),
                                embedded_script: None,
                                script_sha256: None,
                                normalised_sha256: None,
                                warnings,
                            };
                        }
                    }
                }
            }
            Err(e) if shebang.is_some() => {
                warnings.push(format!("malformed appended launcher archive: {e}"));
                return PythonStubReport {
                    is_python_stub: true,
                    stub_kind: Some(PythonStubKind::DistlibZip),
                    overlay_offset: Some(overlay_range.offset),
                    shebang,
                    entry_name: None,
                    embedded_script: None,
                    script_sha256: None,
                    normalised_sha256: None,
                    warnings,
                };
            }
            Err(_) => {}
        }
    }

    // Fallback: shebang naming python followed directly by UTF-8 script text.
    if let Some(ref interp) = shebang
        && looks_like_python_shebang(interp)
        && !after_shebang.is_empty()
        && after_shebang.len() <= MAX_EMBEDDED_SCRIPT_SIZE
        && std::str::from_utf8(after_shebang).is_ok()
    {
        let script_bytes = after_shebang.to_vec();
        let (raw_hash, norm_hash) = hash_embedded(&script_bytes, true);
        return PythonStubReport {
            is_python_stub: true,
            stub_kind: Some(PythonStubKind::ShebangScript),
            overlay_offset: Some(overlay_range.offset),
            shebang,
            entry_name: Some("__main__.py".to_owned()),
            embedded_script: Some(script_bytes),
            script_sha256: raw_hash,
            normalised_sha256: norm_hash,
            warnings: Vec::new(),
        };
    }

    PythonStubReport::not_a_stub()
}

/// Reads the regular file at `path` within `max_size` and inspects it for a Python launcher stub.
///
/// # Errors
///
/// Returns any underlying I/O error if `path` cannot be opened or is not a regular file.
pub fn inspect_python_stub_file(path: &Path, max_size: u64) -> std::io::Result<PythonStubReport> {
    let not_a_file = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    let file = crate::hash::open_without_blocking(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(not_a_file());
    }
    if meta.len() > max_size {
        let mut r = PythonStubReport::not_a_stub();
        r.warnings.push(format!(
            "file exceeds {max_size} byte stub inspection limit"
        ));
        return Ok(r);
    }
    let mut data = Vec::new();
    file.take(max_size.saturating_add(1))
        .read_to_end(&mut data)?;
    Ok(inspect_python_stub(&data))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_shebang(slice: &[u8]) -> (Option<String>, &[u8]) {
    let Some(rest) = slice.strip_prefix(b"#!") else {
        return (None, slice);
    };
    let line_limit = rest.len().min(MAX_SHEBANG_BYTES);
    let head = rest.get(..line_limit).unwrap_or_default();
    let nl = head.iter().position(|&b| b == b'\n');
    let (line_bytes, after) = match nl {
        Some(i) => (
            rest.get(..i).unwrap_or_default(),
            rest.get(i + 1..).unwrap_or_default(),
        ),
        None => (head, rest.get(line_limit..).unwrap_or_default()),
    };
    let line_bytes = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
    let Ok(text) = std::str::from_utf8(line_bytes) else {
        return (None, slice);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (None, after);
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    (Some(unquoted.to_owned()), after)
}

fn looks_like_python_shebang(interp: &str) -> bool {
    let lower = interp.to_ascii_lowercase();
    lower.contains("python") || lower.ends_with("py.exe") || lower.ends_with("/py")
}

fn hash_embedded(bytes: &[u8], is_text: bool) -> (Option<Digest>, Option<Digest>) {
    let raw = hash_bytes(bytes, AlgorithmSet::SHA256)
        .get(HashAlgorithm::Sha256)
        .cloned();
    let normalised = if is_text {
        let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let mut norm = Vec::with_capacity(stripped.len());
        let mut i = 0;
        while let Some(&b) = stripped.get(i) {
            if b == b'\r' {
                norm.push(b'\n');
                if stripped.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                norm.push(b);
                i += 1;
            }
        }
        hash_bytes(&norm, AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .cloned()
    } else {
        None
    };
    (raw, normalised)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::zip::crc;

    /// Builds a minimal valid 64-bit PE32+ executable with one `.text` section.
    fn minimal_pe() -> Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        // DOS header
        pe[0..2].copy_from_slice(b"MZ");
        let lfanew: u32 = 0x80;
        pe[0x3c..0x40].copy_from_slice(&lfanew.to_le_bytes());

        // PE signature + COFF header (20 bytes)
        let p = lfanew as usize;
        pe[p..p + 4].copy_from_slice(b"PE\0\0");
        pe[p + 4..p + 6].copy_from_slice(&0x8664_u16.to_le_bytes()); // AMD64
        pe[p + 6..p + 8].copy_from_slice(&1_u16.to_le_bytes()); // 1 section
        pe[p + 20..p + 22].copy_from_slice(&0xF0_u16.to_le_bytes()); // SizeOfOptionalHeader
        pe[p + 22..p + 24].copy_from_slice(&0x0022_u16.to_le_bytes()); // Executable

        // Optional header (PE32+)
        let opt = p + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020b_u16.to_le_bytes());
        pe[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes()); // SectionAlignment
        pe[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes()); // FileAlignment
        pe[opt + 56..opt + 60].copy_from_slice(&0x2000_u32.to_le_bytes()); // SizeOfImage
        pe[opt + 60..opt + 64].copy_from_slice(&0x200_u32.to_le_bytes()); // SizeOfHeaders
        pe[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes()); // CUI
        pe[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Section header (40 bytes)
        let sec = opt + 0xF0;
        pe[sec..sec + 5].copy_from_slice(b".text");
        pe[sec + 8..sec + 12].copy_from_slice(&0x200_u32.to_le_bytes()); // VirtualSize
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000_u32.to_le_bytes()); // VirtualAddress
        pe[sec + 16..sec + 20].copy_from_slice(&0x200_u32.to_le_bytes()); // SizeOfRawData
        pe[sec + 20..sec + 24].copy_from_slice(&0x200_u32.to_le_bytes()); // PointerToRawData
        pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
        pe
    }

    fn build_stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let c = crc(data);
        let sz = u32::try_from(data.len()).unwrap();
        let nlen = u16::try_from(name.len()).unwrap();
        // Local
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        let cd_off = u32::try_from(out.len()).unwrap();
        // Central
        out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        let cd_sz = u32::try_from(out.len()).unwrap() - cd_off;

        // EOCD
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    #[test]
    fn detects_distlib_pip_launcher_with_shebang_and_zip() {
        let mut exe = minimal_pe();
        let script_crlf = b"\xEF\xBB\xBFimport sys\r\nfrom pip._internal.cli.main import main\r\nsys.exit(main())\r\n";
        let script_lf = b"import sys\nfrom pip._internal.cli.main import main\nsys.exit(main())\n";
        exe.extend_from_slice(b"#!\"C:\\Program Files\\Python312\\python.exe\"\r\n");
        exe.extend_from_slice(&build_stored_zip("__main__.py", script_crlf));

        let report = inspect_python_stub(&exe);
        assert!(report.is_python_stub);
        assert_eq!(report.stub_kind, Some(PythonStubKind::DistlibZip));
        assert_eq!(report.overlay_offset, Some(0x400));
        assert_eq!(
            report.shebang.as_deref(),
            Some(r"C:\Program Files\Python312\python.exe")
        );
        assert_eq!(report.entry_name.as_deref(), Some("__main__.py"));
        assert_eq!(
            report.embedded_script.as_deref(),
            Some(script_crlf.as_slice())
        );

        // Normalised hash must match the BOM-less LF version.
        let mut exe_lf = minimal_pe();
        exe_lf.extend_from_slice(b"#!C:\\Python312\\python.exe\n");
        exe_lf.extend_from_slice(&build_stored_zip("__main__.py", script_lf));
        let report_lf = inspect_python_stub(&exe_lf);
        assert_ne!(report.script_sha256, report_lf.script_sha256);
        assert_eq!(report.normalised_sha256, report_lf.normalised_sha256);
    }

    #[test]
    fn detects_raw_shebang_script_and_ignores_plain_pe() {
        let plain = minimal_pe();
        assert!(!inspect_python_stub(&plain).is_python_stub);

        let mut raw = minimal_pe();
        raw.extend_from_slice(b"#!C:\\Python311\\python.exe\r\nprint('hi')\r\n");
        let r = inspect_python_stub(&raw);
        assert!(r.is_python_stub);
        assert_eq!(r.stub_kind, Some(PythonStubKind::ShebangScript));
        assert_eq!(r.shebang.as_deref(), Some(r"C:\Python311\python.exe"));
        assert_eq!(
            r.embedded_script.as_deref(),
            Some(b"print('hi')\r\n".as_slice())
        );
    }

    #[test]
    fn non_pe_and_non_python_overlay_return_not_a_stub() {
        assert!(!inspect_python_stub(b"not a pe file").is_python_stub);

        let mut other = minimal_pe();
        other.extend_from_slice(b"arbitrary trailing bytes");
        assert!(!inspect_python_stub(&other).is_python_stub);
    }
}
