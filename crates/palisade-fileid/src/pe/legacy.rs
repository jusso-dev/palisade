//! Identity of 16-bit NE and 32-bit LE / LX executables (#45).

#![forbid(unsafe_code)]

use super::read::{bytes, to_u64, to_usize, u8_at, u16_at, u32_at};
use super::{MAX_E_LFANEW, NormalizedName};

const E_LFANEW_AT: usize = 0x3c;
const DOS_HEADER_LEN: usize = 0x40;

/// The format of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyFormat {
    /// A 16-bit new executable (`NE`).
    Ne,
    /// A linear executable (`LE`), such as a virtual device driver.
    Le,
    /// A linear executable (`LX`).
    Lx,
}

/// The operating system a module targets, from its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetOs {
    /// The header does not say (`0`).
    Unspecified,
    /// OS/2 (`1`).
    Os2,
    /// Windows (`2`).
    Windows,
    /// European multitasking DOS 4 (`3`).
    Dos4,
    /// Windows 386 virtual device drivers (`4`).
    Win386,
    /// Any other value.
    Other(u16),
}

impl TargetOs {
    const fn of(value: u16) -> Self {
        match value {
            0 => Self::Unspecified,
            1 => Self::Os2,
            2 => Self::Windows,
            3 => Self::Dos4,
            4 => Self::Win386,
            other => Self::Other(other),
        }
    }
}

/// A name from a name table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LegacyName {
    /// The file offset of the name's length byte.
    pub offset: u64,
    /// The bytes exactly as the file has them.
    pub raw: Vec<u8>,
    /// The text: printable ASCII kept, any other byte U+FFFD.
    pub text: String,
    /// Some byte was not printable ASCII and was replaced.
    pub non_ascii: bool,
    /// The match forms of [`text`](Self::text).
    pub normalized: NormalizedName,
}

impl LegacyName {
    fn new(offset: usize, raw: &[u8]) -> Self {
        let mut non_ascii = false;
        let text: String = raw
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    char::from(b)
                } else {
                    non_ascii = true;
                    char::REPLACEMENT_CHARACTER
                }
            })
            .collect();
        Self {
            offset: to_u64(offset),
            raw: raw.to_vec(),
            normalized: NormalizedName::new(&text),
            text,
            non_ascii,
        }
    }
}

/// Which name a warning is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameKind {
    /// The module name (resident name table).
    ModuleName,
    /// The module description (non-resident name table).
    Description,
}

/// Why something was not read; the result is still returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyWarning {
    /// The file ends inside the header: only the format is known.
    HeaderTruncated,
    /// An LE or LX header declares big-endian byte or word order.
    BigEndian,
    /// The name table starts outside the file.
    TableOutOfBounds(NameKind),
    /// The name runs past the end of the file.
    NameTruncated(NameKind),
    /// The name runs past the table length declared by the header.
    NameOutsideTable(NameKind),
}

/// The identity of an NE, LE or LX file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LegacyInfo {
    /// The format.
    pub format: LegacyFormat,
    /// The header's file offset (`e_lfanew`).
    pub header_offset: u32,
    /// The target operating system, if the header was read.
    pub target_os: Option<TargetOs>,
    /// The module name, if present and readable.
    pub module_name: Option<LegacyName>,
    /// The module description, if present and readable.
    pub description: Option<LegacyName>,
    /// What could not be read, in the order found.
    pub warnings: Vec<LegacyWarning>,
}

/// Why the file is not an NE, LE or LX file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyError {
    /// The input is shorter than a DOS header (64 bytes).
    TooSmall,
    /// The input does not start with `MZ`.
    NoDosSignature,
    /// `e_lfanew` is above [`MAX_E_LFANEW`] or leaves no room for a signature.
    LfanewOutOfRange(u32),
    /// There is no `NE`, `LE` or `LX` signature at `e_lfanew`.
    NoSignature,
}

crate::impl_display_error!(LegacyError => {
    Self::TooSmall => "input is smaller than a DOS header";
    Self::NoDosSignature => "missing MZ signature";
    Self::LfanewOutOfRange(v) => "e_lfanew {v:#x} is out of range";
    Self::NoSignature => "no NE, LE or LX signature";
});

/// Reads the identity of an NE, LE or LX file.
pub fn parse(data: &[u8]) -> Result<LegacyInfo, LegacyError> {
    if data.len() < DOS_HEADER_LEN {
        return Err(LegacyError::TooSmall);
    }
    if bytes(data, 0, 2) != Some(b"MZ") {
        return Err(LegacyError::NoDosSignature);
    }
    let e_lfanew = u32_at(data, E_LFANEW_AT).ok_or(LegacyError::TooSmall)?;
    let at = to_usize(e_lfanew)
        .filter(|_| e_lfanew <= MAX_E_LFANEW)
        .ok_or(LegacyError::LfanewOutOfRange(e_lfanew))?;
    let format = match bytes(data, at, 2) {
        Some(b"NE") => LegacyFormat::Ne,
        Some(b"LE") => LegacyFormat::Le,
        Some(b"LX") => LegacyFormat::Lx,
        Some(_) => return Err(LegacyError::NoSignature),
        None => return Err(LegacyError::LfanewOutOfRange(e_lfanew)),
    };
    let mut info = LegacyInfo {
        format,
        header_offset: e_lfanew,
        target_os: None,
        module_name: None,
        description: None,
        warnings: Vec::new(),
    };
    let len = if format == LegacyFormat::Ne {
        0x40
    } else {
        0x90
    };
    let Some(h) = bytes(data, at, len) else {
        info.warnings.push(LegacyWarning::HeaderTruncated);
        return Ok(info);
    };
    let (resident, non_resident, size) = match format {
        LegacyFormat::Ne => {
            info.target_os = Some(TargetOs::of(u16::from(u8_at(h, 0x36).unwrap_or(0))));
            (
                u32::from(u16_at(h, 0x26).unwrap_or(0)),
                u32_at(h, 0x2c).unwrap_or(0),
                u32::from(u16_at(h, 0x20).unwrap_or(0)),
            )
        }
        LegacyFormat::Le | LegacyFormat::Lx => {
            info.target_os = Some(TargetOs::of(u16_at(h, 0x0a).unwrap_or(0)));
            if u8_at(h, 0x02).unwrap_or(1) != 0 || u8_at(h, 0x03).unwrap_or(1) != 0 {
                info.warnings.push(LegacyWarning::BigEndian);
                return Ok(info);
            }
            (
                u32_at(h, 0x58).unwrap_or(0),
                u32_at(h, 0x88).unwrap_or(0),
                u32_at(h, 0x8c).unwrap_or(0),
            )
        }
    };
    if resident != 0 {
        let start = to_usize(resident).and_then(|r| at.checked_add(r));
        info.module_name = name(data, start, None, NameKind::ModuleName, &mut info);
    }
    if non_resident != 0 && size != 0 {
        info.description = name(
            data,
            to_usize(non_resident),
            to_usize(size),
            NameKind::Description,
            &mut info,
        );
    }
    Ok(info)
}

fn name(
    data: &[u8],
    start: Option<usize>,
    table_len: Option<usize>,
    kind: NameKind,
    info: &mut LegacyInfo,
) -> Option<LegacyName> {
    let mut warn = |w| {
        info.warnings.push(w);
        None
    };
    let Some((start, len)) = start.and_then(|s| Some((s, u8_at(data, s)?))) else {
        return warn(LegacyWarning::TableOutOfBounds(kind));
    };
    if len == 0 {
        return None;
    }
    let len = usize::from(len);
    if table_len.is_some_and(|t| len.saturating_add(1) > t) {
        return warn(LegacyWarning::NameOutsideTable(kind));
    }
    let Some(raw) = start.checked_add(1).and_then(|s| bytes(data, s, len)) else {
        return warn(LegacyWarning::NameTruncated(kind));
    };
    Some(LegacyName::new(start, raw))
}
