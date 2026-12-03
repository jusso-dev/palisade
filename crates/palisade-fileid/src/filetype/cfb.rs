//! OLE compound file classification by root storage CLSID.

#![forbid(unsafe_code)]

use std::io::{Read, Seek};

use super::magic::guid;
use super::name::NameInfo;
use super::source::Source;
use super::{Classification, Confidence, FileKind, ParseError};
use crate::pe::read::{bytes, u8_at, u16_at, u32_at};

pub(super) const SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

const fn installer(d1: u32) -> [u8; 16] {
    guid(d1, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46])
}

const MSI_CLSID: [u8; 16] = installer(0x000c_1084);
const MSP_CLSID: [u8; 16] = installer(0x000c_1086);
const MST_CLSID: [u8; 16] = installer(0x000c_1082);

const MACRO_CAPABLE_CLSIDS: [[u8; 16]; 5] = [
    guid(0x0002_0906, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]),
    guid(0x0002_0900, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]),
    guid(0x0002_0820, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]),
    guid(0x0002_0810, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]),
    guid(
        0x6481_8d10,
        0x4f9b,
        0x11cf,
        [0x86, 0xea, 0x00, 0xaa, 0x00, 0xb9, 0x29, 0xe8],
    ),
];

const MAX_REGULAR_SECTOR: u32 = 0xffff_fffa;
const DIRECTORY_ENTRY_LEN: usize = 128;
const ROOT_STORAGE: u8 = 5;

pub(super) fn classify<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    name: &NameInfo,
    out: &mut Classification,
) {
    out.content_kind = FileKind::OtherCfb;
    out.confidence = Confidence::High;
    let (clsid, complete) = match root_clsid(src) {
        Ok(found) => found,
        Err(e) => {
            out.parse_error = Some(e);
            return;
        }
    };
    if !complete {
        out.parse_error = Some(ParseError::CfbDirectory);
    }
    out.content_kind = if clsid == MSI_CLSID {
        if name.is_ext(&["msm"]) {
            out.extension_assisted = true;
            FileKind::Msm
        } else {
            FileKind::Msi
        }
    } else if clsid == MSP_CLSID {
        FileKind::Msp
    } else if clsid == MST_CLSID {
        FileKind::Mst
    } else {
        out.flags.macro_capable_container = MACRO_CAPABLE_CLSIDS.contains(&clsid);
        FileKind::OtherCfb
    };
}

fn root_clsid<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
) -> Result<([u8; 16], bool), ParseError> {
    let head = src.head();
    if u16_at(head, 0x1c) != Some(0xfffe) {
        return Err(ParseError::CfbHeader);
    }
    let shift = match (u16_at(head, 0x1a), u16_at(head, 0x1e)) {
        (Some(3), Some(9)) => 9_u32,
        (Some(4), Some(12)) => 12_u32,
        _ => return Err(ParseError::CfbHeader),
    };
    let first = u32_at(head, 0x30).ok_or(ParseError::CfbHeader)?;
    if first > MAX_REGULAR_SECTOR {
        return Err(ParseError::CfbDirectory);
    }
    let entry = src.read_at((u64::from(first) + 1) << shift, DIRECTORY_ENTRY_LEN)?;
    if u8_at(&entry, 0x42) != Some(ROOT_STORAGE) {
        return Err(ParseError::CfbDirectory);
    }
    let clsid = bytes(&entry, 0x50, 16)
        .and_then(|b| b.try_into().ok())
        .ok_or(ParseError::CfbDirectory)?;
    Ok((clsid, entry.len() == DIRECTORY_ENTRY_LEN))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installer_clsids() {
        assert_eq!(
            MSI_CLSID,
            [
                0x84, 0x10, 0x0c, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46
            ]
        );
        assert_ne!(MSI_CLSID, MSP_CLSID);
        assert_ne!(MSP_CLSID, MST_CLSID);
    }
}
