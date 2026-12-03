//! Fixed magic-number table and volume-descriptor / bytecode probes.

#![forbid(unsafe_code)]

use super::FileKind;
use crate::pe::read::{bytes, u16_at, u32_at};

pub(super) const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let (a, b, c) = (d1.to_le_bytes(), d2.to_le_bytes(), d3.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

const SHELL_LINK_CLSID: [u8; 16] = guid(0x0002_1401, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

const PREFIXES: &[(&[u8], FileKind)] = &[
    (b"MSCF\0\0\0\0", FileKind::Cab),
    (b"ITSF\x03\0\0\0", FileKind::Chm),
    (b"ITSF\x02\0\0\0", FileKind::Chm),
    (&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], FileKind::SevenZip),
    (b"Rar!\x1a\x07\x00", FileKind::Rar),
    (b"Rar!\x1a\x07\x01\x00", FileKind::Rar),
    (&[0x1f, 0x8b, 0x08], FileKind::Gzip),
    (&[0x7f, b'E', b'L', b'F'], FileKind::Elf),
    (&[0xfe, 0xed, 0xfa, 0xce], FileKind::MachO),
    (&[0xfe, 0xed, 0xfa, 0xcf], FileKind::MachO),
    (&[0xce, 0xfa, 0xed, 0xfe], FileKind::MachO),
    (&[0xcf, 0xfa, 0xed, 0xfe], FileKind::MachO),
];

const MAX_FAT_ARCHS: u32 = 30;
pub(super) const SYSTEM_AREA_LEN: usize = 0x8000;
const VOLUME_DESCRIPTORS: [usize; 3] = [0x8000, 0x8800, 0x9000];

pub(super) fn fixed(head: &[u8]) -> Option<FileKind> {
    if let Some((_, kind)) = PREFIXES.iter().find(|(magic, _)| head.starts_with(magic)) {
        return Some(*kind);
    }
    if u32_at(head, 0) == Some(0x4c) && bytes(head, 4, 16) == Some(&SHELL_LINK_CLSID[..]) {
        return Some(FileKind::Lnk);
    }
    if head.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) || head.starts_with(&[0xca, 0xfe, 0xba, 0xbf]) {
        let count = bytes(head, 4, 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)?;
        if (1..=MAX_FAT_ARCHS).contains(&count) {
            return Some(FileKind::MachO);
        }
    }
    None
}

pub(super) fn disc_image(head: &[u8]) -> Option<FileKind> {
    let found = VOLUME_DESCRIPTORS.iter().any(|&at| {
        let Some(&[ty, i0, i1, i2, i3, i4, version]) = bytes(head, at, 7) else {
            return false;
        };
        let type_ok = match &[i0, i1, i2, i3, i4] {
            b"CD001" => matches!(ty, 0..=3 | 0xff),
            b"BEA01" | b"NSR02" | b"NSR03" => ty == 0,
            _ => false,
        };
        type_ok && version == 1
    });
    found.then_some(FileKind::Iso)
}

pub(super) fn python_bytecode(head: &[u8], extension: Option<&str>) -> Option<bool> {
    if head.len() < 16 || bytes(head, 2, 2) != Some(b"\r\n") {
        return None;
    }
    let magic = u16_at(head, 0)?;
    if (3390..=3999).contains(&magic) {
        return u32_at(head, 4).filter(|flags| *flags <= 3).map(|_| false);
    }
    let named = matches!(extension, Some("pyc" | "pyo"));
    (named && ((3000..3390).contains(&magic) || magic == 62211)).then_some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_and_magic_probes() {
        assert_eq!(
            SHELL_LINK_CLSID,
            [
                0x01, 0x14, 0x02, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46
            ]
        );
        assert_eq!(
            fixed(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]),
            Some(FileKind::MachO)
        );
        for nope in [
            &[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52][..],
            &[0xca, 0xfe, 0xba, 0xbe, 0, 0],
            b"MSCF",
            b"Rar!\x1a\x07",
            &[0x4c, 0, 0, 0, 0x01, 0x14],
            b"ITSF is a word",
        ] {
            assert_eq!(fixed(nope), None, "{nope:?}");
        }
        assert_eq!(disc_image(&[0; 0x8003]), None);
        let mut text = vec![b' '; 0x9000];
        text[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(disc_image(&text), None);
        text[0x8000] = 1;
        text[0x8006] = 1;
        assert_eq!(disc_image(&text), Some(FileKind::Iso));
        assert_eq!(python_bytecode(&[0xcb, 0x0d, b'\r', b'\n'], None), None);
    }
}
