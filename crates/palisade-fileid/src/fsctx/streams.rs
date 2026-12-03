//! Alternate data streams (#54): tagging known names and sniffing executable content.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::{Read, Seek};

use super::ntfs::StreamList;
use crate::filetype::{Classification, classify};

/// Well-known OS or application alternate data stream name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BenignStream {
    /// `Zone.Identifier` (Mark-of-the-Web).
    ZoneIdentifier,
    /// OS download-reputation stream (`SmartScreen`).
    DownloadReputation,
    /// `encryptable` thumbnail cache marker.
    Encryptable,
    /// `favicon` browser shortcut icon.
    Favicon,
    /// Summary-information property stream.
    SummaryInformation,
    /// Sync-client metadata (`com.<name>.attrs`).
    SyncMetadata,
    /// `Palisade.Origin` provenance tag.
    PalisadeOrigin,
}

impl BenignStream {
    /// Classifies a stream name ignoring ASCII case, returning `None` if unknown.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        let n = name.to_ascii_lowercase();
        Some(match n.as_str() {
            "zone.identifier" => Self::ZoneIdentifier,
            "smartscreen" => Self::DownloadReputation,
            "encryptable" => Self::Encryptable,
            "favicon" => Self::Favicon,
            "{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}" | "\u{5}summaryinformation" => {
                Self::SummaryInformation
            }
            "palisade.origin" => Self::PalisadeOrigin,
            _ if n
                .strip_prefix("com.")
                .and_then(|r| r.strip_suffix(".attrs"))
                .is_some_and(|m| !m.is_empty()) =>
            {
                Self::SyncMetadata
            }
            _ => return None,
        })
    }
}

/// Metadata and optional sniff result for one alternate data stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamInfo {
    /// Stream name without leading `:` or trailing `:$DATA`.
    pub name: String,
    /// Stream length in bytes.
    pub size: u64,
    /// Known benign stream category, if recognised by name.
    pub benign: Option<BenignStream>,
    /// Whether content is (or failed parsing as) executable; `None` if unread.
    pub is_executable_content: Option<bool>,
}

/// All named alternate data streams reported for one file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FsStreams {
    /// Named data streams in OS enumeration order.
    pub streams: Vec<StreamInfo>,
    /// True if OS enumeration was truncated.
    pub truncated: bool,
}

impl FsStreams {
    /// Builds [`FsStreams`] from an NTFS [`StreamList`] without sniffing content.
    #[must_use]
    pub fn from_list(list: &StreamList) -> Self {
        Self {
            streams: list
                .alternate()
                .map(|s| StreamInfo {
                    name: s.name.clone(),
                    size: s.size,
                    benign: BenignStream::from_name(&s.name),
                    is_executable_content: None,
                })
                .collect(),
            truncated: list.truncated,
        }
    }

    /// Returns whether any stream was sniffed as executable.
    #[must_use]
    pub fn any_executable(&self) -> bool {
        self.streams
            .iter()
            .any(|s| s.is_executable_content == Some(true))
    }

    /// Fail-closed check: true if truncated or any stream is executable or unsniffed.
    #[must_use]
    pub fn may_hide_executable(&self) -> bool {
        self.truncated
            || self
                .streams
                .iter()
                .any(|s| s.is_executable_content != Some(false))
    }

    /// Iterates over streams with unrecognised names.
    pub fn unknown(&self) -> impl Iterator<Item = &StreamInfo> {
        self.streams.iter().filter(|s| s.benign.is_none())
    }
}

/// Returns true if a classification is executable or had a parse error (fail-closed).
#[must_use]
pub fn counts_as_executable(c: &Classification) -> bool {
    c.is_executable_content() || c.parse_error.is_some()
}

/// Classifies stream `name` from `reader` and returns [`counts_as_executable`].
pub fn sniff_stream<R: Read + Seek + ?Sized>(reader: &mut R, name: &str) -> bool {
    counts_as_executable(&classify(reader, Some(OsStr::new(name))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsctx::ntfs::StreamEntry;

    fn entry(name: &str, size: u64) -> StreamEntry {
        StreamEntry {
            name: name.to_owned(),
            kind: "$DATA".to_owned(),
            size,
            allocation_size: size,
        }
    }
    fn sniff(data: &[u8], name: &str) -> bool {
        sniff_stream(&mut std::io::Cursor::new(data), name)
    }

    fn compound_file(sector: u32, clsid: [u8; 16]) -> Vec<u8> {
        let offset = (usize::try_from(sector).unwrap() + 1) << 9;
        let mut b = vec![0_u8; offset + 128];
        b[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        b[0x18..0x20].copy_from_slice(&[0x3e, 0, 3, 0, 0xfe, 0xff, 9, 0]);
        b[0x30..0x34].copy_from_slice(&sector.to_le_bytes());
        let name: Vec<u8> = "Root Entry"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        b[offset..offset + name.len()].copy_from_slice(&name);
        b[offset + 0x40..offset + 0x42]
            .copy_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        b[offset + 0x42] = 5;
        b[offset + 0x50..offset + 0x60].copy_from_slice(&clsid);
        b
    }

    #[test]
    fn tags_list_and_sniffing() {
        for (name, tag) in [
            ("Zone.Identifier", BenignStream::ZoneIdentifier),
            ("ZONE.IDENTIFIER", BenignStream::ZoneIdentifier),
            ("SmartScreen", BenignStream::DownloadReputation),
            ("encryptable", BenignStream::Encryptable),
            ("favicon", BenignStream::Favicon),
            (
                "{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}",
                BenignStream::SummaryInformation,
            ),
            ("\u{5}SummaryInformation", BenignStream::SummaryInformation),
            ("com.example.attrs", BenignStream::SyncMetadata),
            ("palisade.origin", BenignStream::PalisadeOrigin),
        ] {
            assert_eq!(BenignStream::from_name(name), Some(tag), "{name}");
        }
        for name in ["payload", "com.attrs", "zone.identifier2", ""] {
            assert_eq!(BenignStream::from_name(name), None, "{name}");
        }

        let list = StreamList {
            streams: vec![
                entry("", 10),
                entry("Zone.Identifier", 26),
                entry("payload", 4096),
                StreamEntry {
                    kind: "$INDEX_ALLOCATION".to_owned(),
                    ..entry("$I30", 0)
                },
            ],
            truncated: false,
        };
        let mut s = FsStreams::from_list(&list);
        assert_eq!(
            s.streams
                .iter()
                .map(|x| x.name.as_str())
                .collect::<Vec<_>>(),
            ["Zone.Identifier", "payload"]
        );
        assert_eq!(s.unknown().count(), 1);
        assert!(!s.any_executable() && s.may_hide_executable());
        for x in &mut s.streams {
            x.is_executable_content = Some(false);
        }
        assert!(!s.may_hide_executable());
        s.streams[1].is_executable_content = Some(true);
        assert!(s.any_executable() && s.may_hide_executable());
        assert!(
            FsStreams {
                truncated: true,
                ..FsStreams::default()
            }
            .may_hide_executable()
        );
        assert!(!FsStreams::default().may_hide_executable());

        let mut pe = b"MZ".to_vec();
        pe.resize(512, 0);
        assert!(sniff(&pe, "payload") && sniff(b"#!/bin/sh\necho hi\n", "payload"));
        assert!(
            !sniff(b"[ZoneTransfer]\r\nZoneId=3\r\n", "Zone.Identifier")
                && !sniff(b"", "empty")
                && !sniff(b"just some words", "notes")
        );

        const MSI: [u8; 16] = [
            0x84, 0x10, 0x0c, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ];
        let msi = compound_file(200, MSI);
        assert!(msi.len() > 64 * 1024);
        assert_eq!(
            classify(&mut std::io::Cursor::new(&msi[..]), None).content_kind,
            crate::filetype::FileKind::Msi
        );
        assert!(sniff(&msi, "payload"));
        let head = classify(&mut std::io::Cursor::new(&msi[..64 * 1024]), None);
        assert!(
            head.parse_error.is_some()
                && !head.is_executable_content()
                && counts_as_executable(&head)
        );
        assert!(sniff(&msi[..64 * 1024], "payload"));
        assert!(!sniff(&compound_file(200, [7; 16]), "payload"));

        for (name, content) in [
            ("x.bat", &b"@echo off\r\ncopy a b\r\n"[..]),
            ("x.cmd", &b"@echo off\r\ncopy a b\r\n"[..]),
            ("x.ps1", &b"Get-ChildItem | Remove-Item\r\n"[..]),
            (
                "x.hta",
                &b"<html><head><title>t</title></head><body>hi</body></html>"[..],
            ),
        ] {
            assert!(sniff(content, name), "{name}");
        }
        let vbs = b"Set sh = CreateObject(\"WScript.Shell\")\r\nsh.Run \"cmd.exe\"\r\n";
        assert!(sniff(vbs, "notes.txt") && sniff(vbs, "payload"));
    }
}
