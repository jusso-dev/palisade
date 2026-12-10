//! Shannon entropy and file-type magic bytes.
//!
//! Encrypted data looks random: close to 8 bits of entropy per byte. So do
//! compressed formats (archives, office documents, most images and media),
//! so a high-entropy write is only a signal when the data does not start
//! with the magic bytes of a compressed format ([`compressed_format`]).
//!
//! The samples are the first and last [`SAMPLE_LEN`] bytes of a write
//! stream, which the minifilter (#8) captures so the engine never re-reads
//! the file. Partial encryption (only the first 4 KiB) still shows in the
//! first sample.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// The length of one entropy sample: 4 KiB.
pub const SAMPLE_LEN: usize = 4096;

/// The fewest bytes a sample needs for its entropy to mean anything. A
/// shorter sample cannot reach 7.5 bits per byte anyway (at most
/// `log2(len)`), and is treated as 0.
pub const MIN_SAMPLE_LEN: usize = 256;

/// The Shannon entropy of `data` in bits per byte, 0 to 8, over at most its
/// first [`SAMPLE_LEN`] bytes. Samples shorter than [`MIN_SAMPLE_LEN`] are 0.
#[must_use]
pub fn shannon(data: &[u8]) -> f64 {
    let data = data.get(..SAMPLE_LEN).unwrap_or(data);
    if data.len() < MIN_SAMPLE_LEN {
        return 0.0;
    }
    let mut counts = [0_u32; 256];
    for &b in data {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c = c.saturating_add(1);
        }
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

/// `bits` (per byte) in thousandths, clamped to 0..=8000, for values that
/// must compare exactly (events, configuration).
#[must_use]
pub fn to_millibits(bits: f64) -> u32 {
    let clamped = (bits * 1000.0).round().clamp(0.0, 8000.0);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number in 0..=8000, or NaN, which casts to 0"
    )]
    let out = clamped as u32;
    out
}

/// A file format recognised by its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// ZIP, and the formats built on it (office open XML, open document,
    /// Java archives).
    Zip,
    /// gzip.
    Gzip,
    /// 7z.
    SevenZip,
    /// RAR.
    Rar,
    /// xz.
    Xz,
    /// bzip2.
    Bzip2,
    /// Zstandard.
    Zstd,
    /// Cabinet.
    Cab,
    /// JPEG.
    Jpeg,
    /// PNG.
    Png,
    /// GIF.
    Gif,
    /// RIFF containers (WebP, AVI, WAV).
    Riff,
    /// ISO base media (MP4, MOV, HEIC): `ftyp` at offset 4.
    IsoMedia,
    /// MP3 with an ID3 tag.
    Mp3,
    /// FLAC.
    Flac,
    /// Ogg.
    Ogg,
    /// PDF.
    Pdf,
    /// The compound file binary format (legacy office documents, MSI).
    Compound,
    /// BMP.
    Bmp,
    /// TIFF.
    Tiff,
    /// SQLite database.
    Sqlite,
    /// PE images.
    Pe,
    /// Rich text.
    Rtf,
    /// PSD image.
    Psd,
    /// VHDX virtual disk.
    Vhdx,
    /// QCOW virtual disk.
    Qcow,
}

impl Format {
    /// Whether the format is compressed, so random-looking data is normal.
    #[must_use]
    pub const fn is_compressed(self) -> bool {
        matches!(
            self,
            Self::Zip
                | Self::Gzip
                | Self::SevenZip
                | Self::Rar
                | Self::Xz
                | Self::Bzip2
                | Self::Zstd
                | Self::Cab
                | Self::Jpeg
                | Self::Png
                | Self::Gif
                | Self::Riff
                | Self::IsoMedia
                | Self::Mp3
                | Self::Flac
                | Self::Ogg
        )
    }
}

/// The magic-byte table: a format and its first bytes.
const MAGIC: &[(Format, &[u8])] = &[
    (Format::Zip, b"PK\x03\x04"),
    (Format::Zip, b"PK\x05\x06"),
    (Format::Gzip, b"\x1f\x8b"),
    (Format::SevenZip, b"7z\xbc\xaf\x27\x1c"),
    (Format::Rar, b"Rar!\x1a\x07"),
    (Format::Xz, b"\xfd7zXZ\x00"),
    (Format::Bzip2, b"BZh"),
    (Format::Zstd, b"\x28\xb5\x2f\xfd"),
    (Format::Cab, b"MSCF"),
    (Format::Jpeg, b"\xff\xd8\xff"),
    (Format::Png, b"\x89PNG\r\n\x1a\n"),
    (Format::Gif, b"GIF8"),
    (Format::Riff, b"RIFF"),
    (Format::Mp3, b"ID3"),
    (Format::Flac, b"fLaC"),
    (Format::Ogg, b"OggS"),
    (Format::Pdf, b"%PDF"),
    (Format::Compound, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    (Format::Bmp, b"BM"),
    (Format::Tiff, b"II*\x00"),
    (Format::Tiff, b"MM\x00*"),
    (Format::Sqlite, b"SQLite format 3\x00"),
    (Format::Pe, b"MZ"),
    (Format::Rtf, b"{\\rtf"),
    (Format::Psd, b"8BPS"),
    (Format::Vhdx, b"vhdxfile"),
    (Format::Qcow, b"QFI\xfb"),
];

/// The format `head` starts with, if the table knows it.
#[must_use]
pub fn sniff(head: &[u8]) -> Option<Format> {
    if head.get(4..8) == Some(b"ftyp") {
        return Some(Format::IsoMedia);
    }
    MAGIC
        .iter()
        .find(|(_, magic)| head.starts_with(magic))
        .map(|(format, _)| *format)
}

/// The format `head` starts with, if it is a compressed one.
#[must_use]
pub fn compressed_format(head: &[u8]) -> Option<Format> {
    sniff(head).filter(|f| f.is_compressed())
}

/// The format a file with extension `ext` (lowercase, no dot) must start
/// with, for the extensions whose format has magic bytes.
#[must_use]
pub fn expected_format(ext: &str) -> Option<Format> {
    Some(match ext {
        "docx" | "docm" | "dotx" | "xlsx" | "xlsm" | "xltx" | "pptx" | "pptm" | "potx" | "odt"
        | "ods" | "odp" | "odg" | "zip" | "jar" | "epub" | "vsdx" => Format::Zip,
        "gz" | "tgz" => Format::Gzip,
        "7z" => Format::SevenZip,
        "rar" => Format::Rar,
        "xz" => Format::Xz,
        "bz2" => Format::Bzip2,
        "zst" => Format::Zstd,
        "cab" => Format::Cab,
        "jpg" | "jpeg" | "jpe" => Format::Jpeg,
        "png" => Format::Png,
        "gif" => Format::Gif,
        "webp" | "avi" | "wav" => Format::Riff,
        "mp4" | "m4a" | "m4v" | "mov" | "heic" | "heif" | "3gp" => Format::IsoMedia,
        "flac" => Format::Flac,
        "ogg" | "oga" | "ogv" => Format::Ogg,
        "pdf" => Format::Pdf,
        "doc" | "dot" | "xls" | "xlt" | "ppt" | "pot" | "msg" | "msi" | "vsd" | "pub" => {
            Format::Compound
        }
        "bmp" => Format::Bmp,
        "tif" | "tiff" => Format::Tiff,
        "sqlite" | "sqlite3" => Format::Sqlite,
        "exe" | "dll" | "sys" => Format::Pe,
        "rtf" => Format::Rtf,
        "psd" => Format::Psd,
        "vhdx" => Format::Vhdx,
        "qcow2" => Format::Qcow,
        _ => return None,
    })
}

/// Whether `head` contradicts the format extension `ext` promises: the
/// extension has magic bytes and `head` (long enough to hold them) does
/// not start with them. Empty and very short heads never mismatch.
#[must_use]
pub fn magic_mismatch(ext: &str, head: &[u8]) -> Option<Format> {
    let expected = expected_format(ext)?;
    if head.len() < 16 {
        return None;
    }
    let ok = match expected {
        Format::IsoMedia => head.get(4..8) == Some(b"ftyp"),
        // An MP3 file may start with a frame sync instead of a tag.
        Format::Mp3 => head.starts_with(b"ID3") || head.first() == Some(&0xff),
        other => MAGIC
            .iter()
            .any(|(f, magic)| *f == other && head.starts_with(magic)),
    };
    (!ok).then_some(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed.to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn constant_data_has_zero_entropy() {
        assert!(shannon(&[b'a'; SAMPLE_LEN]) < 0.001);
    }

    #[test]
    fn random_data_is_close_to_eight_bits() {
        let h = shannon(&pseudo_random(SAMPLE_LEN, 7));
        assert!(h > 7.9, "{h}");
    }

    #[test]
    fn every_byte_value_once_is_exactly_eight_bits() {
        let data: Vec<u8> = (0..=255_u8).collect();
        assert!((shannon(&data) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn english_text_is_well_below_the_threshold() {
        let text = "The quick brown fox jumps over the lazy dog. ".repeat(100);
        let h = shannon(text.as_bytes());
        assert!(h < 5.0, "{h}");
    }

    #[test]
    fn short_samples_count_as_zero() {
        assert!(shannon(&pseudo_random(MIN_SAMPLE_LEN - 1, 3)).abs() < f64::EPSILON);
        assert!(shannon(&[]).abs() < f64::EPSILON);
    }

    #[test]
    fn only_the_first_sample_is_measured() {
        let mut data = vec![0_u8; SAMPLE_LEN];
        data.extend(pseudo_random(SAMPLE_LEN * 4, 9));
        assert!(shannon(&data) < 0.001);
    }

    #[test]
    fn millibits_round_and_clamp() {
        assert_eq!(to_millibits(7.5), 7500);
        assert_eq!(to_millibits(7.99949), 7999);
        assert_eq!(to_millibits(-1.0), 0);
        assert_eq!(to_millibits(9.0), 8000);
        assert_eq!(to_millibits(f64::NAN), 0);
    }

    #[test]
    fn compressed_formats_are_recognised() {
        for head in [
            &b"PK\x03\x04rest"[..],
            b"\x1f\x8b\x08",
            b"\xff\xd8\xff\xe0",
            b"\x89PNG\r\n\x1a\n",
            b"\0\0\0\x18ftypmp42",
            b"7z\xbc\xaf\x27\x1c",
        ] {
            assert!(compressed_format(head).is_some(), "{head:?}");
        }
        for head in [&b"%PDF-1.7"[..], b"MZ\x90\0", b"plain text", b""] {
            assert!(compressed_format(head).is_none(), "{head:?}");
        }
    }

    #[test]
    fn a_docx_must_start_like_a_zip() {
        let mut good = b"PK\x03\x04".to_vec();
        good.resize(64, 0);
        assert_eq!(magic_mismatch("docx", &good), None);
        assert_eq!(
            magic_mismatch("docx", &pseudo_random(64, 1)),
            Some(Format::Zip)
        );
    }

    #[test]
    fn unknown_extensions_and_short_heads_never_mismatch() {
        assert_eq!(magic_mismatch("txt", &pseudo_random(64, 1)), None);
        assert_eq!(magic_mismatch("locked", &pseudo_random(64, 1)), None);
        assert_eq!(magic_mismatch("pdf", b"short"), None);
    }

    #[test]
    fn iso_media_is_matched_at_offset_four() {
        let mut head = b"\0\0\0\x20ftypheic".to_vec();
        head.resize(32, 0);
        assert_eq!(magic_mismatch("heic", &head), None);
        assert_eq!(magic_mismatch("mp4", &[0_u8; 32]), Some(Format::IsoMedia));
    }

    #[test]
    fn every_expected_format_has_magic_in_the_table() {
        for ext in [
            "docx", "gz", "7z", "rar", "xz", "bz2", "zst", "cab", "jpg", "png", "gif", "webp",
            "flac", "ogg", "pdf", "doc", "bmp", "tif", "sqlite", "exe", "rtf", "psd", "vhdx",
            "qcow2",
        ] {
            let f = expected_format(ext).unwrap();
            assert!(MAGIC.iter().any(|(m, _)| *m == f), "{ext}");
        }
    }
}
