//! NE, LE, and LX identity reader (#45): names, warnings, rejections, and fuzz/proptest checks.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use palisade_fileid::pe::legacy::{
    self, LegacyError, LegacyFormat, LegacyWarning, NameKind, TargetOs,
};
use proptest::prelude::*;

const E_LFANEW: usize = 0x80;

fn put<const N: usize>(d: &mut [u8], at: usize, b: [u8; N]) {
    d[at..at + N].copy_from_slice(&b);
}
fn table(name: &[u8]) -> Vec<u8> {
    [&[name.len() as u8][..], name, &[0, 0, 0]].concat()
}
fn dos(len: usize) -> Vec<u8> {
    let mut d = vec![0_u8; len];
    put(&mut d, 0, *b"MZ");
    put(&mut d, 0x3c, (E_LFANEW as u32).to_le_bytes());
    d
}
fn img(sig: &[u8; 2], name: &[u8], desc: &[u8]) -> Vec<u8> {
    let (res, non) = (table(name), table(desc));
    let res_at = E_LFANEW + if sig == b"NE" { 0x40 } else { 0x90 };
    let non_at = res_at + res.len();
    let mut d = dos(non_at + non.len());
    put(&mut d, E_LFANEW, *sig);
    if sig == b"NE" {
        d[E_LFANEW + 0x36] = 2;
        put(&mut d, E_LFANEW + 0x20, (non.len() as u16).to_le_bytes());
        put(&mut d, E_LFANEW + 0x26, 0x40_u16.to_le_bytes());
        put(&mut d, E_LFANEW + 0x2c, (non_at as u32).to_le_bytes());
    } else {
        put(&mut d, E_LFANEW + 0x0a, 4_u16.to_le_bytes());
        put(&mut d, E_LFANEW + 0x58, 0x90_u32.to_le_bytes());
        put(&mut d, E_LFANEW + 0x88, (non_at as u32).to_le_bytes());
        put(&mut d, E_LFANEW + 0x8c, (non.len() as u32).to_le_bytes());
    }
    d[res_at..non_at].copy_from_slice(&res);
    d[non_at..].copy_from_slice(&non);
    d
}
fn mutate(mut d: Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    f(&mut d);
    d
}
fn seeds() -> Vec<Vec<u8>> {
    vec![
        img(b"NE", b"SAMPLE", b"Sample 16-bit library"),
        img(b"LE", b"SAMPLED", b"Sample virtual device"),
        img(b"LX", b"SAMPLE32", b"Sample linear module"),
    ]
}

#[test]
fn valid_images_parse_names_and_metadata() {
    let info = legacy::parse(&img(b"NE", b"SAMPLE", b"Sample  16-bit library")).unwrap();
    let (name, desc) = (info.module_name.unwrap(), info.description.unwrap());
    assert_eq!(
        (info.format, info.target_os, name.text.as_str(), name.offset),
        (
            LegacyFormat::Ne,
            Some(TargetOs::Windows),
            "SAMPLE",
            (E_LFANEW + 0x40) as u64
        )
    );
    assert!(
        name.normalized.matches("sample")
            && desc.normalized.normalized() == "Sample 16-bit library"
            && info.warnings.is_empty()
    );

    for (sig, fmt) in [(b"LE", LegacyFormat::Le), (b"LX", LegacyFormat::Lx)] {
        let info = legacy::parse(&img(sig, b"SAMPLED", b"Sample driver")).unwrap();
        assert_eq!(
            (
                info.format,
                info.target_os,
                info.module_name.unwrap().text.as_str(),
                info.description.unwrap().text.as_str()
            ),
            (fmt, Some(TargetOs::Win386), "SAMPLED", "Sample driver")
        );
        assert!(info.warnings.is_empty());
    }
    let info = legacy::parse(&img(b"NE", b"CAF\xc9", b"ok")).unwrap();
    let name = info.module_name.unwrap();
    assert_eq!(
        (
            name.text.as_str(),
            name.non_ascii,
            name.raw.as_slice(),
            info.description.unwrap().non_ascii
        ),
        ("CAF\u{FFFD}", true, &b"CAF\xc9"[..], false)
    );

    let empty = legacy::parse(&img(b"NE", b"", b"")).unwrap();
    assert_eq!(
        (
            empty.module_name,
            empty.description,
            empty.warnings.is_empty()
        ),
        (None, None, true)
    );
}

#[test]
fn warnings_and_rejected_files() {
    for (data, want_name, desc_none, want_hdr, warn) in [
        (
            mutate(img(b"NE", b"SAMPLE", b"Sample library"), |d| {
                d.truncate(d.len() - 6)
            }),
            Some(Some("SAMPLE")),
            true,
            None,
            LegacyWarning::NameTruncated(NameKind::Description),
        ),
        (
            mutate(img(b"NE", b"SAMPLE", b"Sample library"), |d| {
                put(d, E_LFANEW + 0x20, 4_u16.to_le_bytes())
            }),
            None,
            true,
            None,
            LegacyWarning::NameOutsideTable(NameKind::Description),
        ),
        (
            mutate(img(b"NE", b"SAMPLE", b"x"), |d| {
                put(d, E_LFANEW + 0x26, 0xfff0_u16.to_le_bytes())
            }),
            Some(None),
            false,
            None,
            LegacyWarning::TableOutOfBounds(NameKind::ModuleName),
        ),
        (
            mutate(img(b"NE", b"SAMPLE", b"x"), |d| d.truncate(E_LFANEW + 0x10)),
            Some(None),
            false,
            Some((LegacyFormat::Ne, None)),
            LegacyWarning::HeaderTruncated,
        ),
        (
            mutate(img(b"LX", b"SAMPLE", b"x"), |d| d[E_LFANEW + 2] = 1),
            Some(None),
            false,
            None,
            LegacyWarning::BigEndian,
        ),
    ] {
        let info = legacy::parse(&data).unwrap();
        if let Some(exp) = want_name {
            assert_eq!(info.module_name.as_ref().map(|n| n.text.as_str()), exp);
        }
        if desc_none {
            assert_eq!(info.description, None);
        }
        if let Some((fmt, os)) = want_hdr {
            assert_eq!((info.format, info.target_os), (fmt, os));
        }
        assert_eq!(info.warnings, [warn]);
    }
    for (data, err) in [
        (b"MZ".to_vec(), LegacyError::TooSmall),
        (vec![0; 64], LegacyError::NoDosSignature),
        (
            mutate(dos(0x100), |d| put(d, E_LFANEW, *b"PE\0\0")),
            LegacyError::NoSignature,
        ),
        (
            mutate(dos(0x40), |d| put(d, 0x3c, 0x200_u32.to_le_bytes())),
            LegacyError::LfanewOutOfRange(0x200),
        ),
        (
            mutate(dos(0x40), |d| put(d, 0x3c, u32::MAX.to_le_bytes())),
            LegacyError::LfanewOutOfRange(u32::MAX),
        ),
    ] {
        assert_eq!(legacy::parse(&data), Err(err));
    }
}

fn check(data: &[u8]) {
    let Ok(info) = legacy::parse(data) else {
        return;
    };
    assert!(info.warnings.len() <= 2);
    for n in [&info.module_name, &info.description].into_iter().flatten() {
        let at = usize::try_from(n.offset).unwrap();
        assert_eq!(
            (
                usize::from(data[at]),
                &data[at + 1..at + 1 + n.raw.len()],
                n.text.chars().count()
            ),
            (n.raw.len(), n.raw.as_slice(), n.raw.len())
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]
    #[test]
    fn mutated_images_never_panic(seed in 0usize..3, edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..16), cut in any::<usize>()) {
        let mut data = seeds()[seed].clone();
        let len = data.len();
        for (at, value) in edits { data[at % len] = value; }
        data.truncate(cut % (len + 1));
        check(&data);
    }
    #[test]
    fn random_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) { check(&data); }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_legacy_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    std::fs::create_dir_all(&dir).unwrap();
    for (i, seed) in seeds().iter().enumerate() {
        std::fs::write(
            std::path::Path::new(&dir).join(format!("seed-legacy-{i}")),
            seed,
        )
        .unwrap();
    }
}
