//! Property tests for the file-system context parsers (panic-freedom and idempotence).

use palisade_fileid::fsctx::acl::{
    Ace, EvaluationOptions, ObjectKind, SecurityDescriptor, evaluate, mask,
};
use palisade_fileid::fsctx::sid::well_known as wk;
use palisade_fileid::fsctx::{
    STANDARD_UPCASE_CRC, normalize_nt, normalize_win32, parse_upcase_info, parse_zone_identifier,
};
use proptest::prelude::*;

fn path_strategy() -> impl Strategy<Value = String> {
    let pieces = prop::sample::select(vec![
        "\\",
        "/",
        ".",
        "..",
        " ",
        ":",
        "?",
        "C:",
        "c:",
        "UNC",
        "GLOBALROOT",
        "Device",
        "HarddiskVolume3",
        "HarddiskVolumeShadowCopy1",
        "Volume{b75e2c83-0000-0000-0000-602f00000000}",
        "??",
        "Mup",
        "server",
        "share",
        "a",
        "PROGRA~1",
        "CON",
        "nul.txt",
        "$DATA",
        "$I30",
        "$INDEX_ALLOCATION",
        "ß",
        "é",
        "~",
    ]);
    prop::collection::vec(pieces, 0..24).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]
    #[test]
    fn win32_normalisation_is_total_and_idempotent(input in path_strategy()) {
        if let Ok(p) = normalize_win32(&input) {
            let again = normalize_win32(&p.to_win32_string());
            prop_assert!(again.is_ok(), "{input:?} -> {} did not re-parse", p.to_win32_string());
            let a = again.unwrap();
            prop_assert_eq!(
                (a.case_folded(), a.stream(), a.root(), a.components()),
                (p.case_folded(), p.stream(), p.root(), p.components()), "input {:?}", input
            );
            for c in p.components() { prop_assert!(!c.is_empty() && c != "." && c != ".."); }
            for ancestor in p.ancestors() {
                let ancestor = ancestor.unwrap();
                let re = normalize_win32(&ancestor.to_win32_string());
                prop_assert_eq!(re.as_ref().map(|x| x.case_folded()), Ok(ancestor.case_folded()));
            }
        }
    }
    #[test]
    fn nt_normalisation_never_panics(input in path_strategy()) {
        if let Ok(p) = normalize_nt(&input) { prop_assert!(normalize_win32(&p.to_win32_string()).is_ok()); }
    }
    #[test]
    fn arbitrary_strings_never_panic(input in ".{0,64}") {
        let _ = (normalize_win32(&input), normalize_nt(&input));
    }
    #[test]
    fn descriptors_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(sd) = SecurityDescriptor::from_self_relative(&bytes) {
            let _ = evaluate(&sd, ObjectKind::File, &EvaluationOptions::default());
        }
    }
    #[test]
    fn mutated_descriptors_never_panic(flips in prop::collection::vec((0usize..96, any::<u8>()), 1..6)) {
        let base = SecurityDescriptor::new(Some(wk::ADMINISTRATORS), Some(vec![
            Ace::deny(wk::GUESTS, mask::FILE_WRITE_DATA), Ace::allow(wk::USERS, 0x0013_01BF),
        ]));
        let mut bytes = base.to_self_relative().unwrap();
        let len = bytes.len();
        for (at, v) in flips { if let Some(b) = bytes.get_mut(at % len) { *b = v; } }
        if let Ok(sd) = SecurityDescriptor::from_self_relative(&bytes) {
            let _ = evaluate(&sd, ObjectKind::Directory, &EvaluationOptions::default());
        }
    }
    #[test]
    fn zone_identifier_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let m = parse_zone_identifier(&bytes);
        if let (Some(z), Some(s)) = (m.zone, m.strictest_zone) { prop_assert!(s.strictness() >= z.strictness()); }
    }
}

fn put(b: &mut [u8], at: usize, src: impl AsRef<[u8]>) {
    let s = src.as_ref();
    b[at..at + s.len()].copy_from_slice(s);
}
fn put_u16s(b: &mut [u8], pairs: &[(usize, u16)]) {
    for &(at, v) in pairs {
        put(b, at, v.to_le_bytes());
    }
}
fn put_u32s(b: &mut [u8], pairs: &[(usize, u32)]) {
    for &(at, v) in pairs {
        put(b, at, v.to_le_bytes());
    }
}
fn utf16_le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Writes seed inputs for `fsctx_parse` into `PALISADE_FUZZ_SEED_DIR`.
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_fsctx_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, data: &[u8]| std::fs::write(dir.join(name), data).unwrap();
    for (i, p) in [
        r"C:\Program Files\Example\bin\tool.exe",
        r"\\?\C:\Users\Public\Downloads\setup.exe:Zone.Identifier",
        r"\\server\share\dir\..\file.txt",
        r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
        r"\??\UNC\server\share\a.dll",
        r"C:\PROGRA~1\EXAMPL~1\a b\c.ps1",
    ]
    .iter()
    .enumerate()
    {
        write(&format!("seed-path-{i}"), p.as_bytes());
    }
    let sd = SecurityDescriptor::new(
        Some(wk::ADMINISTRATORS),
        Some(vec![
            Ace::deny(wk::GUESTS, mask::FILE_WRITE_DATA),
            Ace::allow(wk::USERS, 0x0013_01BF),
            Ace::allow(wk::EVERYONE, 0x0012_00A9),
        ]),
    );
    write("seed-descriptor", &sd.to_self_relative().unwrap());
    let stream_rec = |name: &str| {
        let nb = utf16_le(name);
        let mut r = vec![0_u8; 24];
        put(&mut r, 4, u32::try_from(nb.len()).unwrap().to_le_bytes());
        put(&mut r, 8, 7_i64.to_le_bytes());
        put(&mut r, 16, 8_i64.to_le_bytes());
        r.extend_from_slice(&nb);
        r.resize(r.len().next_multiple_of(8), 0);
        r
    };
    let mut streams = stream_rec("::$DATA");
    let next = u32::try_from(streams.len()).unwrap();
    put(&mut streams, 0, next.to_le_bytes());
    streams.extend(stream_rec(":Zone.Identifier:$DATA"));
    write("seed-streams", &streams);
    let usn_v2 = |rec_len: u32, buf_len: usize| {
        let mut b = vec![0_u8; buf_len];
        put(&mut b, 0, rec_len.to_le_bytes());
        put(&mut b, 4, 2_u16.to_le_bytes());
        put(&mut b, 24, 12345_i64.to_le_bytes());
        b
    };
    write("seed-usn", &usn_v2(64, 64));
    let mut read = 99_i64.to_le_bytes().to_vec();
    let mut full = usn_v2(72, 60);
    put_u16s(&mut full, &[(56, 10), (58, 60)]);
    full.extend_from_slice(&utf16_le("a.exe"));
    full.extend_from_slice(&[0, 0]);
    read.extend_from_slice(&full);
    write("seed-journal-read", &read);
    let mut upcase = vec![0_u8; 1024];
    put(&mut upcase, 0, b"FILE");
    put_u16s(&mut upcase, &[(4, 0x30), (6, 3), (20, 0x38)]);
    let mut at = 0x38;
    for (name, value) in [("", &[][..]), ("$Info", &[0_u8; 32][..])] {
        let nb = utf16_le(name);
        let val_at = (24 + nb.len()).next_multiple_of(8);
        let len = (val_at + value.len()).next_multiple_of(8);
        put_u32s(
            &mut upcase,
            &[
                (at, 0x80),
                (at + 4, u32::try_from(len).unwrap()),
                (at + 16, u32::try_from(value.len()).unwrap()),
            ],
        );
        upcase[at + 9] = u8::try_from(nb.len() / 2).unwrap();
        put_u16s(
            &mut upcase,
            &[(at + 10, 24), (at + 20, u16::try_from(val_at).unwrap())],
        );
        put(&mut upcase, at + 24, &nb);
        if !value.is_empty() {
            put(
                &mut upcase,
                at + val_at + 8,
                STANDARD_UPCASE_CRC.to_le_bytes(),
            );
        }
        at += len;
    }
    put_u32s(
        &mut upcase,
        &[(at, u32::MAX), (24, u32::try_from(at + 8).unwrap())],
    );
    assert_eq!(parse_upcase_info(&upcase), Ok(Some(STANDARD_UPCASE_CRC)));
    write("seed-upcase", &upcase);
    write("seed-zone", b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.invalid/\r\nHostUrl=https://example.invalid/setup.exe\r\n");
}
