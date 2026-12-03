//! Content tagging (#44, feature `content-rules`).

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]
#![cfg_attr(not(feature = "content-rules"), allow(dead_code))]

mod common;

use common::*;

fn hex(h: &str) -> Vec<u8> {
    h.bytes()
        .filter(u8::is_ascii_hexdigit)
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn pe_with_overlay(overlay: &[u8]) -> Vec<u8> {
    PeBuilder {
        overlay: overlay.to_vec(),
        ..PeBuilder::default()
    }
    .build()
}

fn pe_with_data(data: Vec<u8>) -> Vec<u8> {
    PeBuilder::default()
        .section(
            ".rdata",
            data,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        )
        .build()
}

fn pe_with_resource(name_id: u16, data: Vec<u8>) -> Vec<u8> {
    let mut b = PeBuilder::default();
    b.resources.push(Leaf {
        type_id: 10,
        name_id,
        lang: 0x0409,
        data,
    });
    b.build()
}

fn msi() -> Vec<u8> {
    let mut out = vec![0_u8; 1024];
    out[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    out[0x18] = 0x3e;
    out[0x1a] = 3;
    out[0x1c..0x1e].copy_from_slice(&[0xfe, 0xff]);
    out[0x1e] = 9;
    out[512 + 0x42] = 5;
    out[512 + 0x50..512 + 0x60]
        .copy_from_slice(&hex("84 10 0C 00 00 00 00 00 C0 00 00 00 00 00 00 46"));
    out
}

fn scripted_setup_header() -> Vec<u8> {
    [
        0_u32,
        0xdead_beef,
        0x6c6c_754e,
        0x7466_6f73,
        0x7473_6e49,
        0x100,
        0x200,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}

fn setup_loader_table(version: u32) -> Vec<u8> {
    [
        hex("72 44 6C 50 74 53 CD E6 D7 7B 0B 2A"),
        version.to_le_bytes().to_vec(),
        vec![0; 40],
    ]
    .concat()
}

fn bundle_section(version: u32) -> Vec<u8> {
    [
        0x00f1_4300_u32.to_le_bytes().as_slice(),
        &version.to_le_bytes(),
        &[0x11; 16],
        &[0; 20],
        &1_u32.to_le_bytes(),
        &0x400_u32.to_le_bytes(),
    ]
    .concat()
}

fn bundle(version: u32) -> Vec<u8> {
    let mut b = PeBuilder::default().section(
        "",
        bundle_section(version),
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    b.sections.last_mut().unwrap().name = hex("2E 77 69 78 62 75 72 6E").try_into().unwrap();
    b.build()
}

fn cab() -> Vec<u8> {
    [
        b"MSCF\0\0\0\0".as_slice(),
        &0x60_u32.to_le_bytes(),
        &[0; 52],
    ]
    .concat()
}

fn zip() -> Vec<u8> {
    let mut z = b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\0\0a".to_vec();
    let dir = z.len() as u32;
    z.extend_from_slice(b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0a");
    let size = z.len() as u32 - dir;
    z.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    z.extend_from_slice(&size.to_le_bytes());
    z.extend_from_slice(&dir.to_le_bytes());
    z.extend_from_slice(&[0, 0]);
    z
}

fn seven_zip() -> Vec<u8> {
    [hex("37 7A BC AF 27 1C 00 04"), vec![0; 24]].concat()
}

fn automation_script() -> Vec<u8> {
    [
        hex("A3 48 4B BE 98 6C 4A A9 99 4C 53 0A 86 D6 48 7D"),
        vec![0x11; 8],
        vec![0x5a; 32],
    ]
    .concat()
}

fn frozen_python_cookie() -> Vec<u8> {
    let mut c = hex("4D 45 49 0C 0B 0A 0B 0E");
    for w in [0x1000_u32, 0x800, 0x10, 312] {
        c.extend_from_slice(&w.to_be_bytes());
    }
    c.extend_from_slice(&[0; 64]);
    c
}

/// Assembled from hex so no source file carries the test string verbatim.
fn malware_test_file() -> Vec<u8> {
    hex(
        "58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 \
         29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 \
         49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A",
    )
}

fn seeds() -> Vec<Vec<u8>> {
    vec![
        pe_with_overlay(&msi()),
        pe_with_overlay(&scripted_setup_header()),
        pe_with_resource(11111, setup_loader_table(2)),
        bundle(2),
        pe_with_overlay(b"ISSetupStream\0\x02\0"),
        pe_with_resource(1, cab()),
        pe_with_overlay(&zip()),
        pe_with_overlay(&seven_zip()),
        [b"xx".to_vec(), PeBuilder::dll().build()].concat(),
        pe_with_overlay(&automation_script()),
        pe_with_overlay(&frozen_python_cookie()),
        zip(),
        msi(),
    ]
}

#[test]
#[ignore = "writes fuzz seeds; run with PALISADE_FUZZ_SEED_DIR set"]
fn write_tag_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    std::fs::create_dir_all(&dir).unwrap();
    for (i, seed) in seeds().iter().enumerate() {
        std::fs::write(
            std::path::Path::new(&dir).join(format!("tag-seed-{i:02}")),
            seed,
        )
        .unwrap();
    }
}

#[cfg(feature = "content-rules")]
mod scanning {
    use super::*;
    use std::io::{self, Cursor, Read, Seek, SeekFrom};
    use std::time::Duration;

    use palisade_fileid::filetype::{self, FileKind};
    use palisade_fileid::tags::{
        self, ARCHIVE_EMBEDDED_ARCHIVE, ARCHIVE_EMBEDDED_PE, ARCHIVE_SELF_EXTRACTING_7Z,
        ARCHIVE_SELF_EXTRACTING_CAB, ARCHIVE_SELF_EXTRACTING_ZIP, BUILTIN_TAGS, BUILTIN_VERSION,
        CONTENT_SCAN_ERROR, CONTENT_SCAN_PARTIAL, CONTENT_SCAN_TIMEOUT, Condition, ContentRules,
        INSTALLER_BUNDLE_BOOTSTRAPPER, INSTALLER_MSI_WRAPPER, INSTALLER_SCRIPTED_SETUP,
        INSTALLER_SETUP_LOADER, INSTALLER_SETUP_STREAM, Location, PatternSource, RuleErrorKind,
        RuleSetSource, RuleSource, SCRIPT_COMPILED_AUTOMATION, SCRIPT_FROZEN_PYTHON, ScanLimits,
        ScanStatus, StringSource, TEST_MALWARE_TEST_FILE, TagReport,
    };
    use proptest::prelude::*;

    fn limits() -> ScanLimits {
        ScanLimits {
            timeout: None,
            ..ScanLimits::default()
        }
    }
    fn builtin() -> ContentRules {
        ContentRules::new(None).unwrap()
    }
    fn scan(data: &[u8]) -> TagReport {
        tags::scan_bytes(data, &builtin(), &limits())
    }
    #[track_caller]
    fn assert_tags(data: &[u8], want: &[&str]) {
        let r = scan(data);
        assert_eq!(r.status, ScanStatus::Complete, "{r:?}");
        assert_eq!(r.tags, want);
    }

    fn org_rule(tag: &str, strings: Vec<StringSource>, condition: Condition) -> RuleSource {
        RuleSource {
            tag: tag.to_owned(),
            require_pe: false,
            max_file_size: None,
            unless_start: None,
            strings,
            condition,
        }
    }
    fn s(pattern: PatternSource, location: Location) -> StringSource {
        StringSource { pattern, location }
    }
    fn org(rules: Vec<RuleSource>) -> ContentRules {
        ContentRules::new(Some(&RuleSetSource { version: 3, rules })).unwrap()
    }

    #[test]
    fn every_built_in_tag_has_a_fixture() {
        let fixtures: Vec<(&str, Vec<u8>)> = vec![
            (INSTALLER_MSI_WRAPPER, pe_with_overlay(&msi())),
            (
                INSTALLER_SCRIPTED_SETUP,
                pe_with_overlay(&scripted_setup_header()),
            ),
            (
                INSTALLER_SETUP_LOADER,
                pe_with_resource(11111, setup_loader_table(1)),
            ),
            (INSTALLER_BUNDLE_BOOTSTRAPPER, bundle(2)),
            (
                INSTALLER_SETUP_STREAM,
                pe_with_overlay(b"ISSetupStream\0\x02\0"),
            ),
            (ARCHIVE_SELF_EXTRACTING_CAB, pe_with_resource(1, cab())),
            (ARCHIVE_SELF_EXTRACTING_ZIP, pe_with_overlay(&zip())),
            (ARCHIVE_SELF_EXTRACTING_7Z, pe_with_overlay(&seven_zip())),
            (
                ARCHIVE_EMBEDDED_PE,
                [b"payload:".to_vec(), PeBuilder::default().build()].concat(),
            ),
            (
                ARCHIVE_EMBEDDED_ARCHIVE,
                [vec![0x20; 100], seven_zip()].concat(),
            ),
            (
                SCRIPT_COMPILED_AUTOMATION,
                pe_with_overlay(&automation_script()),
            ),
            (
                SCRIPT_FROZEN_PYTHON,
                pe_with_overlay(&frozen_python_cookie()),
            ),
            (TEST_MALWARE_TEST_FILE, malware_test_file()),
        ];
        assert_eq!(
            fixtures.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            BUILTIN_TAGS,
            "one fixture per built-in tag, in order"
        );
        for (tag, data) in &fixtures {
            let r = scan(data);
            assert!(
                r.has(tag) && r.status == ScanStatus::Complete,
                "{tag}: {r:?}"
            );
        }
    }

    #[test]
    fn builtin_rules_positive_and_negative() {
        let mut other_cfb = msi();
        other_cfb[512 + 0x50] = 0x86;
        let mut wrong_setup = scripted_setup_header();
        wrong_setup[4] ^= 1;
        let inner = PeBuilder::dll().build();
        let mut fake_pe = inner.clone();
        fake_pe[E_LFANEW] = b'X';
        let eicar = malware_test_file();
        let mut cut_eicar = eicar.clone();
        cut_eicar.pop();

        let cases: Vec<(Vec<u8>, &[&str])> = vec![
            // Installers.
            (pe_with_overlay(&msi()), &[INSTALLER_MSI_WRAPPER]),
            (pe_with_data(msi()), &[INSTALLER_MSI_WRAPPER]),
            (pe_with_overlay(&other_cfb), &[]),
            (msi(), &[]),
            (
                pe_with_overlay(&scripted_setup_header()),
                &[INSTALLER_SCRIPTED_SETUP],
            ),
            (pe_with_data(scripted_setup_header()), &[]),
            ([vec![0; 512], scripted_setup_header()].concat(), &[]),
            (pe_with_overlay(&wrong_setup), &[]),
            (
                pe_with_resource(11111, setup_loader_table(1)),
                &[INSTALLER_SETUP_LOADER],
            ),
            (
                pe_with_resource(11111, setup_loader_table(2)),
                &[INSTALLER_SETUP_LOADER],
            ),
            (pe_with_resource(11111, setup_loader_table(0x10)), &[]),
            (bundle(2), &[INSTALLER_BUNDLE_BOOTSTRAPPER]),
            (bundle(3), &[]),
            (pe_with_data(bundle_section(2)), &[]),
            (
                pe_with_overlay(&hex("49 6E 73 74 61 6C 6C 53 68 69 65 6C 64 00 07 00")),
                &[INSTALLER_SETUP_STREAM],
            ),
            (pe_with_data(b"ISSetupStream\0".to_vec()), &[]),
            // Self-extracting & embedded archives.
            (
                pe_with_overlay(&zip()),
                &[ARCHIVE_SELF_EXTRACTING_ZIP, ARCHIVE_EMBEDDED_ARCHIVE],
            ),
            (
                pe_with_overlay(&seven_zip()),
                &[ARCHIVE_SELF_EXTRACTING_7Z, ARCHIVE_EMBEDDED_ARCHIVE],
            ),
            (
                pe_with_overlay(&cab()),
                &[ARCHIVE_SELF_EXTRACTING_CAB, ARCHIVE_EMBEDDED_ARCHIVE],
            ),
            (
                pe_with_resource(1, cab()),
                &[ARCHIVE_SELF_EXTRACTING_CAB, ARCHIVE_EMBEDDED_ARCHIVE],
            ),
            (pe_with_data(zip()), &[ARCHIVE_EMBEDDED_ARCHIVE]),
            (cab(), &[]),
            (seven_zip(), &[]),
            (zip(), &[]),
            (b"Rar!\x1a\x07\x01\0".to_vec(), &[]),
            ([zip(), zip()].concat(), &[]),
            (
                [b"x".to_vec(), b"Rar!\x1a\x07\0".to_vec()].concat(),
                &[ARCHIVE_EMBEDDED_ARCHIVE],
            ),
            (
                [b"x".to_vec(), b"Rar!\x1a\x07\x01\0".to_vec()].concat(),
                &[ARCHIVE_EMBEDDED_ARCHIVE],
            ),
            ([b"x".to_vec(), b"MSCF\x01\0\0\0".to_vec()].concat(), &[]),
            (
                [b"PKXY".to_vec(), vec![0x20; 50], cab()].concat(),
                &[ARCHIVE_EMBEDDED_ARCHIVE],
            ),
            (
                [b"PK\x03\x04".to_vec(), vec![0x20; 50], cab()].concat(),
                &[],
            ),
            // Embedded PE.
            ([vec![0; 3], inner.clone()].concat(), &[ARCHIVE_EMBEDDED_PE]),
            (pe_with_overlay(&inner), &[ARCHIVE_EMBEDDED_PE]),
            (inner, &[]),
            ([vec![0; 3], fake_pe].concat(), &[]),
            (b"....MZ".to_vec(), &[]),
            // Compiled scripts.
            (
                pe_with_overlay(&automation_script()),
                &[SCRIPT_COMPILED_AUTOMATION],
            ),
            (
                pe_with_resource(1, automation_script()),
                &[SCRIPT_COMPILED_AUTOMATION],
            ),
            (automation_script(), &[]),
            (
                pe_with_overlay(&frozen_python_cookie()),
                &[SCRIPT_FROZEN_PYTHON],
            ),
            (
                [vec![0x41; 200_000], frozen_python_cookie()].concat(),
                &[SCRIPT_FROZEN_PYTHON],
            ),
            (
                [vec![0x41; 10], frozen_python_cookie(), vec![0x41; 70_000]].concat(),
                &[],
            ),
            (
                [pe_with_data(frozen_python_cookie()), vec![0; 70_000]].concat(),
                &[],
            ),
            // Anti-malware test file.
            (eicar.clone(), &[TEST_MALWARE_TEST_FILE]),
            (
                [eicar.clone(), b"\r\n".to_vec()].concat(),
                &[TEST_MALWARE_TEST_FILE],
            ),
            (
                [eicar.clone(), vec![b' '; 60]].concat(),
                &[TEST_MALWARE_TEST_FILE],
            ),
            ([eicar.clone(), vec![b' '; 61]].concat(), &[]),
            ([b" ".to_vec(), eicar].concat(), &[]),
            (cut_eicar, &[]),
        ];
        for (data, want) in cases {
            assert_tags(&data, want);
        }

        // `MZ` noise stays within step budget.
        let r = scan(&b"MZ".repeat(100_000));
        assert!(
            r.tags.is_empty() && r.match_steps <= 9 * 100_000 + 68,
            "{}",
            r.match_steps
        );
    }

    #[test]
    fn source_files_do_not_carry_the_test_string() {
        let needle = malware_test_file();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut dirs: Vec<_> = ["src", "tests", "fuzz/fuzz_targets"]
            .iter()
            .map(|d| root.join(d))
            .collect();
        let mut files = 0;
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files += 1;
                    let data = std::fs::read(&path).unwrap();
                    assert!(
                        !data.windows(needle.len()).any(|w| w == needle),
                        "{}",
                        path.display()
                    );
                }
            }
        }
        assert!(files > 20, "the walk found the sources");
        assert!(
            seeds()
                .iter()
                .all(|s| s.windows(needle.len()).all(|w| w != needle))
        );
    }

    #[test]
    fn tags_agree_with_the_classifier_on_pe_images() {
        let mut broken = PeBuilder::default().build();
        broken[COFF_OFFSET + 16] = 0xff;
        for data in [
            PeBuilder::default().build(),
            PeBuilder::pe32().build(),
            pe_with_overlay(&zip()),
            msi(),
            zip(),
            b"MZ".to_vec(),
            broken,
        ] {
            let c = filetype::classify_bytes(&data, None);
            assert_eq!(scan(&data).is_pe, c.content_kind == FileKind::Pe, "{c:?}");
        }
    }

    #[test]
    fn organisation_rules_serde_and_chunk_boundaries() {
        let rules = org(vec![
            org_rule(
                "script:downloads-and-executes",
                vec![
                    s(
                        PatternSource::Text("DownloadFile(".into()),
                        Location::Anywhere,
                    ),
                    s(
                        PatternSource::Text("Start-Process".into()),
                        Location::Anywhere,
                    ),
                    s(
                        PatternSource::WideText("Invoke-Item".into()),
                        Location::Anywhere,
                    ),
                ],
                Condition::AtLeast(2),
            ),
            org_rule(
                "vendor:in-house:signed-build",
                vec![s(
                    PatternSource::Hex("CA FE ?? ?? 0? 99".into()),
                    Location::At(4),
                )],
                Condition::Any,
            ),
            RuleSource {
                require_pe: true,
                ..org_rule(
                    "installer:in-house",
                    vec![s(
                        PatternSource::Text("HOUSE-SETUP".into()),
                        Location::Overlay,
                    )],
                    Condition::Any,
                )
            },
        ]);
        let run = |data: &[u8]| tags::scan_bytes(data, &rules, &limits()).tags;
        assert_eq!(rules.rules_version(), Some(3));
        assert!(rules.rules_digest().is_some() && rules.tags().count() == BUILTIN_TAGS.len() + 3);

        let wide: Vec<u8> = "Invoke-Item x".bytes().flat_map(|b| [b, 0]).collect();
        for (data, want) in [
            (
                b"$c.DownloadFile($u, $p); Start-Process $p".to_vec(),
                vec!["script:downloads-and-executes"],
            ),
            (
                [b"DownloadFile(".to_vec(), wide].concat(),
                vec!["script:downloads-and-executes"],
            ),
            (b"$c.DownloadFile($u, $p)".to_vec(), vec![]),
            (
                b"0123\xca\xfe\x00\x00\x05\x99".to_vec(),
                vec!["vendor:in-house:signed-build"],
            ),
            (b"0123\xca\xfe\x00\x00\x15\x99".to_vec(), vec![]),
            (b"01234\xca\xfe\x00\x00\x05\x99".to_vec(), vec![]),
            (pe_with_overlay(b"HOUSE-SETUP"), vec!["installer:in-house"]),
            (pe_with_data(b"HOUSE-SETUP".to_vec()), vec![]),
            (b"HOUSE-SETUP".to_vec(), vec![]),
        ] {
            assert_eq!(run(&data), want);
        }
        let report = tags::scan_bytes(b"", &rules, &limits());
        assert_eq!(
            (report.rules_version, report.builtin_version),
            (Some(3), BUILTIN_VERSION)
        );

        // Built-in tags cannot be redefined.
        let set = RuleSetSource {
            version: 1,
            rules: vec![org_rule(
                ARCHIVE_EMBEDDED_PE,
                vec![s(PatternSource::Text("xyz".into()), Location::Anywhere)],
                Condition::Any,
            )],
        };
        let e = ContentRules::new(Some(&set)).unwrap_err();
        assert_eq!(
            (e.builtin, e.rule, e.kind),
            (false, Some(0), RuleErrorKind::ReservedTag)
        );

        // Serde round-trip and unknown-field rejection.
        let set = RuleSetSource {
            version: 9,
            rules: vec![org_rule(
                "a:b",
                vec![
                    s(
                        PatternSource::Hex("41 42".into()),
                        Location::Range { start: 1, end: 9 },
                    ),
                    s(PatternSource::PeImage, Location::Tail(100)),
                ],
                Condition::All,
            )],
        };
        let json = serde_json::to_string(&set).unwrap();
        assert_eq!(serde_json::from_str::<RuleSetSource>(&json).unwrap(), set);
        assert!(
            serde_json::from_str::<RuleSetSource>(
                &json.replace("\"require_pe\"", "\"requires_pe\"")
            )
            .is_err()
        );
        let extra = json.replace("\"end\":9", "\"end\":9,\"max\":4");
        assert_ne!(extra, json);
        assert!(serde_json::from_str::<RuleSetSource>(&extra).is_err());

        // Chunk boundary matches (anywhere & fixed offset).
        let rules = org(vec![org_rule(
            "a:boundary",
            vec![s(
                PatternSource::Hex("01 02 03 04 ?? 06 07 08".into()),
                Location::Anywhere,
            )],
            Condition::Any,
        )]);
        let needle = [1, 2, 3, 4, 0xee, 6, 7, 8];
        for shift in 0..=needle.len() {
            let mut data = vec![0_u8; 3 << 20];
            let at = (1 << 20) - shift;
            data[at..at + needle.len()].copy_from_slice(&needle);
            assert_eq!(
                tags::scan_bytes(&data, &rules, &limits()).tags,
                ["a:boundary"],
                "shift {shift}"
            );
        }
        let rules = org(vec![org_rule(
            "a:fixed",
            vec![s(
                PatternSource::Hex("AA BB CC".into()),
                Location::At((1 << 20) - 1),
            )],
            Condition::Any,
        )]);
        let mut data = vec![0_u8; 2 << 20];
        data[(1 << 20) - 1..(1 << 20) + 2].copy_from_slice(&[0xaa, 0xbb, 0xcc]);
        assert_eq!(tags::scan_bytes(&data, &rules, &limits()).tags, ["a:fixed"]);
    }

    // --- Readers for budget, error, and timeout tests. ---

    struct Sparse {
        len: u64,
        pos: u64,
        parts: Vec<(u64, Vec<u8>)>,
        read: u64,
        fail_after: Option<u64>,
    }
    impl Sparse {
        fn new(len: u64, parts: Vec<(u64, Vec<u8>)>) -> Self {
            Self {
                len,
                pos: 0,
                parts,
                read: 0,
                fail_after: None,
            }
        }
    }
    impl Read for Sparse {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_after.is_some_and(|n| self.read >= n) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let n = (self.len.saturating_sub(self.pos)).min(buf.len() as u64) as usize;
            buf[..n].fill(0);
            for (at, data) in &self.parts {
                for (i, b) in data.iter().enumerate() {
                    let off = at + i as u64;
                    if off >= self.pos && off < self.pos + n as u64 {
                        buf[(off - self.pos) as usize] = *b;
                    }
                }
            }
            self.pos += n as u64;
            self.read += n as u64;
            Ok(n)
        }
    }
    impl Seek for Sparse {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.pos = match pos {
                SeekFrom::Start(p) => p,
                SeekFrom::End(d) => self.len.checked_add_signed(d).unwrap(),
                SeekFrom::Current(d) => self.pos.checked_add_signed(d).unwrap(),
            };
            Ok(self.pos)
        }
    }

    struct Flaky {
        data: Vec<u8>,
        pos: usize,
        len: u64,
        step: usize,
        fail_at: usize,
        interrupt_forever: bool,
    }
    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(if self.interrupt_forever {
                    io::ErrorKind::Interrupted
                } else {
                    io::ErrorKind::PermissionDenied
                }
                .into());
            }
            let n = buf
                .len()
                .min(self.step)
                .min(self.fail_at - self.pos)
                .min(self.data.len().saturating_sub(self.pos));
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    impl Seek for Flaky {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            match pos {
                SeekFrom::End(_) => Ok(self.len),
                SeekFrom::Start(p) => {
                    self.pos = p as usize;
                    Ok(p)
                }
                SeekFrom::Current(_) => Ok(self.pos as u64),
            }
        }
    }
    fn flaky(data: Vec<u8>, fail_at: usize) -> Flaky {
        let len = data.len() as u64;
        Flaky {
            data,
            pos: 0,
            len,
            step: 16,
            fail_at,
            interrupt_forever: false,
        }
    }

    struct Liar(Cursor<Vec<u8>>, u64);
    impl Read for Liar {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Seek for Liar {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            match pos {
                SeekFrom::End(_) => Ok(self.1),
                other => self.0.seek(other),
            }
        }
    }

    #[test]
    fn size_and_byte_budgets_on_sparse_files() {
        const GIB: u64 = 1 << 30;
        let d = ScanLimits::default();

        // Match straddling max_file_size.
        let cookie = frozen_python_cookie();
        let len = d.max_file_size + 84;
        let at = len - cookie.len() as u64;
        assert!(at < d.max_file_size && at + 8 > d.max_file_size);
        let mut file = Sparse::new(len, vec![(at, cookie)]);
        let r = tags::scan(&mut file, &builtin(), &limits());
        assert_eq!(
            (r.status, r.tags.as_slice()),
            (
                ScanStatus::Partial,
                &[SCRIPT_FROZEN_PYTHON.into(), CONTENT_SCAN_PARTIAL.into()][..]
            )
        );
        assert!(file.read <= len + 4096, "{}", file.read);

        // 1 GiB sparse file: partial scan finds head & tail, skips middle.
        let mut file = Sparse::new(
            GIB,
            vec![
                (100, seven_zip()),
                (GIB - 1000, frozen_python_cookie()),
                (GIB / 2, cab()),
            ],
        );
        let r = tags::scan(&mut file, &builtin(), &limits());
        assert_eq!((r.status, r.file_size), (ScanStatus::Partial, GIB));
        assert_eq!(
            r.tags,
            [
                ARCHIVE_EMBEDDED_ARCHIVE,
                SCRIPT_FROZEN_PYTHON,
                CONTENT_SCAN_PARTIAL
            ]
        );
        assert!(
            file.read <= d.max_file_size + tags::TAIL_SCAN_LEN + 4096
                && r.bytes_scanned <= d.max_scan_bytes
        );

        // 1 GiB with no size limit: byte budget stops scan cleanly.
        let no_size = ScanLimits {
            max_file_size: u64::MAX,
            ..limits()
        };
        let mut file = Sparse::new(GIB, vec![(100, seven_zip())]);
        let r = tags::scan(&mut file, &builtin(), &no_size);
        assert_eq!(r.status, ScanStatus::Timeout);
        assert_eq!(r.tags, [ARCHIVE_EMBEDDED_ARCHIVE, CONTENT_SCAN_TIMEOUT]);
        assert!(file.read <= no_size.max_scan_bytes);

        // Tight byte budget.
        let tight = ScanLimits {
            max_file_size: u64::MAX,
            max_scan_bytes: 8 << 20,
            ..limits()
        };
        let mut file = Sparse::new(64 << 20, vec![(10, seven_zip())]);
        let r = tags::scan(&mut file, &builtin(), &tight);
        assert_eq!(r.status, ScanStatus::Timeout);
        assert_eq!(r.tags, [ARCHIVE_EMBEDDED_ARCHIVE, CONTENT_SCAN_TIMEOUT]);
        assert!(file.read <= 8 << 20 && r.bytes_scanned <= 8 << 20);

        // Oversized + tight byte budget or read error reports both status tags.
        let mut file = Sparse::new(64 << 20, vec![(10, seven_zip())]);
        let r = tags::scan(
            &mut file,
            &builtin(),
            &ScanLimits {
                max_scan_bytes: 4 << 20,
                ..limits()
            },
        );
        assert_eq!(r.status, ScanStatus::Timeout);
        assert_eq!(
            r.tags,
            [
                ARCHIVE_EMBEDDED_ARCHIVE,
                CONTENT_SCAN_PARTIAL,
                CONTENT_SCAN_TIMEOUT
            ]
        );

        let mut file = Sparse::new(64 << 20, vec![]);
        file.fail_after = Some(1 << 20);
        let r = tags::scan(&mut file, &builtin(), &limits());
        assert_eq!(
            r.status,
            ScanStatus::ReadError(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(r.tags, [CONTENT_SCAN_PARTIAL, CONTENT_SCAN_ERROR]);
    }

    #[test]
    fn step_and_wall_clock_budgets() {
        let data = vec![0x41_u8; 4 << 20];
        let rules = org(vec![org_rule(
            "a:slow",
            vec![s(
                PatternSource::Hex(format!("41 41 {}", "?? ".repeat(250))),
                Location::Anywhere,
            )],
            Condition::Any,
        )]);
        let r = tags::scan_bytes(&data, &rules, &limits());
        assert!(
            r.status == ScanStatus::Complete
                && r.has("a:slow")
                && r.match_steps < 2 * data.len() as u64,
            "{}",
            r.match_steps
        );

        let rules = org(vec![org_rule(
            "a:never",
            vec![s(
                PatternSource::Hex(format!("41 41 {}42", "?? ".repeat(250))),
                Location::Anywhere,
            )],
            Condition::Any,
        )]);
        let r = tags::scan_bytes(
            &data,
            &rules,
            &ScanLimits {
                max_match_steps: 1 << 20,
                ..limits()
            },
        );
        assert_eq!(
            (r.status, r.tags.as_slice()),
            (ScanStatus::Timeout, &[CONTENT_SCAN_TIMEOUT.into()][..])
        );
        assert!(r.match_steps <= 1 << 20);

        // Wall-clock zero timeout.
        let mut file = Sparse::new(16 << 20, vec![]);
        let r = tags::scan(
            &mut file,
            &builtin(),
            &ScanLimits {
                timeout: Some(Duration::ZERO),
                ..ScanLimits::default()
            },
        );
        assert_eq!(
            (r.status, r.tags.as_slice()),
            (ScanStatus::Timeout, &[CONTENT_SCAN_TIMEOUT.into()][..])
        );

        // Interrupted reads stop at deadline.
        let mut r = flaky(vec![0; 4096], 0);
        r.interrupt_forever = true;
        let started = std::time::Instant::now();
        let report = tags::scan(
            &mut r,
            &builtin(),
            &ScanLimits {
                timeout: Some(Duration::from_millis(50)),
                ..ScanLimits::default()
            },
        );
        assert_eq!(report.status, ScanStatus::Timeout);
        assert_eq!(report.tags, [CONTENT_SCAN_TIMEOUT]);
        assert!(started.elapsed() < Duration::from_secs(30));

        // Slow first seek and late last read both count against deadline.
        struct Slow {
            inner: Cursor<Vec<u8>>,
            in_seek: bool,
            delay: Duration,
        }
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.inner.read(buf)?;
                if !self.in_seek && self.inner.position() == self.inner.get_ref().len() as u64 {
                    std::thread::sleep(self.delay);
                }
                Ok(n)
            }
        }
        impl Seek for Slow {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                if self.in_seek && matches!(pos, SeekFrom::End(_)) {
                    std::thread::sleep(self.delay);
                }
                self.inner.seek(pos)
            }
        }
        let limit = ScanLimits {
            timeout: Some(Duration::from_millis(50)),
            ..ScanLimits::default()
        };
        for in_seek in [true, false] {
            let mut r = Slow {
                inner: Cursor::new(vec![0x20; 1000]),
                in_seek,
                delay: Duration::from_millis(120),
            };
            let report = tags::scan(&mut r, &builtin(), &limit);
            assert_eq!(report.status, ScanStatus::Timeout, "in_seek {in_seek}");
            assert_eq!(report.tags, [CONTENT_SCAN_TIMEOUT]);
        }
    }

    #[test]
    fn read_errors_short_reads_seeks_and_start_filters() {
        // Strict seeker refuses seeks past EOF.
        struct Strict(Cursor<Vec<u8>>);
        impl Read for Strict {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Seek for Strict {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                let len = self.0.get_ref().len() as u64;
                let to = match pos {
                    SeekFrom::Start(p) => p,
                    SeekFrom::End(d) => len.checked_add_signed(d).unwrap(),
                    SeekFrom::Current(d) => self.0.position().checked_add_signed(d).unwrap(),
                };
                if to > len {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                self.0.seek(SeekFrom::Start(to))
            }
        }
        let mut mz = vec![0_u8; 0x80];
        mz[..2].copy_from_slice(b"MZ");
        mz[0x3c..0x40].copy_from_slice(&0x9000_u32.to_le_bytes());
        mz.extend_from_slice(&seven_zip());
        let filt_rules = org(vec![RuleSource {
            unless_start: Some(PatternSource::Hex("FF FE".into())),
            ..org_rule(
                "a:b",
                vec![s(PatternSource::Text("xyz".into()), Location::Anywhere)],
                Condition::Any,
            )
        }]);
        for (data, want) in [(mz, vec![ARCHIVE_EMBEDDED_ARCHIVE]), (Vec::new(), vec![])] {
            let r = tags::scan(&mut Strict(Cursor::new(data)), &filt_rules, &limits());
            assert_eq!(
                (r.status, r.tags),
                (
                    ScanStatus::Complete,
                    want.into_iter().map(String::from).collect()
                )
            );
        }

        // Read errors keep prior tags; unseekable reader errors cleanly.
        let mut file = Sparse::new(4 << 20, vec![(10, seven_zip())]);
        file.fail_after = Some(2 << 20);
        let r = tags::scan(&mut file, &builtin(), &limits());
        assert_eq!(
            r.status,
            ScanStatus::ReadError(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(r.tags, [ARCHIVE_EMBEDDED_ARCHIVE, CONTENT_SCAN_ERROR]);

        struct NoSeek;
        impl Read for NoSeek {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
        }
        impl Seek for NoSeek {
            fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }
        assert_eq!(
            tags::scan(&mut NoSeek, &builtin(), &limits()).tags,
            [CONTENT_SCAN_ERROR]
        );

        // Bytes before read error are counted and scanned.
        let data = [vec![0x20; 40], seven_zip(), vec![0x20; 4000]].concat();
        let report = tags::scan(&mut flaky(data, 100), &builtin(), &limits());
        assert_eq!(
            report.status,
            ScanStatus::ReadError(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(report.tags, [ARCHIVE_EMBEDDED_ARCHIVE, CONTENT_SCAN_ERROR]);
        assert_eq!(report.bytes_scanned, 4 + 64 + 100);

        // Short read followed by spent step budget is still ReadError.
        let rules = org(vec![RuleSource {
            unless_start: Some(PatternSource::Hex("FF FE".into())),
            ..org_rule(
                "a:b",
                vec![s(PatternSource::Hex("41 42 43".into()), Location::At(4))],
                Condition::Any,
            )
        }]);
        let report = tags::scan(
            &mut Liar(Cursor::new(b"0123ABC456".to_vec()), 50),
            &rules,
            &ScanLimits {
                max_match_steps: 6,
                ..limits()
            },
        );
        assert_eq!(
            report.status,
            ScanStatus::ReadError(io::ErrorKind::UnexpectedEof),
            "{report:?}"
        );
        assert_eq!(report.tags, [CONTENT_SCAN_ERROR]);

        // File shorter than reported fails conservatively.
        let data = [vec![1; 50], seven_zip()].concat();
        let report = tags::scan(
            &mut Liar(Cursor::new(data.clone()), 10 << 20),
            &builtin(),
            &limits(),
        );
        assert_eq!(
            report.status,
            ScanStatus::ReadError(io::ErrorKind::UnexpectedEof)
        );
        assert_eq!(report.tags, [ARCHIVE_EMBEDDED_ARCHIVE, CONTENT_SCAN_ERROR]);
        assert!(
            report.bytes_scanned <= 2 * data.len() as u64,
            "{}",
            report.bytes_scanned
        );
        for len in [10, 0x41, 0x100, 0x500] {
            let report = tags::scan(
                &mut Liar(
                    Cursor::new(PeBuilder::default().build()[..len].to_vec()),
                    1 << 20,
                ),
                &builtin(),
                &limits(),
            );
            assert_eq!(
                report.status,
                ScanStatus::ReadError(io::ErrorKind::UnexpectedEof),
                "{len}"
            );
            assert_eq!(
                report.tags.last().map(String::as_str),
                Some(CONTENT_SCAN_ERROR)
            );
        }

        // Unchecked start filter never lets a rule through.
        let archive = [zip(), vec![0; 3 << 20], zip()].concat();
        let r = tags::scan_bytes(
            &archive,
            &builtin(),
            &ScanLimits {
                max_file_size: 1,
                ..limits()
            },
        );
        assert_eq!(
            (r.status, r.tags.as_slice()),
            (ScanStatus::Partial, &[CONTENT_SCAN_PARTIAL.into()][..])
        );

        let rules = org(vec![RuleSource {
            unless_start: Some(PatternSource::Hex("AA BB".into())),
            ..org_rule(
                "a:filtered",
                vec![s(PatternSource::Hex("AA".into()), Location::At(0))],
                Condition::Any,
            )
        }]);
        let data = [vec![0xaa, 0xbb], vec![0; 100]].concat();
        for steps in 0..200 {
            let r = tags::scan_bytes(
                &data,
                &rules,
                &ScanLimits {
                    max_match_steps: steps,
                    ..limits()
                },
            );
            assert!(!r.has("a:filtered"), "{steps}: {r:?}");
        }
        assert!(tags::scan_bytes(&[0xaa, 0xcc], &rules, &limits()).has("a:filtered"));
        assert!(
            !tags::scan(&mut Liar(Cursor::new(vec![0xaa]), 100), &rules, &limits())
                .has("a:filtered")
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn scans_are_bounded_and_consistent(
            seed in 0..13_usize,
            edits in prop::collection::vec((any::<usize>(), any::<u8>()), 0..16),
            cut in any::<usize>(),
            max_scan_bytes in 0..300_000_u64,
        ) {
            let mut data = seeds()[seed].clone();
            for (at, b) in edits {
                let len = data.len();
                data[at % len] = b;
            }
            data.truncate(cut % (data.len() + 1));
            let lim = ScanLimits { max_scan_bytes, ..limits() };
            let r = tags::scan_bytes(&data, &builtin(), &lim);
            prop_assert!(r.bytes_scanned <= max_scan_bytes);
            prop_assert!(r.match_steps <= lim.max_match_steps);
            prop_assert_eq!(r.file_size, data.len() as u64);
            let status_tags = r.tags.iter().filter(|t| t.starts_with("content_scan_")).count();
            prop_assert_eq!(status_tags, usize::from(r.status != ScanStatus::Complete));
            if r.status == ScanStatus::Complete {
                let c = filetype::classify_bytes(&data, None);
                prop_assert_eq!(r.is_pe, c.content_kind == FileKind::Pe);
                prop_assert_eq!(&r, &scan(&data));
            }
        }
    }
}
