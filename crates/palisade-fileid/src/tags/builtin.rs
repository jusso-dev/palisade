//! Built-in, read-only content tag rules.

#![forbid(unsafe_code)]

use super::rules::{Condition, Location, PatternSource, RuleSource, StringSource};

/// Version of the built-in rules; bumped when tagging behaviour changes.
pub const BUILTIN_VERSION: u16 = 1;

/// All built-in tags in evaluation and reporting order.
pub const BUILTIN_TAGS: &[&str] = &[
    INSTALLER_MSI_WRAPPER,
    INSTALLER_SCRIPTED_SETUP,
    INSTALLER_SETUP_LOADER,
    INSTALLER_BUNDLE_BOOTSTRAPPER,
    INSTALLER_SETUP_STREAM,
    ARCHIVE_SELF_EXTRACTING_CAB,
    ARCHIVE_SELF_EXTRACTING_ZIP,
    ARCHIVE_SELF_EXTRACTING_7Z,
    ARCHIVE_EMBEDDED_PE,
    ARCHIVE_EMBEDDED_ARCHIVE,
    SCRIPT_COMPILED_AUTOMATION,
    SCRIPT_FROZEN_PYTHON,
    TEST_MALWARE_TEST_FILE,
];

/// PE image carrying a compound file header and MSI root CLSID.
pub const INSTALLER_MSI_WRAPPER: &str = "installer:msi-wrapper";
/// PE image with a script-driven installer header in its overlay.
pub const INSTALLER_SCRIPTED_SETUP: &str = "installer:scripted-setup";
/// PE image containing a Pascal-scripted setup loader offset table.
pub const INSTALLER_SETUP_LOADER: &str = "installer:setup-loader";
/// PE image with a bundle bootstrapper section name and header.
pub const INSTALLER_BUNDLE_BOOTSTRAPPER: &str = "installer:bundle-bootstrapper";
/// PE image with a commercial setup-authoring stream signature in its overlay.
pub const INSTALLER_SETUP_STREAM: &str = "installer:setup-stream";
/// PE image carrying a cabinet (`MSCF`) header after offset 0.
pub const ARCHIVE_SELF_EXTRACTING_CAB: &str = "archive:self-extracting-cab";
/// PE image with a ZIP local file header in its overlay.
pub const ARCHIVE_SELF_EXTRACTING_ZIP: &str = "archive:self-extracting-zip";
/// PE image with a 7z signature in its overlay.
pub const ARCHIVE_SELF_EXTRACTING_7Z: &str = "archive:self-extracting-7z";
/// File containing an embedded PE image after offset 0.
pub const ARCHIVE_EMBEDDED_PE: &str = "archive:embedded-pe";
/// Non-ZIP file containing a CAB, 7z, RAR or ZIP signature after offset 0.
pub const ARCHIVE_EMBEDDED_ARCHIVE: &str = "archive:embedded-archive";
/// PE image carrying a compiled desktop-automation script marker.
pub const SCRIPT_COMPILED_AUTOMATION: &str = "script:compiled-automation";
/// Frozen Python application archive cookie in overlay or last 64 KiB.
pub const SCRIPT_FROZEN_PYTHON: &str = "script:frozen-python";
/// Standard 68-byte anti-malware test string at offset 0 of a file <= 128 bytes.
pub const TEST_MALWARE_TEST_FILE: &str = "test:malware-test-file";

const CFB_HEADER: &str =
    "D0 CF 11 E0 A1 B1 1A E1 00000000 00000000 00000000 00000000 ?? 00 0? 00 FE FF";
const BUNDLE_NAME_SEARCH_END: u64 = 0x10_0000 + 4 + 20 + 0xffff + 1024 * 40;
const MSI_CLSID: &str = "84 10 0C 00 00 00 00 00 C0 00 00 00 00 00 00 46";
const CAB: &str = "4D 53 43 46 00 00 00 00";
const ZIP_LOCAL: &str = "50 4B 03 04";
const SEVEN_ZIP: &str = "37 7A BC AF 27 1C";
const RAR4: &str = "52 61 72 21 1A 07 00";
const RAR5: &str = "52 61 72 21 1A 07 01 00";

pub(super) const MALWARE_TEST_STRING: &str = "\
    58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 \
    29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 \
    49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A";

pub(super) fn rules() -> Vec<RuleSource> {
    use Condition::{All, Any};
    use Location::{Anywhere, At, From, Overlay, Range, Tail};
    let s = |hex: &str, location| StringSource {
        pattern: PatternSource::Hex(hex.to_owned()),
        location,
    };
    let rule = |tag: &str, require_pe, strings, condition| RuleSource {
        tag: tag.to_owned(),
        require_pe,
        max_file_size: None,
        unless_start: None,
        strings,
        condition,
    };
    vec![
        rule(
            INSTALLER_MSI_WRAPPER,
            true,
            vec![s(CFB_HEADER, From(1)), s(MSI_CLSID, Anywhere)],
            All,
        ),
        rule(
            INSTALLER_SCRIPTED_SETUP,
            true,
            vec![s(
                "?? ?? ?? ?? EF BE AD DE 4E 75 6C 6C 73 6F 66 74 49 6E 73 74",
                Overlay,
            )],
            Any,
        ),
        rule(
            INSTALLER_SETUP_LOADER,
            true,
            vec![s(
                "72 44 6C 50 74 53 CD E6 D7 7B 0B 2A 0? 00 00 00",
                Anywhere,
            )],
            Any,
        ),
        rule(
            INSTALLER_BUNDLE_BOOTSTRAPPER,
            true,
            vec![
                s(
                    "2E 77 69 78 62 75 72 6E",
                    Range {
                        start: 0,
                        end: BUNDLE_NAME_SEARCH_END,
                    },
                ),
                s("00 43 F1 00 02 00 00 00", Anywhere),
            ],
            All,
        ),
        rule(
            INSTALLER_SETUP_STREAM,
            true,
            vec![
                s("49 6E 73 74 61 6C 6C 53 68 69 65 6C 64 00", Overlay),
                s("49 53 53 65 74 75 70 53 74 72 65 61 6D 00", Overlay),
            ],
            Any,
        ),
        rule(
            ARCHIVE_SELF_EXTRACTING_CAB,
            true,
            vec![s(CAB, From(1))],
            Any,
        ),
        rule(
            ARCHIVE_SELF_EXTRACTING_ZIP,
            true,
            vec![s(ZIP_LOCAL, Overlay)],
            Any,
        ),
        rule(
            ARCHIVE_SELF_EXTRACTING_7Z,
            true,
            vec![s(SEVEN_ZIP, Overlay)],
            Any,
        ),
        rule(
            ARCHIVE_EMBEDDED_PE,
            false,
            vec![StringSource {
                pattern: PatternSource::PeImage,
                location: From(1),
            }],
            Any,
        ),
        RuleSource {
            unless_start: Some(PatternSource::Hex(ZIP_LOCAL.to_owned())),
            ..rule(
                ARCHIVE_EMBEDDED_ARCHIVE,
                false,
                vec![
                    s(CAB, From(1)),
                    s(SEVEN_ZIP, From(1)),
                    s(RAR4, From(1)),
                    s(RAR5, From(1)),
                    s(ZIP_LOCAL, From(1)),
                ],
                Any,
            )
        },
        rule(
            SCRIPT_COMPILED_AUTOMATION,
            true,
            vec![s(
                "A3 48 4B BE 98 6C 4A A9 99 4C 53 0A 86 D6 48 7D",
                Anywhere,
            )],
            Any,
        ),
        rule(
            SCRIPT_FROZEN_PYTHON,
            false,
            vec![
                s("4D 45 49 0C 0B 0A 0B 0E", Overlay),
                s("4D 45 49 0C 0B 0A 0B 0E", Tail(64 * 1024)),
            ],
            Any,
        ),
        RuleSource {
            max_file_size: Some(128),
            ..rule(
                TEST_MALWARE_TEST_FILE,
                false,
                vec![s(MALWARE_TEST_STRING, At(0))],
                Any,
            )
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_listed_and_compile() {
        let built = rules();
        let tags: Vec<&str> = built.iter().map(|r| r.tag.as_str()).collect();
        assert_eq!(tags, BUILTIN_TAGS);
        super::super::rules::compile(&built, None).unwrap();
    }
}
