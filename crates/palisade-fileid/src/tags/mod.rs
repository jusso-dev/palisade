//! Content tagging (#44, feature `content-rules`): bounded single-pass pattern scanning.

#![forbid(unsafe_code)]

mod builtin;
mod pattern;
mod rules;
mod scan;

use std::io::{self, Cursor, Read, Seek};
use std::time::Duration;

pub use builtin::{
    ARCHIVE_EMBEDDED_ARCHIVE, ARCHIVE_EMBEDDED_PE, ARCHIVE_SELF_EXTRACTING_7Z,
    ARCHIVE_SELF_EXTRACTING_CAB, ARCHIVE_SELF_EXTRACTING_ZIP, BUILTIN_TAGS, BUILTIN_VERSION,
    INSTALLER_BUNDLE_BOOTSTRAPPER, INSTALLER_MSI_WRAPPER, INSTALLER_SCRIPTED_SETUP,
    INSTALLER_SETUP_LOADER, INSTALLER_SETUP_STREAM, SCRIPT_COMPILED_AUTOMATION,
    SCRIPT_FROZEN_PYTHON, TEST_MALWARE_TEST_FILE,
};
pub use rules::{
    Condition, Location, PatternSource, RuleError, RuleErrorKind, RuleSetSource, RuleSource,
    StringSource,
};

/// Maximum number of organisation rules.
pub const MAX_RULES: usize = 256;
/// Maximum number of strings across all organisation rules.
pub const MAX_STRINGS: usize = 1024;
/// Maximum number of strings in a single rule.
pub const MAX_STRINGS_PER_RULE: usize = 32;
/// Maximum pattern length in bytes.
pub const MAX_PATTERN_LEN: usize = 256;
/// Minimum exact-byte run required for non-anchored patterns.
pub const MIN_ATOM_LEN: usize = 2;
/// Maximum tag length in bytes.
pub const MAX_TAG_LEN: usize = 96;
/// Maximum [`Location::Tail`] window and tail length scanned on oversized files.
pub const TAIL_SCAN_LEN: u64 = 1024 * 1024;

/// Status tag emitted when a non-size [`ScanLimits`] budget is reached.
pub const CONTENT_SCAN_TIMEOUT: &str = "content_scan_timeout";
/// Status tag emitted when a file exceeds [`ScanLimits::max_file_size`].
pub const CONTENT_SCAN_PARTIAL: &str = "content_scan_partial";
/// Status tag emitted when the reader fails or ends early.
pub const CONTENT_SCAN_ERROR: &str = "content_scan_error";

/// Per-file resource budget for [`scan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Files larger than this are scanned partially ([`CONTENT_SCAN_PARTIAL`]); default 32 MiB.
    pub max_file_size: u64,
    /// Maximum bytes read from the reader (including header probes); default 40 MiB.
    pub max_scan_bytes: u64,
    /// Maximum candidate checks and pattern byte comparisons; default 64 Mi.
    pub max_match_steps: u64,
    /// Cooperative wall-clock limit; default 2 s (`None` disables it).
    pub timeout: Option<Duration>,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_size: 32 * 1024 * 1024,
            max_scan_bytes: 40 * 1024 * 1024,
            max_match_steps: 64 * 1024 * 1024,
            timeout: Some(Duration::from_secs(2)),
        }
    }
}

/// Compiled built-in and optional organisation content rules (`Send + Sync`).
#[derive(Debug, Clone)]
pub struct ContentRules {
    compiled: rules::Compiled,
    rules_version: Option<u64>,
    rules_digest: Option<[u8; 32]>,
}

impl ContentRules {
    /// Compiles the built-in rules plus optional organisation rules.
    pub fn new(org: Option<&RuleSetSource>) -> Result<Self, RuleError> {
        Ok(Self {
            compiled: rules::compile(&builtin::rules(), org)?,
            rules_version: org.map(|o| o.version),
            rules_digest: org.map(rules::digest),
        })
    }

    /// Version of the organisation rule set, if supplied.
    #[must_use]
    pub const fn rules_version(&self) -> Option<u64> {
        self.rules_version
    }

    /// SHA-256 over the canonical encoding of the organisation rule set, if supplied.
    #[must_use]
    pub const fn rules_digest(&self) -> Option<[u8; 32]> {
        self.rules_digest
    }

    /// Every tag that can be reported by a rule, built-in first.
    pub fn tags(&self) -> impl Iterator<Item = &str> {
        self.compiled.rules.iter().map(|r| r.tag.as_str())
    }
}

/// Outcome of a content scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanStatus {
    /// Every byte was scanned.
    Complete,
    /// Only start and tail were scanned because the file exceeded [`ScanLimits::max_file_size`].
    Partial,
    /// A [`ScanLimits`] budget ran out.
    Timeout,
    /// The reader failed or ended early (`UnexpectedEof`).
    ReadError(io::ErrorKind),
}

impl ScanStatus {
    /// Status tag appended to [`TagReport::tags`], if any.
    #[must_use]
    pub const fn tag(self) -> Option<&'static str> {
        match self {
            Self::Complete => None,
            Self::Partial => Some(CONTENT_SCAN_PARTIAL),
            Self::Timeout => Some(CONTENT_SCAN_TIMEOUT),
            Self::ReadError(_) => Some(CONTENT_SCAN_ERROR),
        }
    }
}

/// Result of [`scan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagReport {
    /// Matched tags in rule order (built-in first), followed by any status tag.
    pub tags: Vec<String>,
    /// How the scan ended.
    pub status: ScanStatus,
    /// [`BUILTIN_VERSION`].
    pub builtin_version: u16,
    /// [`ContentRules::rules_version`].
    pub rules_version: Option<u64>,
    /// [`ContentRules::rules_digest`].
    pub rules_digest: Option<[u8; 32]>,
    /// File length reported by the reader.
    pub file_size: u64,
    /// Whether PE headers parsed (`require_pe` rules applied).
    pub is_pe: bool,
    /// Total bytes read.
    pub bytes_scanned: u64,
    /// Total candidate checks and pattern byte comparisons.
    pub match_steps: u64,
}

impl TagReport {
    /// Returns whether `tag` is present in the report.
    #[must_use]
    pub fn has(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }
}

/// Scans `reader` for content tags within `limits`; never fails.
pub fn scan<R: Read + Seek + ?Sized>(
    reader: &mut R,
    rules: &ContentRules,
    limits: &ScanLimits,
) -> TagReport {
    scan::run(reader, rules, limits)
}

/// Runs [`scan`] over an in-memory byte slice.
#[must_use]
pub fn scan_bytes(data: &[u8], rules: &ContentRules, limits: &ScanLimits) -> TagReport {
    scan(&mut Cursor::new(data), rules, limits)
}
