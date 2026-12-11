//! Content change tracking (#183): which configuration files the agent
//! keeps versioned copies of.
//!
//! An entry names a base folder or file, with no wildcards, and file name
//! patterns to include and exclude below it. An exclude pattern wins over
//! an include pattern. With no include patterns every file is included.
//! Patterns match the path relative to the base (`*.xml`, `conf\*.ini`,
//! `**\*.json`); a pattern with no `\` matches the file name at any depth.
//!
//! On a change the agent reads the file (up to
//! [`max_file_size_kib`](ContentTracking::max_file_size_kib), 1000 KiB by
//! default), detects its encoding, and uploads text as a new version.
//! Binary files are tracked by hash only, with no content. The server keeps
//! at most [`max_versions`](ContentTracking::max_versions) (200 by default)
//! per host and path.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{Finding, Severity, is_absolute, normalise_path, relative};
use crate::containment_access::env::{Environment, expand};
use crate::containment_access::glob::{Glob, fold};

/// The default size limit, in KiB.
pub const DEFAULT_MAX_FILE_SIZE_KIB: u32 = 1000;
/// The default number of versions kept per file.
pub const DEFAULT_MAX_VERSIONS: u32 = 200;

const fn yes() -> bool {
    true
}
const fn default_max_size() -> u32 {
    DEFAULT_MAX_FILE_SIZE_KIB
}
const fn default_max_versions() -> u32 {
    DEFAULT_MAX_VERSIONS
}

/// How file content is decoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EncodingSetting {
    /// Detect: a byte-order mark, then UTF-16 by its zero bytes, then UTF-8
    /// or ASCII, and binary otherwise.
    #[default]
    Auto,
    /// ASCII; any other byte makes the file binary.
    Ascii,
    /// UTF-8; invalid UTF-8 makes the file binary.
    Utf8,
    /// UTF-16 (little-endian unless a byte-order mark says otherwise).
    Utf16,
}

/// The encoding a file was decoded with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectedEncoding {
    /// 7-bit ASCII.
    Ascii,
    /// UTF-8 (with or without a byte-order mark).
    Utf8,
    /// UTF-16 little-endian.
    #[serde(rename = "utf16le")]
    Utf16Le,
    /// UTF-16 big-endian.
    #[serde(rename = "utf16be")]
    Utf16Be,
    /// Not text: tracked by hash only.
    Binary,
}

impl DetectedEncoding {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf8 => "utf8",
            Self::Utf16Le => "utf16le",
            Self::Utf16Be => "utf16be",
            Self::Binary => "binary",
        }
    }
}

const BOM_UTF8: &[u8] = &[0xEF, 0xBB, 0xBF];
const BOM_UTF16LE: &[u8] = &[0xFF, 0xFE];
const BOM_UTF16BE: &[u8] = &[0xFE, 0xFF];

fn decode_utf16(bytes: &[u8], big_endian: bool) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = bytes.as_chunks::<2>().0.iter().map(|pair| {
        if big_endian {
            u16::from_be_bytes(*pair)
        } else {
            u16::from_le_bytes(*pair)
        }
    });
    let text: String = char::decode_utf16(units).collect::<Result<_, _>>().ok()?;
    (!text.contains('\0')).then_some(text)
}

fn decode_utf8(bytes: &[u8]) -> Option<(DetectedEncoding, String)> {
    let body = bytes.strip_prefix(BOM_UTF8).unwrap_or(bytes);
    let text = std::str::from_utf8(body).ok()?;
    if text.contains('\0') {
        return None;
    }
    let enc = if body.len() == bytes.len() && body.is_ascii() {
        DetectedEncoding::Ascii
    } else {
        DetectedEncoding::Utf8
    };
    Some((enc, text.to_owned()))
}

/// Guesses UTF-16 without a byte-order mark: mostly-zero odd bytes is
/// little-endian ASCII-range text, mostly-zero even bytes big-endian.
fn sniff_utf16(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let pairs = bytes.len() / 2;
    let odd_zero = bytes.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
    let even_zero = bytes.iter().step_by(2).filter(|b| **b == 0).count();
    if odd_zero * 10 >= pairs * 9 && even_zero == 0 {
        Some(false)
    } else if even_zero * 10 >= pairs * 9 && odd_zero == 0 {
        Some(true)
    } else {
        None
    }
}

/// Decodes `bytes` with `setting`. Binary content gives
/// ([`DetectedEncoding::Binary`], `None`).
#[must_use]
pub fn decode(bytes: &[u8], setting: EncodingSetting) -> (DetectedEncoding, Option<String>) {
    let binary = (DetectedEncoding::Binary, None);
    let utf16 = |bytes: &[u8], be: bool| {
        let enc = if be {
            DetectedEncoding::Utf16Be
        } else {
            DetectedEncoding::Utf16Le
        };
        decode_utf16(bytes, be).map_or((DetectedEncoding::Binary, None), |t| (enc, Some(t)))
    };
    match setting {
        EncodingSetting::Ascii => {
            if bytes.is_ascii() && !bytes.contains(&0) {
                (
                    DetectedEncoding::Ascii,
                    Some(String::from_utf8_lossy(bytes).into_owned()),
                )
            } else {
                binary
            }
        }
        EncodingSetting::Utf8 => {
            decode_utf8(bytes).map_or(binary, |(_, t)| (DetectedEncoding::Utf8, Some(t)))
        }
        EncodingSetting::Utf16 => {
            if let Some(body) = bytes.strip_prefix(BOM_UTF16BE) {
                utf16(body, true)
            } else {
                utf16(bytes.strip_prefix(BOM_UTF16LE).unwrap_or(bytes), false)
            }
        }
        EncodingSetting::Auto => {
            if bytes.starts_with(BOM_UTF8) {
                decode_utf8(bytes).map_or(binary, |(_, t)| (DetectedEncoding::Utf8, Some(t)))
            } else if let Some(body) = bytes.strip_prefix(BOM_UTF16LE) {
                utf16(body, false)
            } else if let Some(body) = bytes.strip_prefix(BOM_UTF16BE) {
                utf16(body, true)
            } else if let Some(be) = sniff_utf16(bytes) {
                utf16(bytes, be)
            } else {
                decode_utf8(bytes).map_or(binary, |(e, t)| (e, Some(t)))
            }
        }
    }
}

/// One tracked base folder or file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrackedEntry {
    /// The base folder or file. Macros are expanded; no wildcards.
    pub path: String,
    /// Whether files in subfolders are tracked.
    #[serde(default = "yes")]
    pub recursive: bool,
    /// Patterns of files to track; empty tracks every file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_patterns: Vec<String>,
    /// Patterns of files never to track. They win over includes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_patterns: Vec<String>,
}

impl TrackedEntry {
    /// A recursive entry for `path` that tracks every file.
    #[must_use]
    pub fn new(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            recursive: true,
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
        }
    }
}

/// The `content_tracking` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContentTracking {
    /// The tracked folders and files.
    #[serde(default)]
    pub entries: Vec<TrackedEntry>,
    /// The largest file whose content is uploaded, in KiB. Larger files are
    /// tracked by hash only.
    #[serde(default = "default_max_size")]
    pub max_file_size_kib: u32,
    /// The most versions the server keeps per host and path.
    #[serde(default = "default_max_versions")]
    pub max_versions: u32,
    /// How content is decoded.
    #[serde(default)]
    pub encoding: EncodingSetting,
}

impl Default for ContentTracking {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            max_file_size_kib: DEFAULT_MAX_FILE_SIZE_KIB,
            max_versions: DEFAULT_MAX_VERSIONS,
            encoding: EncodingSetting::Auto,
        }
    }
}

/// How a tracked file is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackMode {
    /// The content is uploaded as a new version.
    Content,
    /// Only the hash is recorded (binary or too large).
    HashOnly,
}

/// One pattern compiled against the base-relative path.
#[derive(Clone, Debug)]
struct Pattern {
    glob: Glob,
    /// The pattern has no `\`: it matches the file name at any depth.
    name_only: bool,
}

impl Pattern {
    fn new(raw: &str) -> Self {
        let folded = fold(raw.trim().trim_start_matches('\\'));
        Self {
            name_only: !folded.contains('\\'),
            glob: Glob::new(&folded),
        }
    }

    fn matches(&self, rel: &str) -> bool {
        if self.name_only {
            let name = rel.rsplit('\\').next().unwrap_or(rel);
            self.glob.matches(name)
        } else {
            self.glob.matches(rel)
        }
    }
}

#[derive(Clone, Debug)]
struct CompiledEntry {
    base: String,
    recursive: bool,
    include: Vec<Pattern>,
    exclude: Vec<Pattern>,
}

/// [`ContentTracking`] compiled for one device and user.
#[derive(Clone, Debug)]
pub struct CompiledTracking {
    entries: Vec<CompiledEntry>,
    /// The size limit in bytes.
    pub max_bytes: u64,
    /// The version limit.
    pub max_versions: u32,
    /// How content is decoded.
    pub encoding: EncodingSetting,
}

fn base_of(raw: &str, env: Option<&Environment>) -> Option<String> {
    let expanded = expand(raw.trim(), env).ok()?;
    if expanded.contains(['*', '?']) || !is_absolute(&expanded) {
        return None;
    }
    Some(normalise_path(&expanded))
}

impl ContentTracking {
    /// Compiles the section for `env`. An entry whose base cannot be used
    /// tracks nothing (the linter reports it).
    #[must_use]
    pub fn compile(&self, env: &Environment) -> CompiledTracking {
        let entries = self
            .entries
            .iter()
            .filter_map(|e| {
                Some(CompiledEntry {
                    base: base_of(&e.path, Some(env))?,
                    recursive: e.recursive,
                    include: e.include_patterns.iter().map(|p| Pattern::new(p)).collect(),
                    exclude: e.exclude_patterns.iter().map(|p| Pattern::new(p)).collect(),
                })
            })
            .collect();
        CompiledTracking {
            entries,
            max_bytes: u64::from(self.max_file_size_kib).saturating_mul(1024),
            max_versions: self.max_versions,
            encoding: self.encoding,
        }
    }

    /// The linter's findings.
    #[must_use]
    pub fn lint(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            if base_of(&e.path, None).is_none() {
                out.push(Finding::new(
                    Severity::Error,
                    "invalid_tracked_base",
                    format!("content_tracking.entries[{i}]"),
                    "the base path must be absolute, with no wildcards".to_owned(),
                ));
            }
        }
        if self.max_versions < 2 {
            out.push(Finding::new(
                Severity::Error,
                "max_versions_too_small",
                "content_tracking.max_versions".to_owned(),
                "keep at least two versions (a base and the latest)".to_owned(),
            ));
        }
        if self.max_file_size_kib == 0 {
            out.push(Finding::new(
                Severity::Warning,
                "content_never_uploaded",
                "content_tracking.max_file_size_kib".to_owned(),
                "a zero size limit tracks every file by hash only".to_owned(),
            ));
        }
        out
    }
}

impl CompiledTracking {
    /// The index of the entry that tracks `path`, if any.
    #[must_use]
    pub fn entry_for(&self, path: &str) -> Option<usize> {
        let path = normalise_path(path);
        self.entries.iter().position(|e| {
            let Some(rel) = relative(&path, &e.base) else {
                return false;
            };
            if !e.recursive && rel.contains('\\') {
                return false;
            }
            let rel = if rel.is_empty() {
                path.rsplit('\\').next().unwrap_or(&path)
            } else {
                rel
            };
            if e.exclude.iter().any(|p| p.matches(rel)) {
                return false;
            }
            e.include.is_empty() || e.include.iter().any(|p| p.matches(rel))
        })
    }

    /// Whether `path` is tracked.
    #[must_use]
    pub fn tracks(&self, path: &str) -> bool {
        self.entry_for(path).is_some()
    }

    /// How a file of `size` bytes with detected `encoding` is stored.
    #[must_use]
    pub fn mode_for(&self, size: u64, encoding: DetectedEncoding) -> TrackMode {
        if size > self.max_bytes || encoding == DetectedEncoding::Binary {
            TrackMode::HashOnly
        } else {
            TrackMode::Content
        }
    }
}
