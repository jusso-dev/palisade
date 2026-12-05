//! Application capture (#72): the import format every capture workflow
//! produces, turning a capture into an [`Application`], and the rescan of
//! a captured application after patching.
//!
//! A capture lists the files an install, a running process or a folder
//! scan found, each with its `fileid.v1` identity. Three workflows make
//! one, and all write the same [`CaptureFile`]:
//!
//! - **install**: everything a packaging machine's installer wrote and
//!   everything run or loaded during the session;
//! - **process**: a process image, its loaded modules and optionally its
//!   descendants over a time window;
//! - **folder**: a recursive or flat scan of a local folder or a share.
//!
//! The import here checks the file and builds the application. The agent
//! and `pal capture` sides that record captures, and the signature on
//! offline capture files, are separate work (see the module docs of
//! [`super`]); until a capture is signed, importing one is an
//! administrator's decision, made through the authenticated admin API.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::discovery::capture::{SIGNED_CAPTURE_SCHEMA, SignedCapture};
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::evidence::{Evidence, FileFacts, FileKind, Sighting};
use super::grouping::describe;
use super::model::{Application, Member, Role, Source, check_name};

/// The `schema` of a capture file.
pub const CAPTURE_SCHEMA: &str = "palisade.capture.v1";

/// The most files one capture may list.
pub const MAX_CAPTURE_FILES: usize = 50_000;

/// How a capture was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureKind {
    /// An install on a packaging machine.
    Install,
    /// A running process and its modules.
    Process,
    /// A folder or share scan.
    Folder,
}

/// One captured file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedFile {
    /// The content hash. Must be the one the identity names.
    pub sha256: Sha256Hex,
    /// Where it was found, relative to the capture root when there is one
    /// (`bin\app.exe`), else the full path.
    pub path: String,
    /// Its identity, without per-device members.
    pub identity: IdentityContent,
    /// For an install capture: written by the installer (`true`) or only
    /// run or loaded during the session (`false`).
    #[serde(default)]
    pub written: bool,
}

/// A capture, as imported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureFile {
    /// [`CAPTURE_SCHEMA`].
    pub schema: String,
    /// How it was made.
    pub kind: CaptureKind,
    /// The application name the administrator gave.
    pub name: String,
    /// When it was made.
    pub captured_at: Timestamp,
    /// The folder or share scanned, or the install root, if there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// The files.
    pub files: Vec<CapturedFile>,
}

/// Why a capture was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureError {
    /// Not JSON of this format.
    Malformed(String),
    /// Another `schema`.
    Schema(String),
    /// No files, or more than [`MAX_CAPTURE_FILES`].
    FileCount(usize),
    /// A file's identity names another hash, or none.
    HashMismatch(Sha256Hex),
    /// A bad name.
    Name(String),
    /// Signed capture verification failed or a key pin was required for an unsigned capture.
    Signature(String),
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "not a capture file: {m}"),
            Self::Schema(s) => write!(f, "capture schema {s:?} is not {CAPTURE_SCHEMA}"),
            Self::FileCount(n) => write!(
                f,
                "a capture lists 1 to {MAX_CAPTURE_FILES} files, this one {n}"
            ),
            Self::HashMismatch(s) => write!(f, "the identity of {s} names another hash"),
            Self::Name(m) => f.write_str(m),
            Self::Signature(m) => write!(f, "capture signature verification failed: {m}"),
        }
    }
}

impl std::error::Error for CaptureError {}

impl CaptureFile {
    /// Reads and checks an unsigned `palisade.capture.v1` or signed
    /// `palisade.signed-capture.v1` capture file.
    ///
    /// # Errors
    ///
    /// [`CaptureError`].
    pub fn parse(bytes: &[u8]) -> Result<Self, CaptureError> {
        Self::parse_with_key(bytes, None).map(|(capture, _)| capture)
    }

    /// Reads and checks a capture file, verifying signed `palisade.signed-capture.v1`
    /// envelopes (and enforcing `key_pin` when supplied).
    ///
    /// Returns the validated [`CaptureFile`] and the verified signer's SPKI SHA-256
    /// fingerprint when the input was a signed envelope.
    ///
    /// # Errors
    ///
    /// [`CaptureError`].
    pub fn parse_with_key(
        bytes: &[u8],
        key_pin: Option<Sha256Hex>,
    ) -> Result<(Self, Option<Sha256Hex>), CaptureError> {
        #[derive(Deserialize)]
        struct SchemaProbe {
            schema: Option<String>,
        }
        let probe: SchemaProbe =
            serde_json::from_slice(bytes).map_err(|e| CaptureError::Malformed(e.to_string()))?;
        if probe.schema.as_deref() == Some(SIGNED_CAPTURE_SCHEMA) {
            let envelope: SignedCapture = serde_json::from_slice(bytes)
                .map_err(|e| CaptureError::Malformed(e.to_string()))?;
            let (payload, signer) = envelope.verify(key_pin).map_err(CaptureError::Signature)?;
            let capture: Self = serde_json::from_str(payload)
                .map_err(|e| CaptureError::Malformed(e.to_string()))?;
            capture.check()?;
            return Ok((capture, Some(signer)));
        }
        if key_pin.is_some() {
            return Err(CaptureError::Signature(
                "unsigned capture refused when a signing key pin is supplied".into(),
            ));
        }
        let c: Self =
            serde_json::from_slice(bytes).map_err(|e| CaptureError::Malformed(e.to_string()))?;
        c.check()?;
        Ok((c, None))
    }

    /// Checks a capture: the schema, the file count, the name, and that
    /// every identity names the hash it is listed under.
    ///
    /// # Errors
    ///
    /// [`CaptureError`].
    pub fn check(&self) -> Result<(), CaptureError> {
        if self.schema != CAPTURE_SCHEMA {
            return Err(CaptureError::Schema(self.schema.clone()));
        }
        if self.files.is_empty() || self.files.len() > MAX_CAPTURE_FILES {
            return Err(CaptureError::FileCount(self.files.len()));
        }
        check_name(&self.name).map_err(CaptureError::Name)?;
        for f in &self.files {
            if f.identity.sha256() != Some(f.sha256) {
                return Err(CaptureError::HashMismatch(f.sha256));
            }
        }
        Ok(())
    }

    /// The files worth an allow rule, once each: those with executable
    /// content. An
    /// install capture also drops files only *loaded* from the Windows
    /// directory during the session (OS noise); files the installer wrote
    /// are kept wherever they went.
    #[must_use]
    pub fn executable_files(&self) -> Vec<&CapturedFile> {
        let mut seen = BTreeSet::new();
        self.executable_paths()
            .filter(|f| seen.insert(f.sha256))
            .collect()
    }

    /// Every listed path of a file [`Self::executable_files`] keeps, so the
    /// same content at two paths is listed twice.
    fn executable_paths(&self) -> impl Iterator<Item = &CapturedFile> {
        self.files
            .iter()
            .filter(|f| {
                let facts = FileFacts::from_content(&f.identity);
                !facts.empty && facts.kind.is_some_and(|k| k != FileKind::Other)
            })
            .filter(|f| self.kind != CaptureKind::Install || f.written || !is_os_noise(&f.path))
    }

    /// Files listed more than once (the same content at several paths),
    /// with their paths: the duplicates report.
    #[must_use]
    pub fn duplicates(&self) -> Vec<(Sha256Hex, Vec<String>)> {
        let mut by: BTreeMap<Sha256Hex, Vec<String>> = BTreeMap::new();
        for f in &self.files {
            by.entry(f.sha256).or_default().push(f.path.clone());
        }
        by.into_iter().filter(|(_, p)| p.len() > 1).collect()
    }

    /// Adds the capture's files and paths to `evidence`, so the
    /// application can be described and rules recommended from it.
    pub fn add_to(&self, evidence: &mut Evidence, capture_device: palisade_proto::events::HostId) {
        for f in &self.files {
            evidence.add_identity(f.sha256, &f.identity);
            evidence.add_sighting(
                f.sha256,
                Sighting {
                    device: capture_device,
                    path: Some(f.path.clone()),
                    user_writable: None,
                    fixed_volume: None,
                    first_seen: Some(self.captured_at),
                },
            );
        }
    }
}

/// Paths under the Windows directory (any drive), which an install capture
/// sees the OS load during the session.
pub(super) fn is_os_noise(path: &str) -> bool {
    let p = path.to_lowercase().replace('/', "\\");
    let p = p.strip_prefix("\\\\?\\").unwrap_or(&p);
    let p = match p.as_bytes() {
        [_, b':', ..] => p.get(2..).unwrap_or_default(),
        _ => p,
    };
    p.starts_with("\\windows\\")
}

/// The application a capture defines: every executable file, pinned at
/// confidence 100, with source [`Source::Capture`]. `evidence` must already
/// hold the capture ([`CaptureFile::add_to`]).
///
/// # Errors
///
/// [`CaptureError::FileCount`] when no file has executable content, and
/// [`CaptureError::Name`].
pub fn application(
    capture: &CaptureFile,
    id: Uuid7,
    evidence: &Evidence,
) -> Result<Application, CaptureError> {
    let name = check_name(&capture.name).map_err(CaptureError::Name)?;
    let files = capture.executable_files();
    if files.is_empty() {
        return Err(CaptureError::FileCount(0));
    }
    let mut app = Application {
        id,
        keys: Vec::new(),
        name,
        custom_name: true,
        vendor: None,
        version_range: None,
        members: files
            .iter()
            .map(|f| {
                let facts = FileFacts::from_content(&f.identity);
                Member {
                    sha256: f.sha256,
                    role: match facts.kind {
                        Some(FileKind::Dll) => Role::Dll,
                        Some(FileKind::Driver) => Role::Driver,
                        Some(FileKind::Script) => Role::Script,
                        Some(FileKind::Installer) => Role::Installer,
                        Some(FileKind::Package) => Role::Package,
                        _ => Role::Exe,
                    },
                    confidence: 100,
                    version: facts.product_version.or(facts.file_version),
                    pinned: true,
                }
            })
            .collect(),
        publishers: Vec::new(),
        install_locations: Vec::new(),
        product_codes: Vec::new(),
        pfns: Vec::new(),
        source: Source::Capture,
        confidence: 100,
        shared_component: false,
        first_seen: None,
        last_active: None,
        last_seen: None,
        device_count: 0,
        user_count: 0,
        tags: vec![format!("capture:{}", kind_name(capture.kind))],
        category: None,
        excluded: Vec::new(),
    };
    describe(&mut app, evidence);
    Ok(app)
}

const fn kind_name(k: CaptureKind) -> &'static str {
    match k {
        CaptureKind::Install => "install",
        CaptureKind::Process => "process",
        CaptureKind::Folder => "folder",
    }
}

/// What a rescan found for one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RescanStatus {
    /// The same content at the same path.
    Unchanged,
    /// Different content at a path the application had.
    Changed,
    /// A path the application had, not in the rescan.
    Missing,
    /// A path the rescan found that the application did not have.
    New,
}

impl RescanStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Changed => "changed",
            Self::Missing => "missing",
            Self::New => "new",
        }
    }
}

/// One line of a rescan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RescanLine {
    /// What happened.
    pub status: RescanStatus,
    /// The path, lowercase, relative to the capture root where there is
    /// one.
    pub path: String,
    /// The content the application had there.
    pub before: Option<Sha256Hex>,
    /// The content the rescan found there.
    pub after: Option<Sha256Hex>,
}

/// Compares a rescan of a captured application (`now`) with what the
/// application had (`before`, the capture it was made from), by path.
/// Paths compare case-insensitively. Sorted by status, then path.
#[must_use]
pub fn rescan(before: &CaptureFile, now: &CaptureFile) -> Vec<RescanLine> {
    let index = |c: &CaptureFile| -> BTreeMap<String, Sha256Hex> {
        c.executable_paths()
            .map(|f| (f.path.to_lowercase().replace('/', "\\"), f.sha256))
            .collect()
    };
    let (old, new) = (index(before), index(now));
    let mut out: Vec<RescanLine> = Vec::new();
    for (path, &sha) in &old {
        let (status, after) = match new.get(path) {
            Some(&n) if n == sha => (RescanStatus::Unchanged, Some(n)),
            Some(&n) => (RescanStatus::Changed, Some(n)),
            None => (RescanStatus::Missing, None),
        };
        out.push(RescanLine {
            status,
            path: path.clone(),
            before: Some(sha),
            after,
        });
    }
    for (path, &sha) in &new {
        if !old.contains_key(path) {
            out.push(RescanLine {
                status: RescanStatus::New,
                path: path.clone(),
                before: None,
                after: Some(sha),
            });
        }
    }
    out.sort_by(|a, b| (a.status, &a.path).cmp(&(b.status, &b.path)));
    out
}

/// A rescan as CSV: `status,path,before_sha256,after_sha256`, with a
/// header. Fields are quoted when they need it, and a field that starts
/// with `=`, `+`, `-` or `@` is prefixed with `'` so a spreadsheet does
/// not run it as a formula.
#[must_use]
pub fn rescan_csv(lines: &[RescanLine]) -> String {
    let mut out = String::from("status,path,before_sha256,after_sha256\r\n");
    for l in lines {
        let hash = |h: Option<Sha256Hex>| h.map(|h| h.to_string()).unwrap_or_default();
        let _ = write!(
            out,
            "{},{},{},{}\r\n",
            l.status.as_str(),
            csv_field(&l.path),
            hash(l.before),
            hash(l.after)
        );
    }
    out
}

fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

#[cfg(test)]
mod tests;
