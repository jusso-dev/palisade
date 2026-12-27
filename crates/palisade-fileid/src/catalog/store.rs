//! In-memory catalog store: bounded loading and digest-indexed member lookups.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::settings::{CatalogLookup, CatalogSettings};
use super::{Catalog, CatalogError, CatalogWarning, MAX_CATALOG_SIZE, SubjectAlgorithm};
use crate::authenticode::{
    AuthenticodeHashes, BadSignature, DigestAlgorithm, RelaxedCheck, RevocationSet,
    SignatureStatus, SignerIdentity, SignerTrust, TimeValidity, TrustConfig, TrustReport,
    ValidityContext, ValidityPolicy, ValidityWarning, VerificationError, evaluate_validity,
    hash_pe,
};
use crate::fsctx::NormalizedPath;
use crate::hash::{AlgorithmSet, Digest, FlatHashes, HashAlgorithm, hash_bytes};

/// Maximum matches returned by [`CatalogStore::lookup`].
pub const MAX_MATCHES: usize = 32;
/// Maximum errors retained in a [`LoadReport`].
pub const MAX_LOAD_ERRORS: usize = 256;

/// Catalog namespace, each with its own [`TrustConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CatalogSource {
    /// OS catalog store (`catroot` `{GUID}` directories).
    System,
    /// OS driver store (`DriverStore\FileRepository`).
    DriverStore,
    /// Policy-delivered catalogs stored under the agent data directory.
    Policy,
}

impl CatalogSource {
    const COUNT: usize = 3;
    const fn index(self) -> usize {
        match self {
            Self::System => 0,
            Self::DriverStore => 1,
            Self::Policy => 2,
        }
    }
}

/// Fail-closed resource bounds for loading catalogs into a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    /// Maximum catalog records held.
    pub max_catalogs: usize,
    /// Maximum size of a single catalog file (clamped to [`MAX_CATALOG_SIZE`]).
    pub max_catalog_size: u64,
    /// Maximum total catalog bytes read across the store.
    pub max_total_bytes: u64,
    /// Maximum indexed members across all catalogs.
    pub max_members: usize,
    /// Maximum subdirectory recursion depth for [`CatalogStoreBuilder::add_dir`].
    pub max_depth: usize,
    /// Maximum directory entries inspected per [`CatalogStoreBuilder::add_dir`] call.
    pub max_dir_entries: usize,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_catalogs: 100_000,
            max_catalog_size: MAX_CATALOG_SIZE,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_members: 1 << 22,
            max_depth: 16,
            max_dir_entries: 1 << 20,
        }
    }
}

/// Verification status of a loaded catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CatalogStatus {
    /// Cryptographically valid signature; members are indexed.
    Valid,
    /// Decoded successfully, but signature failed verification; not indexed.
    InvalidSignature(SignatureStatus),
    /// Could not be read or decoded; not indexed.
    Unreadable(CatalogError),
}

/// Stored metadata for one loaded catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRecord {
    /// SHA-256 of the catalog file (`None` if too large to read).
    pub id: Option<Digest>,
    /// Source file path, if loaded from disk.
    pub path: Option<PathBuf>,
    /// Catalog namespace.
    pub source: CatalogSource,
    /// File size in bytes.
    pub size: u64,
    /// Verification status.
    pub status: CatalogStatus,
    /// Index into [`CatalogStore::signers`], present only when the signature is valid.
    pub signer: Option<usize>,
    /// Whether the signer chain is trusted under the namespace's [`TrustConfig`].
    pub trusted: bool,
    /// Number of members listed in the CTL (up to [`super::MAX_MEMBERS`]).
    pub member_count: usize,
    /// Number of members indexed (SHA-256/SHA-1 within [`StoreLimits::max_members`]).
    pub indexed_members: usize,
    /// Whether any members were omitted due to catalog or store limits.
    pub index_truncated: bool,
    /// Digest algorithm of the catalog's own signature, if known.
    pub signature_digest_alg: Option<DigestAlgorithm>,
    /// CTL `subjectAlgorithm`.
    pub subject_algorithm: Option<SubjectAlgorithm>,
    /// Catalog-wide OS attribute (`OSAttr` or `OS`).
    pub os_attr: Option<String>,
    /// `ctlThisUpdate` in Unix seconds (UTC).
    pub this_update: Option<i64>,
    /// Untrusted `signingTime` claim in Unix seconds (UTC).
    pub signing_time: Option<i64>,
    /// Signature validity verdict when [`ValidityOptions`] were supplied.
    pub validity: Option<CatalogValidity>,
    /// Non-fatal file-level warnings.
    pub warnings: Vec<CatalogWarning>,
}

impl CatalogRecord {
    /// Whether the catalog is trusted and passed signature validity checks.
    #[must_use]
    pub fn usable(&self) -> bool {
        self.trusted && self.validity.as_ref().is_some_and(|v| v.error.is_ok())
    }
}

/// Summary of [`crate::authenticode::evaluate_validity`] for a catalog signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogValidity {
    /// Confirmed signer issue from verifying the catalog itself.
    pub signer_issue: Option<crate::authenticode::SignerIssue>,
    /// Overall verdict ([`VerificationError::Ok`] or first failure).
    pub error: VerificationError,
    /// All failures in check order.
    pub failures: Vec<VerificationError>,
    /// Trusted signing time from catalog timestamps.
    pub signing_time: Option<i64>,
    /// Chain time-validity outcome.
    pub time_validity: Option<TimeValidity>,
    /// Policy relaxations applied during validation.
    pub relaxed: Vec<RelaxedCheck>,
    /// Non-fatal validity warnings.
    pub warnings: Vec<ValidityWarning>,
    /// Effective evaluation timestamp.
    pub effective_now: i64,
    /// Whether the system clock was below its floor.
    pub clock_suspect: bool,
}

/// Owned options for judging catalog signature validity (#50).
#[derive(Debug, Clone)]
pub struct ValidityOptions {
    /// Validity policy settings.
    pub policy: ValidityPolicy,
    /// Revocation data (checked against chains and catalog file SHA-256).
    pub revocation: RevocationSet,
    /// Trust anchors for timestamping authorities.
    pub tsa_trust: TrustConfig,
    /// Current time in Unix seconds.
    pub now: i64,
    /// Optional clock floor ([`ValidityContext::clock_floor`]).
    pub clock_floor: Option<i64>,
}

/// Deduplicated signer trust verdict and identity shared across matching catalogs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSigner {
    /// Namespace whose [`TrustConfig`] produced this verdict.
    pub source: CatalogSource,
    /// Chain and trust evaluation result.
    pub trust: SignerTrust,
    /// Signer-level identity when trusted (`None` if untrusted).
    pub identity: Option<SignerIdentity>,
}

/// Reason a catalog or directory entry could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadError {
    /// Filesystem I/O error.
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error kind.
        kind: io::ErrorKind,
    },
    /// Path is not a regular file.
    NotAFile(PathBuf),
    /// File exceeds [`StoreLimits::max_catalog_size`] or [`MAX_CATALOG_SIZE`].
    TooLarge {
        /// Source path, if loaded from disk.
        path: Option<PathBuf>,
        /// Observed file size in bytes.
        size: u64,
    },
    /// [`StoreLimits::max_catalogs`] reached.
    CatalogLimit,
    /// [`StoreLimits::max_total_bytes`] reached.
    ByteLimit,
    /// File length changed while being read.
    Changed(PathBuf),
    /// [`StoreLimits::max_members`] reached.
    MemberLimit,
    /// Directory exceeds [`StoreLimits::max_depth`].
    DepthLimit(PathBuf),
    /// [`StoreLimits::max_dir_entries`] reached.
    EntryLimit,
}

crate::impl_display_error!(LoadError => {
    Self::Io { path, kind } => "{}: {kind}", path.display();
    Self::NotAFile(p) => "{}: not a regular file", p.display();
    Self::TooLarge { path: Some(p), size } => "{}: {size} bytes is too large", p.display();
    Self::TooLarge { path: None, size } => "catalog of {size} bytes is too large";
    Self::CatalogLimit => "catalog limit reached";
    Self::ByteLimit => "catalog byte limit reached";
    Self::Changed(p) => "{}: changed while it was read", p.display();
    Self::MemberLimit => "member index limit reached";
    Self::DepthLimit(p) => "{}: too deep", p.display();
    Self::EntryLimit => "directory entry limit reached";
});

/// Summary counts and errors from a load call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadReport {
    /// Total catalogs recorded (valid, invalid, or unreadable).
    pub recorded: usize,
    /// Recorded catalogs whose signature was valid.
    pub valid: usize,
    /// Duplicate catalogs skipped within the same namespace.
    pub duplicates: usize,
    /// Non-`.cat` files skipped during directory walks.
    pub skipped: usize,
    /// Load errors up to [`MAX_LOAD_ERRORS`].
    pub errors: Vec<LoadError>,
    /// Whether additional errors past [`MAX_LOAD_ERRORS`] were dropped.
    pub errors_truncated: bool,
}

impl LoadReport {
    fn error(&mut self, e: LoadError) {
        if self.errors.len() < MAX_LOAD_ERRORS {
            if !self.errors.contains(&e) || !is_limit(&e) {
                self.errors.push(e);
            }
        } else {
            self.errors_truncated = true;
        }
    }

    fn merge(&mut self, other: Self) {
        self.recorded = self.recorded.saturating_add(other.recorded);
        self.valid = self.valid.saturating_add(other.valid);
        self.duplicates = self.duplicates.saturating_add(other.duplicates);
        self.skipped = self.skipped.saturating_add(other.skipped);
        self.errors_truncated |= other.errors_truncated;
        for e in other.errors {
            self.error(e);
        }
    }
}

const fn is_limit(e: &LoadError) -> bool {
    matches!(
        e,
        LoadError::CatalogLimit
            | LoadError::ByteLimit
            | LoadError::MemberLimit
            | LoadError::EntryLimit
    )
}

fn io_err(path: PathBuf, e: &io::Error) -> LoadError {
    LoadError::Io {
        path,
        kind: e.kind(),
    }
}

/// Which file digest matched a catalog member, ordered by preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DigestKind {
    /// Authenticode SHA-256 image hash against a PE member.
    AuthenticodeSha256,
    /// Authenticode SHA-1 image hash against a PE member (compatibility only, ADR 0008).
    AuthenticodeSha1,
    /// Flat SHA-256 hash against a non-PE member.
    FlatSha256,
    /// Flat SHA-1 hash against a non-PE member (compatibility only, ADR 0008).
    FlatSha1,
}

impl DigestKind {
    /// Whether this digest kind uses SHA-1 (not sufficient for allow decisions alone).
    #[must_use]
    pub const fn is_sha1(self) -> bool {
        matches!(self, Self::AuthenticodeSha1 | Self::FlatSha1)
    }
    pub(crate) const fn is_authenticode(self) -> bool {
        matches!(self, Self::AuthenticodeSha256 | Self::AuthenticodeSha1)
    }
    pub(crate) const fn algorithm(self) -> HashAlgorithm {
        match self {
            Self::AuthenticodeSha256 | Self::FlatSha256 => HashAlgorithm::Sha256,
            Self::AuthenticodeSha1 | Self::FlatSha1 => HashAlgorithm::Sha1,
        }
    }
}

/// File digests queried against a catalog store or index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDigests {
    /// Authenticode SHA-256 image hash.
    pub authenticode_sha256: Option<Digest>,
    /// Authenticode SHA-1 image hash.
    pub authenticode_sha1: Option<Digest>,
    /// Flat SHA-256 hash.
    pub flat_sha256: Option<Digest>,
    /// Flat SHA-1 hash.
    pub flat_sha1: Option<Digest>,
}

impl FileDigests {
    /// Builds lookup digests from conformant Authenticode hashes and non-empty flat hashes.
    #[must_use]
    pub fn from_hashes(
        authenticode: Option<&AuthenticodeHashes>,
        flat: Option<&FlatHashes>,
    ) -> Self {
        let image = authenticode.filter(|a| a.status.is_conformant());
        let flat = flat.filter(|f| !f.empty);
        Self {
            authenticode_sha256: image.and_then(|a| a.get(HashAlgorithm::Sha256)).cloned(),
            authenticode_sha1: image.and_then(|a| a.get(HashAlgorithm::Sha1)).cloned(),
            flat_sha256: flat.and_then(|f| f.get(HashAlgorithm::Sha256)).cloned(),
            flat_sha1: flat.and_then(|f| f.get(HashAlgorithm::Sha1)).cloned(),
        }
    }

    /// Computes Authenticode (if PE) and flat digests directly from `data`.
    #[must_use]
    pub fn of_bytes(data: &[u8]) -> Self {
        let image = hash_pe(data, AlgorithmSet::EMPTY);
        let flat = hash_bytes(data, AlgorithmSet::SHA256 | AlgorithmSet::SHA1);
        Self::from_hashes(image.as_ref(), Some(&flat))
    }

    pub(crate) fn in_order(&self) -> [(DigestKind, Option<&Digest>); 4] {
        [
            (
                DigestKind::AuthenticodeSha256,
                self.authenticode_sha256.as_ref(),
            ),
            (
                DigestKind::AuthenticodeSha1,
                self.authenticode_sha1.as_ref(),
            ),
            (DigestKind::FlatSha256, self.flat_sha256.as_ref()),
            (DigestKind::FlatSha1, self.flat_sha1.as_ref()),
        ]
    }
}

/// A catalog in [`CatalogStore`] that lists a queried file digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogMatch<'a> {
    /// Index into [`CatalogStore::records`].
    pub catalog: usize,
    /// Matching catalog record.
    pub record: &'a CatalogRecord,
    /// Signer metadata for the matching catalog.
    pub signer: Option<&'a CatalogSigner>,
    /// Member index within the catalog's CTL.
    pub member: usize,
    /// Digest kind that matched.
    pub matched_by: DigestKind,
}

impl CatalogMatch<'_> {
    /// Whether the catalog's signer is trusted.
    #[must_use]
    pub const fn trusted(&self) -> bool {
        self.record.trusted
    }
    /// Whether the match is trusted and passed signature validity checks.
    #[must_use]
    pub fn usable(&self) -> bool {
        self.record.usable()
    }
    /// Whether the match depends on SHA-1 in either the member digest or catalog signature.
    #[must_use]
    pub fn relies_on_sha1(&self) -> bool {
        self.matched_by.is_sha1() || !self.signature_is_sha2()
    }
    fn signature_is_sha2(&self) -> bool {
        self.record
            .signature_digest_alg
            .is_some_and(DigestAlgorithm::is_sha2)
    }
}

/// Ordered lookup results from [`CatalogStore`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LookupResult<'a> {
    /// Matching catalogs ordered by usability, trust, digest kind, SHA-2 signature, and load order.
    pub matches: Vec<CatalogMatch<'a>>,
    /// Whether more than [`MAX_MATCHES`] catalogs matched.
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MemberForm {
    PeImage,
    FlatFile,
    Sip,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Entry<const N: usize> {
    digest: [u8; N],
    catalog: u32,
    member: u32,
    form: MemberForm,
}

#[derive(Debug, Clone, Default)]
struct Index<const N: usize>(Vec<Entry<N>>);

impl<const N: usize> Index<N> {
    fn find(&self, digest: &[u8]) -> &[Entry<N>] {
        let Ok(key) = <[u8; N]>::try_from(digest) else {
            return &[];
        };
        let start = self.0.partition_point(|e| e.digest < key);
        let len = self
            .0
            .get(start..)
            .unwrap_or_default()
            .partition_point(|e| e.digest == key);
        self.0
            .get(start..start.saturating_add(len))
            .unwrap_or_default()
    }

    fn push_entry(&mut self, raw: &[u8], catalog: u32, member: u32, form: MemberForm) -> bool {
        let Ok(digest) = <[u8; N]>::try_from(raw) else {
            return false;
        };
        self.0.push(Entry {
            digest,
            catalog,
            member,
            form,
        });
        true
    }

    fn entries(&self) -> impl Iterator<Item = (u32, u32, [u8; N], bool)> + '_ {
        self.0
            .iter()
            .map(|e| (e.catalog, e.member, e.digest, e.form == MemberForm::PeImage))
    }
}

/// Builder that loads and verifies catalogs into a [`CatalogStore`].
#[derive(Debug, Clone, Default)]
pub struct CatalogStoreBuilder {
    limits: StoreLimits,
    trust: [TrustConfig; CatalogSource::COUNT],
    records: Vec<CatalogRecord>,
    signers: Vec<CatalogSigner>,
    signer_keys: BTreeMap<Vec<u8>, usize>,
    generation: u64,
    seen: BTreeSet<(CatalogSource, Digest)>,
    sha256: Index<32>,
    sha1: Index<20>,
    members: usize,
    bytes: u64,
    validity: Option<Box<ValidityOptions>>,
}

impl CatalogStoreBuilder {
    /// Creates a builder with `limits` and no trust anchors configured.
    #[must_use]
    pub fn new(limits: StoreLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Configures the [`TrustConfig`] for catalogs subsequently loaded from `source`.
    #[must_use]
    pub fn trust(mut self, source: CatalogSource, config: TrustConfig) -> Self {
        if let Some(slot) = self.trust.get_mut(source.index()) {
            *slot = config;
        }
        self.generation = self.generation.saturating_add(1);
        self
    }

    /// Enables full signature validity checks (#50) for subsequently loaded catalogs.
    #[must_use]
    pub fn validity(mut self, options: ValidityOptions) -> Self {
        self.validity = Some(Box::new(options));
        self
    }

    /// Loads one catalog from `bytes`, optionally recording `path`.
    pub fn add_bytes(
        &mut self,
        source: CatalogSource,
        path: Option<PathBuf>,
        bytes: &[u8],
    ) -> LoadReport {
        let mut report = LoadReport::default();
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.admit(source, path.as_ref(), size, &mut report) {
            self.bytes = self.bytes.saturating_add(size);
            let parsed = super::parse_catalog(bytes);
            self.record(source, path, size, parsed, Some(bytes), &mut report);
        }
        report
    }

    /// Loads a regular catalog file from `path` within configured size and byte limits.
    pub fn add_file(&mut self, source: CatalogSource, path: &Path) -> LoadReport {
        let mut report = LoadReport::default();
        if self.full() {
            report.error(LoadError::CatalogLimit);
            return report;
        }
        let Some(file) = open_regular(path, &mut report) else {
            return report;
        };
        let size = match file.metadata() {
            Ok(m) => m.len(),
            Err(e) => {
                report.error(io_err(path.to_owned(), &e));
                return report;
            }
        };
        let path_buf = path.to_owned();
        if self.admit(source, Some(&path_buf), size, &mut report) {
            self.read_admitted(source, path_buf, size, file, &mut report);
        }
        report
    }

    fn read_admitted(
        &mut self,
        source: CatalogSource,
        path: PathBuf,
        size: u64,
        reader: impl Read,
        report: &mut LoadReport,
    ) {
        let mut bytes = Vec::new();
        let result = reader.take(size.saturating_add(1)).read_to_end(&mut bytes);
        let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.bytes = self.bytes.saturating_add(read);
        if let Err(e) = result {
            report.error(io_err(path, &e));
            return;
        }
        if read != size {
            report.error(LoadError::Changed(path));
            return;
        }
        let parsed = super::parse_catalog(&bytes);
        self.record(source, Some(path), size, parsed, Some(&bytes), report);
    }

    /// Recursively loads all `*.cat` files under `root` in sorted order without following links.
    pub fn add_dir(&mut self, source: CatalogSource, root: &Path) -> LoadReport {
        let (mut report, mut entries_seen, mut stack) = (
            LoadReport::default(),
            0_usize,
            vec![(root.to_owned(), 0_usize)],
        );
        while let Some((dir, depth)) = stack.pop() {
            if let Some(limit) = self.spent() {
                report.error(limit);
                return report;
            }
            let listing = match std::fs::read_dir(&dir) {
                Ok(l) => l,
                Err(e) => {
                    report.error(io_err(dir, &e));
                    continue;
                }
            };
            let (mut files, mut dirs) = (Vec::new(), Vec::new());
            for entry in listing {
                entries_seen = entries_seen.saturating_add(1);
                if entries_seen > self.limits.max_dir_entries {
                    report.error(LoadError::EntryLimit);
                    return report;
                }
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        report.error(io_err(dir.clone(), &e));
                        continue;
                    }
                };
                let path = entry.path();
                match entry.file_type() {
                    Ok(t) if t.is_dir() => dirs.push(path),
                    Ok(t) if t.is_file() => files.push(path),
                    Ok(_) => {}
                    Err(e) => report.error(io_err(path, &e)),
                }
            }
            files.sort();
            for path in files {
                if !has_cat_extension(&path) {
                    report.skipped = report.skipped.saturating_add(1);
                    continue;
                }
                if let Some(limit) = self.spent() {
                    report.error(limit);
                    return report;
                }
                report.merge(self.add_file(source, &path));
            }
            dirs.sort();
            if depth >= self.limits.max_depth {
                for path in dirs {
                    report.error(LoadError::DepthLimit(path));
                }
            } else {
                for path in dirs.into_iter().rev() {
                    stack.push((path, depth.saturating_add(1)));
                }
            }
        }
        report
    }

    /// Finalizes the sorted member indices and returns the [`CatalogStore`].
    #[must_use]
    pub fn build(mut self) -> CatalogStore {
        self.sha256.0.sort_unstable();
        self.sha1.0.sort_unstable();
        CatalogStore {
            records: self.records,
            signers: self.signers,
            sha256: self.sha256,
            sha1: self.sha1,
        }
    }

    fn full(&self) -> bool {
        self.records.len() >= self.limits.max_catalogs
    }
    fn remaining_bytes(&self) -> u64 {
        self.limits.max_total_bytes.saturating_sub(self.bytes)
    }

    fn spent(&self) -> Option<LoadError> {
        if self.full() {
            Some(LoadError::CatalogLimit)
        } else if self.remaining_bytes() == 0 {
            Some(LoadError::ByteLimit)
        } else if self.members >= self.limits.max_members {
            Some(LoadError::MemberLimit)
        } else {
            None
        }
    }

    fn admit(
        &mut self,
        source: CatalogSource,
        path: Option<&PathBuf>,
        size: u64,
        report: &mut LoadReport,
    ) -> bool {
        if self.full() {
            report.error(LoadError::CatalogLimit);
            return false;
        }
        if size > self.limits.max_catalog_size.min(MAX_CATALOG_SIZE) {
            report.error(LoadError::TooLarge {
                path: path.cloned(),
                size,
            });
            self.record(
                source,
                path.cloned(),
                size,
                Err(CatalogError::TooLarge(size)),
                None,
                report,
            );
            return false;
        }
        if size > self.remaining_bytes() {
            report.error(LoadError::ByteLimit);
            return false;
        }
        true
    }

    fn record(
        &mut self,
        source: CatalogSource,
        path: Option<PathBuf>,
        size: u64,
        parsed: Result<Catalog, CatalogError>,
        bytes: Option<&[u8]>,
        report: &mut LoadReport,
    ) {
        let catalog = match parsed {
            Ok(catalog) => catalog,
            Err(e) => {
                let id = bytes.and_then(|b| {
                    hash_bytes(b, AlgorithmSet::SHA256)
                        .get(HashAlgorithm::Sha256)
                        .cloned()
                });
                if let Some(id) = &id
                    && !self.seen.insert((source, id.clone()))
                {
                    report.duplicates = report.duplicates.saturating_add(1);
                    return;
                }
                self.records.push(CatalogRecord {
                    id,
                    path,
                    source,
                    size,
                    status: CatalogStatus::Unreadable(e),
                    signer: None,
                    trusted: false,
                    member_count: 0,
                    indexed_members: 0,
                    index_truncated: false,
                    signature_digest_alg: None,
                    subject_algorithm: None,
                    os_attr: None,
                    this_update: None,
                    signing_time: None,
                    validity: None,
                    warnings: Vec::new(),
                });
                report.recorded = report.recorded.saturating_add(1);
                return;
            }
        };
        let Ok(catalog_index) = u32::try_from(self.records.len()) else {
            report.error(LoadError::CatalogLimit);
            return;
        };
        if !self.seen.insert((source, catalog.id.clone())) {
            report.duplicates = report.duplicates.saturating_add(1);
            return;
        }
        let valid = catalog.signature_valid();
        let signer = if valid {
            self.signer_of(source, &catalog)
        } else {
            None
        };
        let trusted = signer
            .and_then(|i| self.signers.get(i))
            .is_some_and(|s| s.trust.trusted);
        let (mut indexed, mut index_truncated) = (0_usize, catalog.ctl.members_truncated);
        if valid {
            for (m, member) in catalog.ctl.members.iter().enumerate() {
                let Some(d) = &member.digest else { continue };
                if !matches!(d.alg, DigestAlgorithm::Sha256 | DigestAlgorithm::Sha1) {
                    continue;
                }
                if self.members >= self.limits.max_members {
                    report.error(LoadError::MemberLimit);
                    index_truncated = true;
                    break;
                }
                let Ok(m) = u32::try_from(m) else { break };
                let form = match d.data_type.as_bytes() {
                    super::ctl::oid::SPC_PE_IMAGE_DATA => MemberForm::PeImage,
                    super::ctl::oid::SPC_CAB_DATA => MemberForm::FlatFile,
                    crate::authenticode::asn1::oid::SPC_SIPINFO => MemberForm::Sip,
                    _ => MemberForm::Other,
                };
                let pushed = match d.alg {
                    DigestAlgorithm::Sha256 => {
                        self.sha256.push_entry(&d.digest, catalog_index, m, form)
                    }
                    _ => self.sha1.push_entry(&d.digest, catalog_index, m, form),
                };
                if pushed {
                    indexed = indexed.saturating_add(1);
                    self.members = self.members.saturating_add(1);
                }
            }
        }
        let whole_file_digest = bytes.and_then(|b| {
            hash_bytes(b, AlgorithmSet::SHA256)
                .get(HashAlgorithm::Sha256)
                .cloned()
        });
        let validity = signer.and_then(|i| self.judge(&catalog, whole_file_digest.as_ref(), i));
        let signature = catalog.signature();
        let status = match signature.map(|s| &s.status) {
            Some(SignatureStatus::Valid) => CatalogStatus::Valid,
            Some(other) => CatalogStatus::InvalidSignature(other.clone()),
            None => CatalogStatus::InvalidSignature(SignatureStatus::BadSignature(
                BadSignature::SignatureInvalid,
            )),
        };
        self.records.push(CatalogRecord {
            id: Some(catalog.id.clone()),
            path,
            source,
            size,
            status,
            signer,
            trusted,
            member_count: catalog.ctl.members.len(),
            indexed_members: indexed,
            index_truncated,
            signature_digest_alg: signature.and_then(|s| s.signer_digest_alg),
            subject_algorithm: Some(catalog.ctl.subject_algorithm.clone()),
            os_attr: catalog.ctl.os_attr().map(str::to_owned),
            this_update: Some(catalog.ctl.this_update),
            signing_time: signature
                .and_then(|s| s.signer.as_ref())
                .and_then(|a| a.signing_time),
            validity,
            warnings: catalog.warnings,
        });
        report.recorded = report.recorded.saturating_add(1);
        if valid {
            report.valid = report.valid.saturating_add(1);
        }
    }

    fn judge(
        &self,
        catalog: &Catalog,
        whole_file_digest: Option<&Digest>,
        signer: usize,
    ) -> Option<CatalogValidity> {
        let options = self.validity.as_deref()?;
        let signer = self.signers.get(signer)?;
        let trust = TrustReport {
            signers: vec![signer.trust.clone()],
            primary: signer.trust.trusted.then_some(0),
            identity: signer.identity.clone(),
            vendor_hint: None,
        };
        let mut digests = vec![catalog.id.clone()];
        if let Some(whole) = whole_file_digest
            && whole != &catalog.id
        {
            digests.push(whole.clone());
        }
        let ctx = ValidityContext {
            now: options.now,
            clock_floor: options.clock_floor,
            policy: &options.policy,
            revocation: &options.revocation,
            tsa_trust: &options.tsa_trust,
            file_digests: &digests,
            version: None,
        };
        let report = evaluate_validity(&catalog.signatures, &trust, &ctx);
        let sig = report.signatures.into_iter().next()?;
        Some(CatalogValidity {
            signer_issue: sig.signer_issue,
            error: sig.error,
            failures: sig.failures,
            signing_time: sig.signing_time,
            time_validity: sig.validity,
            relaxed: sig.relaxed,
            warnings: sig.warnings,
            effective_now: report.effective_now,
            clock_suspect: report.clock_suspect,
        })
    }

    fn signer_of(&mut self, source: CatalogSource, catalog: &Catalog) -> Option<usize> {
        let sig = catalog.signature()?;
        let signer_cert = sig.signer.as_ref()?.signer_cert;
        let mut key = self.generation.to_le_bytes().to_vec();
        key.push(u8::try_from(source.index()).unwrap_or(u8::MAX));
        key.extend(format!("{:?}/{:?};", sig.digest_alg, sig.signer_digest_alg).bytes());
        key.extend(u64::try_from(signer_cert).unwrap_or(u64::MAX).to_le_bytes());
        for cert in &sig.certs_in_blob {
            key.extend(u64::try_from(cert.len()).unwrap_or(u64::MAX).to_le_bytes());
            key.extend(cert);
        }
        let key = hash_bytes(&key, AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .map(|d| d.as_bytes().to_vec())?;
        if let Some(&index) = self.signer_keys.get(&key) {
            return Some(index);
        }
        let report = catalog.trust(self.trust.get(source.index())?);
        let trust = report.signers.into_iter().next()?;
        let index = self.signers.len();
        self.signers.push(CatalogSigner {
            source,
            trust,
            identity: report.identity,
        });
        self.signer_keys.insert(key, index);
        Some(index)
    }
}

fn open_regular(path: &Path, report: &mut LoadReport) -> Option<std::fs::File> {
    let check = |meta: io::Result<std::fs::Metadata>, report: &mut LoadReport| match meta {
        Ok(m) if m.is_file() => true,
        Ok(_) => {
            report.error(LoadError::NotAFile(path.to_owned()));
            false
        }
        Err(e) => {
            report.error(io_err(path.to_owned(), &e));
            false
        }
    };
    if !check(std::fs::metadata(path), report) {
        return None;
    }
    let file = match crate::hash::open_without_blocking(path) {
        Ok(file) => file,
        Err(e) => {
            report.error(io_err(path.to_owned(), &e));
            return None;
        }
    };
    check(file.metadata(), report).then_some(file)
}

fn has_cat_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cat"))
}

/// Loaded catalogs and their sorted in-memory digest indices.
#[derive(Debug, Clone, Default)]
pub struct CatalogStore {
    records: Vec<CatalogRecord>,
    signers: Vec<CatalogSigner>,
    sha256: Index<32>,
    sha1: Index<20>,
}

impl CatalogStore {
    /// Returns all catalog records in load order.
    #[must_use]
    pub fn records(&self) -> &[CatalogRecord] {
        &self.records
    }
    /// Returns all distinct catalog signers.
    #[must_use]
    pub fn signers(&self) -> &[CatalogSigner] {
        &self.signers
    }
    /// Returns the total number of indexed member entries.
    #[must_use]
    pub fn indexed_members(&self) -> usize {
        self.sha256.0.len().saturating_add(self.sha1.0.len())
    }
    pub(crate) fn entries_sha256(&self) -> impl Iterator<Item = (u32, u32, [u8; 32], bool)> + '_ {
        self.sha256.entries()
    }
    pub(crate) fn entries_sha1(&self) -> impl Iterator<Item = (u32, u32, [u8; 20], bool)> + '_ {
        self.sha1.entries()
    }
    /// Looks up `digests` across all catalog sources.
    #[must_use]
    pub fn lookup(&self, digests: &FileDigests) -> LookupResult<'_> {
        self.lookup_in(digests, super::CatalogScope::All.sources())
    }

    pub(crate) fn lookup_script(&self, flat: &FileDigests, sip: &FileDigests) -> LookupResult<'_> {
        let candidates = flat.in_order().into_iter().zip(sip.in_order()).flat_map(
            |((kind, raw), (_, signed))| {
                [
                    (kind, raw, Some(MemberForm::FlatFile)),
                    (kind, signed, Some(MemberForm::Sip)),
                ]
            },
        );
        self.lookup_candidates(super::CatalogScope::All.sources(), candidates)
    }

    /// Looks up `digests` under `settings` and optional normalised file `path`.
    #[must_use]
    pub fn lookup_with(
        &self,
        digests: &FileDigests,
        settings: &CatalogSettings,
        path: Option<&NormalizedPath>,
    ) -> CatalogLookup<LookupResult<'_>> {
        settings.gate(path, || {
            self.lookup_in(digests, settings.catalog_scope.sources())
        })
    }

    /// Looks up `digests` restricted to `sources`.
    #[must_use]
    pub fn lookup_in(&self, digests: &FileDigests, sources: &[CatalogSource]) -> LookupResult<'_> {
        self.lookup_candidates(
            sources,
            digests
                .in_order()
                .into_iter()
                .map(|(kind, digest)| (kind, digest, None)),
        )
    }

    fn lookup_candidates<'a>(
        &self,
        sources: &[CatalogSource],
        candidates: impl IntoIterator<Item = (DigestKind, Option<&'a Digest>, Option<MemberForm>)>,
    ) -> LookupResult<'_> {
        let (mut found, mut seen) = (Vec::new(), BTreeSet::new());
        for (kind, digest, expected_form) in candidates {
            let Some(digest) = digest else { continue };
            let mut visit = |catalog: u32, member: u32, form: MemberForm| {
                if (form == MemberForm::PeImage) != kind.is_authenticode()
                    || expected_form.is_some_and(|expected| expected != form)
                {
                    return;
                }
                let (Ok(catalog), Ok(member)) = (usize::try_from(catalog), usize::try_from(member))
                else {
                    return;
                };
                if self
                    .records
                    .get(catalog)
                    .is_some_and(|r| sources.contains(&r.source))
                    && seen.insert(catalog)
                {
                    found.push((catalog, member, kind));
                }
            };
            match (kind.algorithm(), digest.algorithm()) {
                (HashAlgorithm::Sha256, HashAlgorithm::Sha256) => {
                    for e in self.sha256.find(digest.as_bytes()) {
                        visit(e.catalog, e.member, e.form);
                    }
                }
                (HashAlgorithm::Sha1, HashAlgorithm::Sha1) => {
                    for e in self.sha1.find(digest.as_bytes()) {
                        visit(e.catalog, e.member, e.form);
                    }
                }
                _ => {}
            }
        }
        let mut matches: Vec<CatalogMatch<'_>> = found
            .into_iter()
            .filter_map(|(catalog, member, matched_by)| {
                let record = self.records.get(catalog)?;
                Some(CatalogMatch {
                    catalog,
                    record,
                    signer: record.signer.and_then(|i| self.signers.get(i)),
                    member,
                    matched_by,
                })
            })
            .collect();
        matches.sort_by_key(|m| {
            (
                !m.usable(),
                !m.trusted(),
                m.matched_by,
                !m.signature_is_sha2(),
                m.catalog,
            )
        });
        let truncated = matches.len() > MAX_MATCHES;
        matches.truncate(MAX_MATCHES);
        LookupResult { matches, truncated }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_file_script_members_require_the_exact_file_digest() {
        use crate::script::{ScriptKind, ScriptOptions, verify_script};
        let bytes = b"Palisade catalog test: a flat (non-PE) member file.\n";
        let mut builder = CatalogStoreBuilder::new(StoreLimits::default());
        let cat = include_bytes!("../../tests/fixtures/catalog/v2-sha256.cat");
        assert_eq!(builder.add_bytes(CatalogSource::System, None, cat).valid, 1);
        let store = builder.build();
        let flat = FileDigests::of_bytes(bytes);
        let sip = verify_script(bytes, ScriptKind::PowerShell, &ScriptOptions::default())
            .catalog_digests();
        assert_ne!(flat.flat_sha256, sip.flat_sha256);
        let result = store.lookup_script(&flat, &sip);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].matched_by, DigestKind::FlatSha256);
        assert!(store.lookup_script(&sip, &flat).matches.is_empty());
    }

    struct FailsAfter(usize);

    impl Read for FailsAfter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("device error"));
            }
            let n = buf.len().min(self.0);
            buf.iter_mut().take(n).for_each(|b| *b = 0x30);
            self.0 -= n;
            Ok(n)
        }
    }

    #[test]
    fn a_failed_read_is_charged_for_what_it_read() {
        let mut b = CatalogStoreBuilder::new(StoreLimits {
            max_total_bytes: 1000,
            ..StoreLimits::default()
        });
        let (mut report, path) = (LoadReport::default(), PathBuf::from("x.cat"));
        b.read_admitted(
            CatalogSource::System,
            path.clone(),
            1000,
            FailsAfter(600),
            &mut report,
        );
        assert_eq!(
            report.errors,
            [LoadError::Io {
                path,
                kind: io::ErrorKind::Other
            }]
        );
        assert_eq!(
            (b.bytes, b.remaining_bytes(), b.records.is_empty()),
            (600, 400, true)
        );
        let mut report = LoadReport::default();
        assert!(!b.admit(CatalogSource::System, None, 1000, &mut report));
        assert_eq!(report.errors, [LoadError::ByteLimit]);
    }
}
