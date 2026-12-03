//! The [`FileIdentity`] record and its field groups (schema `fileid.v1`).

#![forbid(unsafe_code)]

use serde::Serialize;

use super::strength::AttributeStrength;
use super::tier::{Tier, Tiers};
use crate::authenticode::{
    DigestAlgorithm, KeyAlgorithm, SignatureAlgorithm, UntrustedReason, VerificationError,
};

/// The schema version of [`FileIdentity`].
pub const SCHEMA_VERSION: &str = "fileid.v1";

/// One attribute group, with why it has no value when absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub enum Field<T> {
    /// The computed value.
    Computed(T),
    /// The tier that computes it was not requested.
    NotRequested,
    /// Does not apply to this file.
    NotApplicable,
    /// Not computed by this library yet; carries tracking issue numbers.
    NotYetSupported(Pending),
    /// Requested and applicable, but could not be computed.
    Unavailable(String),
}

impl<T> Field<T> {
    /// The value, if computed.
    #[must_use]
    pub const fn computed(&self) -> Option<&T> {
        match self {
            Self::Computed(v) => Some(v),
            _ => None,
        }
    }

    /// Whether it holds a value.
    #[must_use]
    pub const fn is_computed(&self) -> bool {
        matches!(self, Self::Computed(_))
    }

    pub(crate) const fn rank(&self) -> u8 {
        match self {
            Self::Computed(_) => 2,
            Self::NotApplicable | Self::NotYetSupported(_) | Self::Unavailable(_) => 1,
            Self::NotRequested => 0,
        }
    }

    pub(crate) fn absorb(&mut self, other: Self) {
        if other.rank() > self.rank() {
            *self = other;
        }
    }

    pub(crate) const fn pending(issues: &'static [u16]) -> Self {
        Self::NotYetSupported(Pending { issues })
    }
}

/// Tracking issues for a [`Field::NotYetSupported`] field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Pending {
    /// GitHub issue numbers.
    pub issues: &'static [u16],
}

/// Uninhabited value type for fields this library does not compute yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum NotYetDefined {}

/// Everything known about one file.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FileIdentity {
    /// Always [`SCHEMA_VERSION`].
    pub schema: &'static str,
    /// Version of `palisade-fileid` that created this record.
    pub library_version: &'static str,
    /// Path given to [`super::identify`]; `None` for [`super::identify_bytes`].
    pub path: Option<String>,
    /// Untrusted name hint given to [`super::identify_bytes`].
    pub name_hint: Option<String>,
    /// Tiers requested by the caller.
    pub requested_tiers: Tiers,
    /// Tiers whose attributes were computed.
    pub computed_tiers: Tiers,
    /// File name parsed from the path or name hint.
    pub name: NameInfo,
    /// File size in bytes (stat tier).
    pub size: Field<u64>,
    /// Hex SHA-256 of the content read by content tiers, for merge binding.
    pub content_sha256: Option<String>,
    /// File system timestamps (stat tier).
    pub timestamps: Field<Timestamps>,
    /// Content-based file classification (classify tier).
    pub kind: Field<KindSummary>,
    /// PE headers and version information (classify tier).
    pub pe: Field<PeSummary>,
    /// Flat, Authenticode and page hashes (hash tier).
    pub hashes: Field<Hashes>,
    /// Overall signing state combining embedded and catalog signatures (trust tier).
    pub signing_state: Field<SigningState>,
    /// Embedded signatures with chains and validity (trust tier).
    pub signatures: Field<Vec<SignatureSummary>>,
    /// Catalogs listing this file (trust tier).
    pub catalog_matches: Field<Vec<CatalogMatchSummary>>,
    /// Windows Installer identity (deep tier).
    pub installer: Field<InstallerSummary>,
    /// Packaged-app identity (deep tier).
    pub package: Field<PackageSummary>,
    /// Script signature and identity (deep tier).
    pub script: Field<ScriptSummary>,
    /// Descriptive content tags (deep tier).
    pub content_tags: Field<ContentTagsSummary>,
    /// Diagnostic OS trust-verification cross-check (trust tier).
    pub os_cross_check: Field<OsCrossCheckSummary>,
    /// File system context (stat and context tiers).
    pub fs: FsInfo,
    /// Attributes derived from the computed groups.
    pub derived: Derived,
    /// Renamed and masquerading binary assessment.
    pub masquerade: Masquerade,
    /// Strength classification for every present attribute.
    pub strengths: Vec<AttributeStrength>,
    /// Per-tier errors recorded during identification.
    pub errors: Vec<IdentityError>,
}

impl FileIdentity {
    pub(crate) fn empty(path: Option<String>, name_hint: Option<String>, tiers: Tiers) -> Self {
        let name = NameInfo::from_text(path.as_deref().or(name_hint.as_deref()));
        Self {
            schema: SCHEMA_VERSION,
            library_version: env!("CARGO_PKG_VERSION"),
            path,
            name_hint,
            requested_tiers: tiers,
            computed_tiers: Tiers::EMPTY,
            name,
            size: Field::NotRequested,
            content_sha256: None,
            timestamps: Field::NotRequested,
            kind: Field::NotRequested,
            pe: Field::NotRequested,
            hashes: Field::NotRequested,
            signing_state: Field::NotRequested,
            signatures: Field::NotRequested,
            catalog_matches: Field::NotRequested,
            installer: Field::NotRequested,
            package: Field::NotRequested,
            script: Field::NotRequested,
            content_tags: Field::NotRequested,
            os_cross_check: Field::NotRequested,
            fs: FsInfo::not_requested(),
            derived: Derived::default(),
            masquerade: Masquerade::default(),
            strengths: Vec::new(),
            errors: Vec::new(),
        }
    }

    /// The trusted signer, if the file has one.
    #[must_use]
    pub fn trusted_signer(&self) -> Option<&TrustedSigner> {
        self.signing_state.computed()?.signer.as_ref()
    }

    /// The version resource, if the PE was parsed and has one.
    #[must_use]
    pub fn version(&self) -> Option<&VersionSummary> {
        self.pe.computed()?.version.as_ref()
    }

    pub(crate) fn error(&mut self, tier: Tier, code: &'static str, message: impl Into<String>) {
        self.errors.push(IdentityError {
            tier,
            code,
            message: message.into(),
        });
    }
}

/// File name parsed from the path or name hint.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct NameInfo {
    /// Host file name (last component without drive or stream suffix).
    pub file_name: Option<String>,
    /// Lowercased extension after Win32 trailing dot/space trimming, without the dot.
    pub extension: Option<String>,
    /// Named alternate data stream (without `:$DATA`), if addressed.
    pub stream: Option<String>,
}

impl NameInfo {
    pub(crate) fn from_text(text: Option<&str>) -> Self {
        let (host, stream) = match text.and_then(last_component) {
            Some(c) => split_stream(c),
            None => (None, None),
        };
        let file_name = host.filter(|n| !n.is_empty()).map(str::to_owned);
        let extension = file_name.as_deref().map(extension_of);
        Self {
            file_name,
            extension,
            stream: stream.map(str::to_owned),
        }
    }
}

pub(crate) fn without_drive(path: &str) -> &str {
    match path.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => path.get(2..).unwrap_or_default(),
        _ => path,
    }
}

pub(crate) fn without_default_stream(component: &str) -> &str {
    const SUFFIX: &str = "::$DATA";
    component
        .len()
        .checked_sub(SUFFIX.len())
        .filter(|&cut| {
            cut > 0
                && component
                    .get(cut..)
                    .is_some_and(|s| s.eq_ignore_ascii_case(SUFFIX))
        })
        .and_then(|cut| component.get(..cut))
        .unwrap_or(component)
}

pub(crate) fn split_stream(component: &str) -> (Option<&str>, Option<&str>) {
    let mut parts = component.splitn(3, ':');
    let host = parts.next().unwrap_or_default();
    if host.is_empty() {
        return (Some(component), None);
    }
    (Some(host), parts.next().filter(|s| !s.is_empty()))
}

pub(crate) fn last_component(path: &str) -> Option<&str> {
    without_drive(path)
        .rsplit(['\\', '/'])
        .next()
        .map(without_default_stream)
}

pub(crate) fn extension_of(name: &str) -> String {
    split_extension(name.trim_end_matches(['.', ' ']))
        .map(|(_, ext)| ext.to_lowercase())
        .unwrap_or_default()
}

pub(crate) fn split_extension(name: &str) -> Option<(&str, &str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty()).then_some((stem, ext))
}

/// File system times in seconds since the Unix epoch (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Timestamps {
    /// Last write timestamp.
    pub modified: Option<i64>,
    /// Creation timestamp.
    pub created: Option<i64>,
    /// Last access timestamp.
    pub accessed: Option<i64>,
}

/// Content-based file classification summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KindSummary {
    /// Classifier version ([`crate::filetype::CLASSIFIER_VERSION`]).
    pub classifier_version: u16,
    /// Detected content kind (`pe`, `msi`, `script`, etc.).
    pub content_kind: String,
    /// Script language for script files.
    pub script_kind: Option<String>,
    /// PE sub-kind (`exe`, `dll`, `driver`, etc.).
    pub pe_sub_kind: Option<String>,
    /// Kind implied by the file extension.
    pub extension_kind: String,
    /// Whether the content can execute code natively or via a host.
    pub executable_content: bool,
    /// Whether content and extension disagree.
    pub mismatch: bool,
    /// Mismatch severity (`none`, `benign`, `suspicious`, `critical`).
    pub mismatch_severity: String,
    /// Classification confidence (`low`, `medium`, `high`).
    pub confidence: String,
    /// Whether classification relied on a heuristic.
    pub heuristic: bool,
    /// Whether the extension resolved an ambiguous content kind.
    pub extension_assisted: bool,
    /// Informational content flags that are set.
    pub flags: Vec<&'static str>,
    /// Parse error description if partial parsing failed.
    pub parse_error: Option<String>,
}

/// PE header and version-resource attributes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PeSummary {
    /// `pe32` or `pe32_plus`.
    pub format: &'static str,
    /// COFF `Machine` value.
    pub machine: u16,
    /// Human-readable machine name.
    pub machine_name: String,
    /// Optional header `Subsystem` value.
    pub subsystem: u16,
    /// Human-readable subsystem name.
    pub subsystem_name: String,
    /// Set COFF characteristic flag names.
    pub characteristics: Vec<&'static str>,
    /// Set DLL characteristic flag names.
    pub dll_characteristics: Vec<&'static str>,
    /// Whether `IMAGE_FILE_DLL` is set.
    pub is_dll: bool,
    /// `AddressOfEntryPoint`.
    pub entry_point: u32,
    /// `ImageBase`.
    pub image_base: u64,
    /// `SizeOfImage`.
    pub size_of_image: u32,
    /// COFF `TimeDateStamp`.
    pub coff_timestamp: u32,
    /// Whether the COFF timestamp is a reproducible-build hash.
    pub timestamp_is_reproducible: bool,
    /// Stored PE checksum.
    pub checksum_stored: u32,
    /// Whether stored checksum matches computed checksum.
    pub checksum_valid: Option<bool>,
    /// Section summaries.
    pub sections: Vec<SectionSummary>,
    /// Whether the image has a certificate table.
    pub has_certificate_table: bool,
    /// Overlay byte count after the image and certificate table.
    pub overlay_size: Option<u64>,
    /// CodeView PDB reference.
    pub pdb: Option<PdbSummary>,
    /// Imported module names, if an import table exists.
    pub imports: Option<Vec<String>>,
    /// Whether the import listing hit a limit.
    pub imports_truncated: bool,
    /// Export table summary.
    pub exports: Option<ExportSummary>,
    /// Application manifest summary.
    pub manifest: Option<ManifestSummary>,
    /// Whether the CLR runtime header data directory is present.
    pub is_dotnet: bool,
    /// Whether the image is a kernel-mode driver.
    pub is_kernel_driver: bool,
    /// Signals supporting or refuting driver classification.
    pub driver_signals: Vec<String>,
    /// Version resource summary.
    pub version: Option<VersionSummary>,
    /// Whether starting the binary is expected to request elevation.
    pub requires_elevation: ElevationSummary,
    /// Number of parse warnings encountered.
    pub warnings: usize,
    /// Whether more parse warnings occurred than were kept.
    pub warnings_truncated: bool,
}

/// One PE section.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SectionSummary {
    /// Section name.
    pub name: String,
    /// `VirtualSize`.
    pub virtual_size: u32,
    /// `SizeOfRawData`.
    pub raw_size: u32,
    /// Shannon entropy of raw data in bits per byte.
    pub entropy: Option<f64>,
    /// Whether the section is both writable and executable.
    pub writable_and_executable: bool,
}

/// CodeView PDB reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbSummary {
    /// Stored PDB path.
    pub path: String,
    /// PDB GUID in registry format.
    pub guid: String,
    /// PDB age.
    pub age: u32,
}

/// PE export table summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportSummary {
    /// DLL name recorded in the export table.
    pub dll_name: Option<String>,
    /// Number of exports read.
    pub count: usize,
    /// Exports `CPlApplet`.
    pub cpl_applet: bool,
    /// Exports `DllRegisterServer`.
    pub dll_register_server: bool,
    /// Exports `DllGetClassObject`.
    pub dll_get_class_object: bool,
    /// Exports `ServiceMain`.
    pub service_main: bool,
    /// Whether the export table was truncated.
    pub truncated: bool,
}

/// Application manifest summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestSummary {
    /// `RT_MANIFEST` resource ID.
    pub id: Option<u16>,
    /// `requestedExecutionLevel` value.
    pub execution_level: Option<String>,
    /// `uiAccess` flag.
    pub ui_access: Option<bool>,
    /// `autoElevate` flag.
    pub auto_elevate: Option<bool>,
}

/// Fields of the selected version-resource language block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct VersionSummary {
    /// `OriginalFilename`.
    pub original_file_name: Option<String>,
    /// `InternalName`.
    pub internal_name: Option<String>,
    /// `FileDescription`.
    pub file_description: Option<String>,
    /// `ProductName`.
    pub product_name: Option<String>,
    /// `CompanyName`.
    pub company_name: Option<String>,
    /// `FileVersion` string.
    pub file_version: Option<String>,
    /// `ProductVersion` string.
    pub product_version: Option<String>,
    /// File version quad used by rules.
    pub file_version_quad: Option<String>,
    /// Product version quad used by rules.
    pub product_version_quad: Option<String>,
    /// Selected language and code page key.
    pub language: Option<String>,
    /// `LegalCopyright`.
    pub legal_copyright: Option<String>,
}

/// Elevation heuristic result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElevationSummary {
    /// Whether starting the file is expected to ask for elevation.
    pub value: bool,
    /// Human-readable rationale.
    pub reason: String,
}

/// Digests of the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hashes {
    /// Bytes hashed.
    pub size: u64,
    /// Whether the file is empty (digests are never an identity).
    pub empty: bool,
    /// Flat SHA-256.
    pub sha256: Option<String>,
    /// Flat SHA-1 (interop only).
    pub sha1: Option<String>,
    /// Flat MD5 (interop only).
    pub md5: Option<String>,
    /// Flat SHA-384, when requested.
    pub sha384: Option<String>,
    /// Flat SHA-512, when requested.
    pub sha512: Option<String>,
    /// Authenticode image hashes for a PE image.
    pub authenticode: Field<AuthenticodeSummary>,
    /// Authoritative digest name (`authenticode_sha256`, `sha256`, or `none`).
    pub authoritative: &'static str,
    /// Normalised, timestamp-free MSI hash.
    pub msi_normalised_sha256: Field<String>,
    /// Normalised script hash (UTF-8 without signature block, BOM, or line-ending differences).
    pub script_normalised_sha256: Field<String>,
}

/// Authenticode image hashes and page hash values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthenticodeSummary {
    /// Authenticode SHA-256.
    pub sha256: Option<String>,
    /// Authenticode SHA-1 (not collision resistant).
    pub sha1: Option<String>,
    /// Whether the layout conforms to the Authenticode specification.
    pub conformant: bool,
    /// Reasons for non-conformance.
    pub non_conformance: Vec<String>,
    /// SHA-256 code integrity page hash value.
    pub page_sha256: Option<String>,
    /// SHA-1 code integrity page hash value.
    pub page_sha1: Option<String>,
    /// Why a complete page hash table is unavailable.
    pub page_hashes_error: Option<String>,
}

/// Overall signing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningStateKind {
    /// A trusted signer vouches for the file without relying on SHA-1.
    Trusted,
    /// Signed or catalog-listed, but no trusted signer vouches for it.
    Untrusted,
    /// Carries an invalid signature with no catalog vouching, or revoked by hash/signer.
    Invalid,
    /// No embedded signature and not listed in any loaded catalog.
    Unsigned,
    /// No trusted signer vouches for it, and signatures or catalogs could not be fully checked.
    Unverified,
}

/// Where a trusted signer comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustSource {
    /// An embedded signature.
    Embedded,
    /// A catalog listing the file.
    Catalog,
}

/// Embedded signatures judged together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddedState {
    /// No embedded signature.
    Unsigned,
    /// At least one signature is cryptographically valid.
    Valid,
    /// One or more signatures exist and none is valid.
    Invalid,
    /// Format's embedded signatures were not read.
    NotChecked,
}

/// Result of catalog lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogState {
    /// No catalog lookup was completed.
    NotChecked,
    /// No loaded catalog lists the file.
    NotListed,
    /// Only untrusted catalogs list the file.
    ListedUntrusted,
    /// Only trusted catalogs relying on SHA-1 list the file.
    ListedTrustedSha1Only,
    /// A trusted catalog lists the file without relying on SHA-1.
    ListedTrusted,
}

/// Combined embedded and catalog signing state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SigningState {
    /// Strongest confirmed signer issue among embedded signatures and SHA-2 catalog matches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_issue: Option<crate::authenticode::SignerIssue>,
    /// Overall verdict.
    pub state: SigningStateKind,
    /// Embedded signature verdict.
    pub embedded: EmbeddedState,
    /// Reason embedded signatures are invalid, if applicable.
    pub embedded_invalid_reason: Option<String>,
    /// Catalog lookup verdict.
    pub catalog: CatalogState,
    /// Validity error code on the embedded signatures (`ok` when valid).
    pub verification_error: VerificationError,
    /// Whether the clock is before the configured floor.
    pub clock_suspect: bool,
    /// Whether the passing embedded signature rests on SHA-1.
    pub embedded_sha1_only: bool,
    /// Trusted signer vouching for the file.
    pub signer: Option<TrustedSigner>,
}

/// Signer usable for publisher rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustedSigner {
    /// Whether trust came from an embedded signature or catalog.
    pub source: TrustSource,
    /// Index into [`FileIdentity::signatures`] for embedded signers.
    pub signature: Option<usize>,
    /// Index into [`FileIdentity::catalog_matches`] for catalog signers.
    pub catalog_match: Option<usize>,
    /// Publisher name (leaf `CN` or `O`).
    pub publisher_name: Option<String>,
    /// Leaf subject DN.
    pub publisher_dn: Option<String>,
    /// Product name from signed metadata or version resource.
    pub product_name: Option<String>,
    /// Signer leaf certificate.
    pub leaf: Option<CertBrief>,
    /// PCA certificate (highest intermediate in the file).
    pub pca: Option<CertBrief>,
    /// Root certificate of the full chain.
    pub root: Option<CertBrief>,
    /// Well-known root ID from trust configuration.
    pub well_known_root_id: Option<u8>,
    /// Label of the reached trust anchor.
    pub anchored_to: Option<String>,
    /// Verified packaged-app `PublisherDisplayName` (display only).
    pub package_display_name: Option<String>,
}

/// One embedded signature with chain and validity summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureSummary {
    /// Depth-first position.
    pub index: usize,
    /// `embedded`, `nested`, `script`, `msi` or `package`.
    pub kind: &'static str,
    /// Nesting depth (0 for top-level).
    pub depth: u8,
    /// Parent signature index for nested signatures.
    pub parent: Option<usize>,
    /// Stable verdict name.
    pub status: &'static str,
    /// Detailed verdict string.
    pub status_detail: String,
    /// Image digest algorithm.
    pub digest_alg: Option<DigestAlgorithm>,
    /// SignerInfo digest algorithm.
    pub signer_digest_alg: Option<DigestAlgorithm>,
    /// Signature algorithm.
    pub sig_alg: Option<SignatureAlgorithm>,
    /// Signer key algorithm.
    pub key_alg: Option<KeyAlgorithm>,
    /// Signer key size in bits.
    pub key_bits: Option<u32>,
    /// Whether the signed digest matches the file.
    pub digest_match: Option<bool>,
    /// `SpcSpOpusInfo` program name.
    pub program_name: Option<String>,
    /// `SpcSpOpusInfo` URL.
    pub more_info_url: Option<String>,
    /// Untrusted `signingTime` claim.
    pub claimed_signing_time: Option<i64>,
    /// Whether the signature carries a page hash table.
    pub has_page_hashes: bool,
    /// Whether compatible with OS-native code integrity signer rules.
    pub os_ci_compatible: bool,
    /// Whether the signer is trusted.
    pub trusted: bool,
    /// Reasons the signer is not trusted.
    pub untrusted: Vec<UntrustedReason>,
    /// Validity verdict.
    pub validity_error: VerificationError,
    /// Trusted signing time from a verified timestamp.
    pub trusted_signing_time: Option<i64>,
    /// Number of timestamps carried.
    pub timestamps: usize,
    /// Whether an RFC 3161 timestamp verified (`None` if unchecked).
    pub rfc3161_timestamp: Option<bool>,
    /// Whether a checked certificate on the chain was expired at evaluation time.
    pub expired_now: Option<bool>,
    /// Signer certificate chain.
    pub chain: Option<ChainSummary>,
}

/// Signer certificate chain summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainSummary {
    /// Signer leaf certificate.
    pub leaf: Option<CertBrief>,
    /// PCA certificate.
    pub pca: Option<CertBrief>,
    /// Last certificate of the full chain.
    pub root: Option<CertBrief>,
    /// Number of certificates in the full chain.
    pub length: usize,
    /// Whether the full chain reaches a trust anchor.
    pub anchored: bool,
    /// Reached anchor label.
    pub anchored_to: Option<String>,
    /// Well-known root ID.
    pub well_known_root_id: Option<u8>,
    /// Number of chain-building issues.
    pub issues: usize,
    /// All certificates of the full chain, leaf first.
    pub certs: Vec<CertBrief>,
    /// Whether the chain ends at a self-signed cert or trust anchor.
    pub complete: bool,
}

/// Content tags of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContentTagsSummary {
    /// Matched tags plus scan status tag if incomplete.
    pub tags: Vec<String>,
    /// Whether every byte was scanned.
    pub complete: bool,
    /// Built-in rule set version.
    pub builtin_version: u16,
    /// Organisation rule set version.
    pub rules_version: Option<u64>,
    /// Organisation rule set digest (hex).
    pub rules_digest: Option<String>,
}

/// Diagnostic OS trust-verification cross-check summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsCrossCheckSummary {
    /// Whether every compared signature agrees and secondary counts match.
    pub agrees: bool,
    /// Per-signature comparisons.
    pub comparisons: Vec<OsComparisonSummary>,
    /// Whether OS and library secondary signature counts differ.
    pub secondary_count_differs: bool,
}

/// One OS signature comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsComparisonSummary {
    /// OS signature index.
    pub os_index: u32,
    /// OS result code.
    pub os_code: Option<u32>,
    /// Comparison outcome name.
    pub outcome: String,
}

/// File identity on its volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileIdSummary {
    /// Volume serial number.
    pub volume_serial: Option<u64>,
    /// 128-bit file ID (hex).
    pub file_id: Option<String>,
    /// Change journal ID.
    pub usn_journal_id: Option<u64>,
    /// Last update sequence number.
    pub usn: Option<i64>,
    /// Hard link count.
    pub link_count: Option<u32>,
    /// Enumerated hard link names.
    pub link_names: Vec<String>,
}

/// Volume information for a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeSummary {
    /// Drive root or folder mount of the opened file's volume.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount_root: Option<String>,
    /// File system name (`ntfs`, `refs`, `fat`, etc.).
    pub fs_type: Option<String>,
    /// Volume location class (`os_volume`, `other_fixed`, `removable`, etc.).
    pub location: String,
    /// OS-reported drive type.
    pub drive_type: Option<String>,
    /// Disk bus type.
    pub bus_type: Option<String>,
    /// Whether the disk is hot-pluggable.
    pub is_hotplug: Option<bool>,
    /// Whether this is the OS volume.
    pub is_os_volume: Option<bool>,
    /// Volume serial number.
    pub serial: Option<u32>,
    /// Whether file owners on this volume can be relied upon.
    pub supports_owner: bool,
}

/// File owner summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnerSummary {
    /// Owner SID (`S-1-…`).
    pub sid: Option<String>,
    /// Resolved account name (display only).
    pub name: Option<String>,
    /// `admin_equivalent`, `non_admin` or `unknown`.
    pub trust_class: String,
    /// Whether owner metadata is supported on this volume.
    pub supported: bool,
}

/// Non-administrator writability assessment for a file and its ancestors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WritableSummary {
    /// Whether the file or any ancestor is user-writable (fails closed).
    pub path_user_writable: bool,
    /// Whether the file itself is user-writable.
    pub file_user_writable: bool,
    /// Nearest user-writable ancestor folder.
    pub first_user_writable_ancestor: Option<String>,
    /// Whether a non-administrator can change permissions or owner.
    pub change_perms_by_non_admin: bool,
    /// SIDs of principals holding write-type rights.
    pub principals_with_write: Vec<String>,
}

/// Alternate data streams summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamsSummary {
    /// Enumerated named streams.
    pub streams: Vec<StreamSummary>,
    /// Whether stream enumeration hit its limit.
    pub truncated: bool,
}

/// One alternate data stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamSummary {
    /// Stream name.
    pub name: String,
    /// Stream size in bytes.
    pub size: u64,
    /// Well-known benign stream classification, if matched.
    pub benign: Option<String>,
    /// Whether stream content is executable.
    pub executable_content: Option<bool>,
}

/// Reparse point summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReparseSummary {
    /// Reparse point kind (`symlink`, `junction`, `mount_point`, etc.).
    pub kind: String,
    /// Raw reparse tag.
    pub tag: u32,
    /// Link print target, if any.
    pub target: Option<String>,
    /// App execution alias package family name, if applicable.
    pub alias_package_family_name: Option<String>,
}

/// Script signature and identity summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptSummary {
    /// Script format.
    pub kind: crate::script::ScriptKind,
    /// Detected text encoding.
    pub encoding: Option<crate::script::TextEncoding>,
    /// Text decoding ambiguity issue, if any.
    pub text_issue: Option<crate::script::TextIssue>,
    /// Signing state (`unsigned`, `valid`, `digest_mismatch`, `invalid`, `too_large`).
    pub signing_state: &'static str,
    /// Human-readable invalid reason.
    pub invalid_reason: Option<String>,
    /// Signature block offset and length.
    pub block: Option<crate::script::BlockLocation>,
    /// Whether the text outside the signature block is empty.
    pub empty_text: bool,
    /// Signed metadata fields from the signature, when decoded.
    pub signed_metadata: Option<crate::authenticode::SignedMetadata>,
    /// Script parsing/verification warnings.
    pub warnings: Vec<crate::script::ScriptWarning>,
}

/// Windows Installer package identity summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstallerSummary {
    /// `msi`, `msp`, `mst` or `msm`.
    pub kind: &'static str,
    /// `ProductCode` (canonical when well formed).
    pub product_code: Option<String>,
    /// `UpgradeCode`.
    pub upgrade_code: Option<String>,
    /// `PackageCode` (summary revision number).
    pub package_code: Option<String>,
    /// `ProductName` (author-chosen free text).
    pub product_name: Option<String>,
    /// `ProductVersion` as written.
    pub product_version: Option<String>,
    /// `ProductVersion` parsed as a quad.
    pub product_version_quad: Option<String>,
    /// `Manufacturer` (author-chosen free text).
    pub manufacturer: Option<String>,
    /// `ProductLanguage`.
    pub product_language: Option<String>,
    /// Summary template platform.
    pub platform: Option<String>,
    /// Patch target product codes.
    pub patch_targets: Vec<String>,
    /// Transform target product code.
    pub transform_target: Option<String>,
    /// Count of `Binary` table rows.
    pub binaries: usize,
    /// Count of custom actions.
    pub custom_actions: usize,
    /// Whether any custom action runs executable content.
    pub executable_actions: bool,
    /// Whether any custom action runs elevated.
    pub elevated_actions: bool,
    /// Count of embedded cabinets.
    pub cabinets: usize,
    /// Whether a signature stream is present.
    pub signed: bool,
    /// Whether the signature verifies with no trailing unsigned data.
    pub signature_valid: bool,
    /// Unsigned trailing bytes past the last compound-file sector.
    pub trailing_bytes: Option<u64>,
    /// Signed content hash (hex).
    pub content_sha256: String,
    /// Human-readable warnings.
    pub warnings: Vec<String>,
}

/// Packaged app or bundle identity summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageSummary {
    /// Whether this is a bundle.
    pub is_bundle: bool,
    /// `Identity@Name`.
    pub name: String,
    /// `Identity@Publisher` as written.
    pub publisher_dn: String,
    /// 13-character publisher ID.
    pub publisher_id: String,
    /// Package family name.
    pub pfn: String,
    /// Package full name.
    pub full_name: String,
    /// `Identity@Version`.
    pub version: String,
    /// `Identity@ProcessorArchitecture`.
    pub arch: String,
    /// `Identity@ResourceId`.
    pub resource_id: String,
    /// `Properties/DisplayName`.
    pub display_name: Option<String>,
    /// `Properties/PublisherDisplayName`.
    pub publisher_display_name: Option<String>,
    /// Whether this is a framework package.
    pub is_framework: bool,
    /// Whether this is a resource package.
    pub is_resource_package: bool,
    /// Whether `runFullTrust` capability is declared.
    pub runs_full_trust: bool,
    /// Application executable paths relative to package root.
    pub executables: Vec<String>,
    /// App execution aliases.
    pub aliases: Vec<String>,
    /// Declared capability names.
    pub capabilities: Vec<String>,
    /// Bundle member file names.
    pub members: Vec<String>,
    /// Whether `AppxSignature.p7x` is present.
    pub signed: bool,
    /// Whether the package signature, digest, block map and publisher are valid.
    pub signature_valid: bool,
    /// Reason a sound signature failed package-level checks.
    pub signature_issue: Option<String>,
}

/// Rule-relevant attributes of one certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertBrief {
    /// Subject DN.
    pub subject: String,
    /// Issuer DN.
    pub issuer: String,
    /// Serial number (hex).
    pub serial: String,
    /// `notBefore` (Unix seconds).
    pub not_before: i64,
    /// `notAfter` (Unix seconds).
    pub not_after: i64,
    /// Certificate SHA-1 thumbprint.
    pub sha1_thumbprint: String,
    /// Certificate SHA-256 thumbprint.
    pub sha256_thumbprint: String,
    /// TBS hash under the certificate's signature digest.
    pub tbs_hash: Option<String>,
    /// Digest algorithm of [`Self::tbs_hash`].
    pub tbs_hash_alg: Option<DigestAlgorithm>,
    /// SHA-256 of the TBS certificate.
    pub tbs_hash_sha256: String,
    /// SHA-256 of the DER `SubjectPublicKeyInfo`.
    pub spki_sha256: String,
    /// Subject common name, if unique and clean.
    pub subject_cn: Option<String>,
    /// Subject organisation (`O`), if unique and clean.
    pub subject_o: Option<String>,
    /// Issuer common name, if unique and clean.
    pub issuer_cn: Option<String>,
    /// Subject DN formatted per RFC 4514.
    pub subject_rfc4514: Option<String>,
    /// Dotted `extKeyUsage` OIDs in encoded order.
    pub extended_key_usage: Option<Vec<String>>,
    /// Subject key algorithm.
    pub key_alg: KeyAlgorithm,
    /// Subject key size in bits.
    pub key_bits: Option<u32>,
    /// Digest used by the issuer to sign this certificate.
    pub signature_digest: Option<DigestAlgorithm>,
}

/// Catalog listing this file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogMatchSummary {
    /// Catalog SHA-256.
    pub catalog_id: Option<String>,
    /// Path the catalog was loaded from.
    pub catalog_path: Option<String>,
    /// `system`, `driver_store` or `policy`.
    pub source: &'static str,
    /// Member position in the catalog.
    pub member: usize,
    /// Name of the matching digest.
    pub matched_by: &'static str,
    /// Whether the catalog's signer is trusted.
    pub trusted: bool,
    /// Catalog signature validity verdict.
    pub validity: Option<palisade_core::VerificationError>,
    /// Whether the match relies on SHA-1.
    pub relies_on_sha1: bool,
    /// Whether revocation data revokes or fails closed on the catalog signer's chain.
    pub signer_revoked: bool,
    /// Catalog signer's publisher name, when trusted.
    pub publisher_name: Option<String>,
    /// Catalog signer leaf certificate.
    pub signer: Option<CertBrief>,
    /// Full catalog signer certificate chain, leaf first.
    pub signer_chain: Vec<CertBrief>,
    /// Whether the catalog signer chain ends at a self-signed cert or anchor.
    pub signer_chain_complete: bool,
}

/// File system context.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FsInfo {
    /// Path forms (stat tier).
    pub path: Field<PathInfo>,
    /// File ID, change journal stamp and hard links (context tier).
    pub file_id: Field<FileIdSummary>,
    /// Volume details (context tier).
    pub volume: Field<VolumeSummary>,
    /// File owner (context tier).
    pub owner: Field<OwnerSummary>,
    /// Non-admin writability of the file and ancestors (context tier).
    pub user_writable: Field<WritableSummary>,
    /// Alternate data streams (context tier).
    pub streams: Field<StreamsSummary>,
    /// Reparse point information (context tier).
    pub reparse: Field<Option<ReparseSummary>>,
    /// Mark-of-the-web (`Zone.Identifier`, context tier).
    pub motw: Field<Option<MotwSummary>>,
    /// Matching Palisade path variables (context tier).
    pub path_variables: Field<Vec<String>>,
    /// Palisade provenance tag (pending).
    pub provenance: Field<NotYetDefined>,
}

impl FsInfo {
    const fn not_requested() -> Self {
        Self {
            path: Field::NotRequested,
            file_id: Field::NotRequested,
            volume: Field::NotRequested,
            owner: Field::NotRequested,
            user_writable: Field::NotRequested,
            streams: Field::NotRequested,
            reparse: Field::NotRequested,
            motw: Field::NotRequested,
            path_variables: Field::NotRequested,
            provenance: Field::NotRequested,
        }
    }

    pub(crate) fn absorb(&mut self, other: Self) {
        if let (Field::Computed(mine), Field::Computed(theirs)) = (&mut self.path, &other.path) {
            if mine.final_path.is_none() {
                mine.final_path.clone_from(&theirs.final_path);
            }
            if mine.rule_key.is_none() {
                mine.rule_key.clone_from(&theirs.rule_key);
            }
        }
        self.path.absorb(other.path);
        self.file_id.absorb(other.file_id);
        self.volume.absorb(other.volume);
        self.owner.absorb(other.owner);
        self.user_writable.absorb(other.user_writable);
        self.streams.absorb(other.streams);
        self.reparse.absorb(other.reparse);
        self.motw.absorb(other.motw);
        self.path_variables.absorb(other.path_variables);
        self.provenance.absorb(other.provenance);
    }
}

/// Path forms of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathInfo {
    /// Path as given.
    pub original: String,
    /// Whether the path is an untrusted claim (from `identify_bytes`).
    pub claimed: bool,
    /// Normalised Win32 form for fully qualified Windows paths.
    pub normalized: Option<String>,
    /// Reason normalisation failed.
    pub normalize_error: Option<String>,
    /// Final path of the opened handle with links resolved.
    pub final_path: Option<String>,
    /// Case-folded key of the lexical path.
    pub lexical_key: Option<String>,
    /// Case-folded key of the final path used for rule matching.
    pub rule_key: Option<String>,
    /// Indices of case-sensitive components in the final path.
    #[serde(skip)]
    pub final_case_sensitive: Vec<usize>,
    /// Whether the final path's volume has an unknown upcase table.
    #[serde(skip)]
    pub final_fold_unknown: bool,
}

impl PathInfo {
    pub(crate) fn rule_path(&self) -> Option<crate::fsctx::NormalizedPath> {
        if let Some(fp) = &self.final_path {
            let mut p = crate::fsctx::normalize_win32(fp).ok()?;
            #[cfg(all(windows, feature = "os-trust"))]
            p.mark_long_names_verified();
            if !self.final_case_sensitive.is_empty() {
                p.set_case_sensitive_components(&self.final_case_sensitive);
            }
            if self.final_fold_unknown {
                p.mark_fold_unknown();
            }
            return Some(p);
        }
        #[cfg(all(windows, feature = "os-trust"))]
        if !self.claimed {
            return None;
        }
        crate::fsctx::normalize_win32(self.normalized.as_deref()?).ok()
    }
}

/// Mark-of-the-web summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MotwSummary {
    /// `ZoneId` number.
    pub zone_id: Option<u32>,
    /// Whether the zone indicates an external origin.
    pub external: bool,
    /// `HostUrl`.
    pub host_url: Option<String>,
    /// `ReferrerUrl`.
    pub referrer_url: Option<String>,
}

/// Attributes derived from computed groups.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Derived {
    /// Effective file name and its source field.
    pub effective_file_name: Option<EffectiveName>,
    /// Trusted signer's publisher name.
    pub publisher_name: Option<String>,
    /// Trusted signer's publisher and product name.
    pub publisher_product: Option<PublisherProduct>,
    /// Whether the image is a kernel-mode driver.
    pub is_kernel_driver: Option<bool>,
    /// Whether the image is a .NET assembly.
    pub is_dotnet: Option<bool>,
    /// Whether starting the binary is expected to request elevation.
    pub requires_elevation: Option<bool>,
}

/// Effective file name with its source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveName {
    /// Name value.
    pub value: String,
    /// Source field name (`original_file_name`, `internal_name`, `file_description`, `product_name`, or `file_name`).
    pub source: &'static str,
}

/// Publisher paired with a product name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublisherProduct {
    /// Publisher name.
    pub publisher: String,
    /// Product name.
    pub product: String,
}

/// Renamed and masquerading binary assessment.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Masquerade {
    /// Score from 0 (clean) to 100.
    pub score: u8,
    /// Findings contributing to the score.
    pub reasons: Vec<MasqueradeReason>,
    /// Checks skipped for lack of input.
    pub unassessed: Vec<&'static str>,
    /// Protected binary claimed by `OriginalFilename`, if any.
    pub claims_protected: Option<String>,
}

/// One finding of the masquerade assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MasqueradeReason {
    /// On-disk name differs from version-resource names.
    NameMismatch {
        /// On-disk name.
        on_disk: String,
        /// `OriginalFilename`.
        original_file_name: Option<String>,
        /// `InternalName`.
        internal_name: Option<String>,
    },
    /// Executable content behind a mismatched or non-PE extension.
    ExtensionMismatch {
        /// Lowercased extension (empty if none).
        extension: String,
        /// Content kind.
        content_kind: String,
    },
    /// Protected binary signed by its expected signer, renamed or moved.
    KnownBinaryRelocated {
        /// Protected binary's original file name.
        binary: String,
        /// Whether its on-disk name differs from expected names.
        renamed: bool,
        /// Whether its path is outside expected directories.
        moved: bool,
    },
    /// Claims a protected binary's original name without its expected signer.
    ProtectedNameClaimed {
        /// Claimed original file name.
        binary: String,
    },
    /// Claims a protected vendor without that vendor's expected signer.
    SignerImpersonation {
        /// Protected vendor name.
        vendor: String,
        /// Claiming field name.
        field: &'static str,
    },
    /// Bidirectional control character in a path component.
    BidiControl {
        /// Affected component.
        component: String,
        /// Unicode code point (`U+XXXX`).
        code_point: String,
    },
    /// Confusable character mixed with Latin letters in one label.
    Homoglyph {
        /// Affected component.
        component: String,
        /// Unicode code point (`U+XXXX`).
        code_point: String,
        /// Lookalike Latin character.
        looks_like: char,
    },
    /// Decoy extension preceding an executable extension.
    DoubleExtension {
        /// On-disk name.
        name: String,
    },
    /// Path targets an alternate data stream.
    AlternateDataStream {
        /// Host file name.
        host: String,
        /// Stream name.
        stream: String,
    },
    /// Path component ends with a dot or space.
    TrailingDotOrSpace {
        /// Affected component name.
        name: String,
    },
}

impl MasqueradeReason {
    /// Stable reason identifier used in the identity record and event summaries.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::NameMismatch { .. } => "name_mismatch",
            Self::ExtensionMismatch { .. } => "extension_mismatch",
            Self::KnownBinaryRelocated { .. } => "known_binary_relocated",
            Self::ProtectedNameClaimed { .. } => "protected_name_claimed",
            Self::SignerImpersonation { .. } => "signer_impersonation",
            Self::BidiControl { .. } => "bidi_control",
            Self::Homoglyph { .. } => "homoglyph",
            Self::DoubleExtension { .. } => "double_extension",
            Self::AlternateDataStream { .. } => "alternate_data_stream",
            Self::TrailingDotOrSpace { .. } => "trailing_dot_or_space",
        }
    }
}

/// A per-tier error recorded without discarding other fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentityError {
    /// Affected tier.
    pub tier: Tier,
    /// Stable error code.
    pub code: &'static str,
    /// Human-readable error message.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_path_and_names_from_paths() {
        let mut info = PathInfo {
            original: r"C:\Src\Tool\run.exe".to_owned(),
            claimed: false,
            normalized: None,
            normalize_error: None,
            final_path: Some(r"C:\Src\Tool\run.exe".to_owned()),
            lexical_key: None,
            rule_key: None,
            final_case_sensitive: Vec::new(),
            final_fold_unknown: false,
        };
        let plain = info.rule_path().unwrap();
        assert!(plain.case_sensitive_components().is_empty() && !plain.fold_unknown());
        info.final_case_sensitive = vec![2];
        info.final_fold_unknown = true;
        let read = info.rule_path().unwrap();
        assert_eq!(read.case_sensitive_components(), [2]);
        assert!(read.fold_unknown() && read.match_key().is_err());
        info.final_path = None;
        info.normalized = Some(r"C:\Src\x.exe".to_owned());
        #[cfg(all(windows, feature = "os-trust"))]
        assert!(info.rule_path().is_none());
        info.claimed = true;
        assert!(!info.rule_path().unwrap().fold_unknown());

        for (path, file, ext, stream) in [
            (r"C:\temp\a::$DATA", Some("a"), Some(""), None),
            (r"C:\temp\a::$data", Some("a"), Some(""), None),
            (
                r"C:\Windows\System32\a:powershell.exe",
                Some("a"),
                Some(""),
                Some("powershell.exe"),
            ),
            (
                r"C:\temp\extool.pdf:ads:$DATA",
                Some("extool.pdf"),
                Some("pdf"),
                Some("ads"),
            ),
            (r"C:\temp\a:$DATA", Some("a"), Some(""), Some("$DATA")),
            ("::$DATA", Some("::$DATA"), Some(""), None),
            (r"C:\temp\::$DATA", Some("::$DATA"), Some(""), None),
            (".profile", Some(".profile"), Some(""), None),
            ("a.b.exe", Some("a.b.exe"), Some("exe"), None),
            ("C:app.exe", Some("app.exe"), Some("exe"), None),
            ("app.exe", Some("app.exe"), Some("exe"), None),
            (r"C:\dir\", None, None, None),
            (
                r"C:\t\Invoice.PDF.exe::$DATA",
                Some("Invoice.PDF.exe"),
                Some("exe"),
                None,
            ),
        ] {
            let got = NameInfo::from_text(Some(path));
            assert_eq!(
                (
                    got.file_name.as_deref(),
                    got.extension.as_deref(),
                    got.stream.as_deref()
                ),
                (file, ext, stream),
                "{path}"
            );
        }
    }
}
