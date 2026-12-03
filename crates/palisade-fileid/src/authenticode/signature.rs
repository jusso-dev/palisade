//! Result types of Authenticode signature verification (#48).

#![forbid(unsafe_code)]

use serde::Serialize;

use super::asn1::{Asn1Error, ObjectId};
use super::hash::AuthenticodeStatus;
use crate::hash::HashAlgorithm;
use crate::pe::WarningKind;

/// Digest algorithm named by a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithm {
    /// MD2 (broken; never trusted).
    Md2,
    /// MD5 (broken; never trusted).
    Md5,
    /// SHA-1 (not collision resistant; loses primary selection to SHA-2).
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl DigestAlgorithm {
    /// Whether the algorithm is broken (MD2, MD5).
    #[must_use]
    pub const fn is_broken(self) -> bool {
        matches!(self, Self::Md2 | Self::Md5)
    }

    /// Whether the algorithm is SHA-256 or stronger.
    #[must_use]
    pub const fn is_sha2(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha384 | Self::Sha512)
    }

    /// Matching file-hash algorithm, or `None` for MD2.
    #[must_use]
    pub const fn hash_algorithm(self) -> Option<HashAlgorithm> {
        match self {
            Self::Md2 => None,
            Self::Md5 => Some(HashAlgorithm::Md5),
            Self::Sha1 => Some(HashAlgorithm::Sha1),
            Self::Sha256 => Some(HashAlgorithm::Sha256),
            Self::Sha384 => Some(HashAlgorithm::Sha384),
            Self::Sha512 => Some(HashAlgorithm::Sha512),
        }
    }

    /// Digest length in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Md2 | Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Named elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Curve {
    /// NIST P-256 (`prime256v1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
    /// NIST P-521 (`secp521r1`; parsed but not verified).
    P521,
}

/// Algorithm of a signer's public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// RSA.
    Rsa,
    /// RSA key restricted to RSA-PSS (`id-RSASSA-PSS`, unsupported).
    RsaPss,
    /// Elliptic-curve key on a known curve.
    Ec(Curve),
    /// Elliptic-curve key on an unknown curve.
    EcOther(ObjectId),
    /// Ed25519 (unsupported).
    Ed25519,
    /// Ed448 (unsupported).
    Ed448,
    /// Any other key algorithm.
    Other(ObjectId),
}

/// Signature algorithm used by a SignerInfo or certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// RSA PKCS#1 v1.5 over this digest.
    RsaPkcs1(DigestAlgorithm),
    /// RSA-PSS.
    RsaPss {
        /// Message digest.
        digest: DigestAlgorithm,
        /// MGF1 digest.
        mgf1_digest: DigestAlgorithm,
        /// Salt length in bytes.
        salt_len: u32,
    },
    /// ECDSA over this digest.
    Ecdsa(DigestAlgorithm),
    /// Ed25519 (unsupported).
    Ed25519,
    /// Ed448 (unsupported).
    Ed448,
    /// Any other or unrecognized algorithm.
    Other(ObjectId),
}

/// Why a signature could not be verified (never treated as valid).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Unsupported {
    /// Broken digest algorithm (MD2, MD5).
    WeakAlgorithm(DigestAlgorithm),
    /// Digest algorithm unsupported for this scheme.
    Digest(DigestAlgorithm),
    /// Unknown digest OID.
    UnknownDigest(ObjectId),
    /// RSA key size outside supported bounds.
    RsaKeySize(u32),
    /// Unsupported elliptic curve (e.g. P-521).
    Curve(Curve),
    /// Unsupported curve and digest pairing.
    CurveDigest {
        /// Curve.
        curve: Curve,
        /// Digest.
        digest: DigestAlgorithm,
    },
    /// Unsupported key algorithm.
    KeyAlgorithm(KeyAlgorithm),
    /// Unsupported signature algorithm.
    SignatureAlgorithm(SignatureAlgorithm),
    /// Unsupported RSA-PSS parameters.
    PssParameters,
    /// Signature algorithm does not match the signer's key type.
    KeyAlgorithmMismatch,
    /// Required image digest was not supplied to [`super::verify_certificate_table`].
    ImageDigestUnavailable(DigestAlgorithm),
}

/// Why a signature's cryptographic check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BadSignature {
    /// `messageDigest` attribute does not match the signed content hash.
    MessageDigestMismatch,
    /// No embedded certificate matches the signer identifier.
    SignerCertificateNotFound,
    /// Signature over authenticated attributes failed verification.
    SignatureInvalid,
}

/// Result of cryptographically checking one SignerInfo.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SignatureCheck {
    /// `messageDigest` and cryptographic signature both verified.
    Valid,
    /// Verification failed.
    Invalid(BadSignature),
    /// Algorithm or parameters unsupported.
    Unsupported(Unsupported),
    /// Signature could not be parsed.
    NotChecked,
}

/// Cryptographic and image-digest verdict for one signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureStatus {
    /// Cryptographically valid and matching image digest (or valid catalog CTL signature).
    Valid,
    /// Cryptographically valid, but image digest does not match the file.
    DigestMismatch,
    /// Cryptographically valid, but image layout is non-conformant (#47).
    NonConformantImage,
    /// Cryptographic verification failed.
    BadSignature(BadSignature),
    /// Uses a broken digest (MD2, MD5).
    WeakAlgorithm(DigestAlgorithm),
    /// Algorithm, key, or digest is unsupported.
    Unsupported(Unsupported),
    /// Signature failed to parse.
    Malformed(SignatureError),
}

impl SignatureStatus {
    /// Whether the status is [`SignatureStatus::Valid`].
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }
}

/// Where a signature was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureKind {
    /// `WIN_CERTIFICATE` entry SignedData.
    Embedded,
    /// Nested signature in `szOID_NESTED_SIGNATURE`.
    Nested,
    /// Catalog file CTL signature (#51).
    Catalog,
    /// Windows Installer `\u{5}DigitalSignature` signature (#53).
    Msi,
    /// Script embedded signature block (#52).
    Script,
    /// App package or bundle `AppxSignature.p7x` signature (#53).
    Package,
}

/// `SpcStatementType` authenticated attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatementType {
    /// Individual code signing (1.3.6.1.4.1.311.2.1.21).
    Individual,
    /// Commercial code signing (1.3.6.1.4.1.311.2.1.22).
    Commercial,
    /// Neither or both.
    Other,
}

/// How a SignerInfo identifies its certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SignerIdentifier {
    /// `IssuerAndSerialNumber`.
    IssuerAndSerial {
        /// DER-encoded issuer `Name`.
        issuer: Vec<u8>,
        /// INTEGER content octets of the serial number.
        serial: Vec<u8>,
    },
    /// `[0] SubjectKeyIdentifier`.
    SubjectKeyId(Vec<u8>),
}

/// Signer attributes used by publisher rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerAttributes {
    /// `SpcSpOpusInfo.programName`.
    pub program_name: Option<String>,
    /// `SpcSpOpusInfo.moreInfo` URL.
    pub more_info_url: Option<String>,
    /// `SpcStatementType`.
    pub statement_type: Option<StatementType>,
    /// Self-claimed `signingTime` in Unix seconds UTC.
    pub signing_time: Option<i64>,
    /// Signer certificate index into [`SignatureInfo::certs_in_blob`].
    pub signer_cert: usize,
    /// Signed metadata attributes (#52).
    pub signed_metadata: SignedMetadata,
}

/// Signed metadata authenticated attributes (`1.3.6.1.4.1.311.2.7.1..=10`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize)]
pub struct SignedMetadata {
    /// .1 `InternalName`.
    pub internal_name: Option<String>,
    /// .2 `FileVersion`.
    pub file_version: Option<String>,
    /// .3 `FileDescription`.
    pub file_description: Option<String>,
    /// .4 `Product`.
    pub product: Option<String>,
    /// .5 `ProductVersion`.
    pub product_version: Option<String>,
    /// .6 `OriginalFilename`.
    pub original_filename: Option<String>,
    /// .7 `Language`.
    pub language: Option<String>,
    /// .8 `Author`.
    pub author: Option<String>,
    /// .9 `PublishTime` (raw string; signer's own claim).
    pub publish_time: Option<String>,
    /// .10 `SourceURL`.
    pub source_url: Option<String>,
}

impl SignedMetadata {
    pub(crate) fn field_mut(&mut self, arc: u8) -> Option<&mut Option<String>> {
        Some(match arc {
            1 => &mut self.internal_name,
            2 => &mut self.file_version,
            3 => &mut self.file_description,
            4 => &mut self.product,
            5 => &mut self.product_version,
            6 => &mut self.original_filename,
            7 => &mut self.language,
            8 => &mut self.author,
            9 => &mut self.publish_time,
            10 => &mut self.source_url,
            _ => return None,
        })
    }

    /// Whether no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Page hash table carried in a signature or built from a file (#47).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageHashes {
    /// SHA-1 (v1) or SHA-256 (v2).
    pub algorithm: HashAlgorithm,
    /// Little-endian `(u32 offset, digest)` records.
    pub table: Vec<u8>,
}

impl PageHashes {
    /// Iterator of `(file_offset, digest)` records in the table.
    pub fn entries(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.table
            .chunks_exact(4 + self.algorithm.digest_len())
            .filter_map(|record| {
                let (offset, digest) = record.split_first_chunk::<4>()?;
                Some((u32::from_le_bytes(*offset), digest))
            })
    }
}

/// Kind of timestamp carried in an unauthenticated attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampKind {
    /// Legacy PKCS#9 countersignature (1.2.840.113549.1.9.6).
    CounterSignature,
    /// RFC 3161 timestamp token (1.3.6.1.4.1.311.3.3.1 or 1.2.840.113549.1.9.16.2.14).
    Rfc3161,
}

/// Raw timestamp token found on a signature (#50).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampToken {
    /// Source attribute kind.
    pub kind: TimestampKind,
    /// DER-encoded attribute value.
    pub der: Vec<u8>,
}

/// Why a signature cannot back an OS-native code integrity signer rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OsCiIssue {
    /// Signer key is not RSA.
    NotRsa(KeyAlgorithm),
    /// RSA key exceeds 4096 bits.
    RsaKeyTooLarge(u32),
    /// Broken digest algorithm (MD2, MD5).
    WeakDigest(DigestAlgorithm),
    /// Signer key could not be determined.
    SignerUnknown,
}

/// Non-fatal anomaly recorded on a signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignatureWarning {
    /// Unexpected trailing bytes after SignedData inside `WIN_CERTIFICATE`.
    TrailingData {
        /// Number of trailing bytes.
        len: usize,
        /// Whether all trailing bytes are zero.
        all_zero: bool,
    },
    /// Image or signer digest is SHA-1.
    Sha1Digest,
    /// Signer RSA key is smaller than 2048 bits.
    SmallRsaKey(u32),
    /// SignerInfo and indirect-data digest algorithms differ.
    DigestAlgorithmsDiffer,
    /// SignedData `digestAlgorithms` omits the signer's digest algorithm.
    SignerDigestNotListed,
    /// SignerInfo version disagrees with its signer identifier form.
    SignerVersionMismatch(u32),
    /// Multiple embedded certificates match the signer identifier.
    AmbiguousSignerCertificate,
    /// Embedded certificate is valid DER but failed structural parsing.
    UnparseableCertificate(usize),
    /// More than [`super::MAX_CERTIFICATES`] certificates in the blob.
    TooManyCertificates,
    /// Non-X.509 `CertificateChoices` entry was skipped.
    NonX509Certificate,
    /// Unknown authenticated attribute was ignored.
    UnknownAuthenticatedAttribute(ObjectId),
    /// Unknown unauthenticated attribute was ignored.
    UnknownUnauthenticatedAttribute(ObjectId),
    /// Text field exceeded 4096 characters and was truncated.
    TextTruncated,
    /// Unsupported `SpcString` or `SpcLink` variant was skipped.
    UnreadLinkForm,
    /// Malformed page hash moniker table was dropped.
    PageHashesMalformed,
    /// Nested signature exceeded [`super::MAX_NESTING_DEPTH`].
    NestingTooDeep,
    /// Signature or timestamp count limit was reached.
    LimitReached,
    /// Warnings exceeded [`super::MAX_WARNINGS`] and were truncated.
    WarningsTruncated,
    /// Signed metadata attribute could not be decoded cleanly and was omitted.
    SignedMetadataUnreadable(ObjectId),
}

/// Parsed and cryptographically checked Authenticode signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    /// Position in [`SignatureReport::signatures`].
    pub index: usize,
    /// Total signatures in the report.
    pub total: usize,
    /// Where this signature was found.
    pub kind: SignatureKind,
    /// Source index in [`SignatureReport::entries`] (0 for detached/catalog).
    pub entry: usize,
    /// Parent signature index for nested signatures.
    pub parent: Option<usize>,
    /// Nesting depth (0 for outer, 1+ for nested).
    pub depth: u8,
    /// Image digest algorithm (or CTL SignerInfo digest algorithm for catalogs).
    pub digest_alg: Option<DigestAlgorithm>,
    /// Signed image digest bytes (`None` for catalogs).
    pub signed_image_digest: Option<Vec<u8>>,
    /// SignerInfo digest algorithm.
    pub signer_digest_alg: Option<DigestAlgorithm>,
    /// SignerInfo signature algorithm.
    pub sig_alg: Option<SignatureAlgorithm>,
    /// Signer certificate key algorithm.
    pub key_alg: Option<KeyAlgorithm>,
    /// Signer key size in bits.
    pub key_bits: Option<u32>,
    /// Whether signed image digest matches the file (`None` if unavailable/catalog).
    pub digest_match: Option<bool>,
    /// Cryptographic check outcome.
    pub signature_valid: SignatureCheck,
    /// Overall signature status.
    pub status: SignatureStatus,
    /// Signer attributes when valid (or tolerated mismatch).
    pub signer: Option<SignerAttributes>,
    /// `true` when [`Self::signer`] was populated only via `tolerate_digest_mismatch`.
    pub untrusted_signer_attrs: bool,
    /// Unauthenticated signer identifier from SignerInfo.
    pub signer_id: Option<SignerIdentifier>,
    /// Embedded DER certificates in blob order.
    pub certs_in_blob: Vec<Vec<u8>>,
    /// `SpcPeImageData` flags octet.
    pub pe_image_flags: Option<u8>,
    /// Embedded page hash table, if present.
    pub page_hashes: Option<PageHashes>,
    /// Embedded timestamp tokens (#50).
    pub timestamp_tokens: Vec<TimestampToken>,
    /// SignerInfo `encryptedDigest` bytes covered by timestamps.
    pub signature_value: Vec<u8>,
    /// Reasons preventing OS code integrity signer rule use.
    pub os_ci_issues: Vec<OsCiIssue>,
    /// Non-fatal signature warnings.
    pub warnings: Vec<SignatureWarning>,
}

impl SignatureInfo {
    /// Whether this signature is compatible with OS code integrity signer rules.
    #[must_use]
    pub fn os_ci_compatible(&self) -> bool {
        self.os_ci_issues.is_empty()
    }
}

/// Why a signature could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignatureError {
    /// Invalid DER encoding.
    Asn1(Asn1Error),
    /// Outer ContentInfo is not `signedData`.
    NotSignedData(ObjectId),
    /// Signed content type is not `SPC_INDIRECT_DATA_OBJID`.
    NotIndirectData(ObjectId),
    /// Catalog signed content type is not `szOID_CTL`.
    NotCatalog(ObjectId),
    /// Indirect data type is not `SPC_PE_IMAGE_DATA_OBJID`.
    NotPeImageData(ObjectId),
    /// Indirect data type is not `SPC_SIPINFO_OBJID`.
    NotSipInfo(ObjectId),
    /// `SpcSipInfo` names a different subject type.
    SubjectTypeMismatch,
    /// `SpcSipInfo` GUID is not 16 bytes.
    SipInfo,
    /// `SpcSipInfo` names a different script SIP.
    SipMismatch,
    /// SignedData has no signed content.
    MissingContent,
    /// Authenticode requires exactly one SignerInfo.
    SignerCount(usize),
    /// SignerInfo has no authenticated attributes.
    MissingAuthenticatedAttributes,
    /// Required authenticated attribute is missing.
    MissingAttribute(ObjectId),
    /// Authenticated attribute appears more than once.
    DuplicateAttribute(ObjectId),
    /// Single-valued authenticated attribute has wrong value count.
    AttributeValueCount(ObjectId),
    /// `contentType` attribute disagrees with signed content type.
    ContentTypeMismatch(ObjectId),
    /// Signature algorithm digest disagrees with SignerInfo digest.
    InconsistentDigestAlgorithms,
    /// Signed image digest length mismatches its algorithm.
    DigestLength,
    /// Invalid algorithm parameters.
    AlgorithmParameters,
}

crate::impl_display_error!(SignatureError => {
    Self::Asn1(e) => "invalid DER: {e}";
    Self::NotSignedData(o) => "content type {o} is not signedData";
    Self::NotIndirectData(o) => "signed content type {o} is not SPC_INDIRECT_DATA";
    Self::NotCatalog(o) => "signed content type {o} is not szOID_CTL";
    Self::NotPeImageData(o) => "indirect data type {o} is not SPC_PE_IMAGE_DATA";
    Self::NotSipInfo(o) => "indirect data type {o} is not SPC_SIPINFO";
    Self::SubjectTypeMismatch => "the SIP information names another subject type";
    Self::SipInfo => "the SpcSipInfo GUID is not 16 bytes";
    Self::SipMismatch => "the SpcSipInfo names another format's subject interface package";
    Self::MissingContent => "the SignedData has no content";
    Self::SignerCount(n) => "{n} SignerInfos; Authenticode requires exactly one";
    Self::MissingAuthenticatedAttributes => "no authenticated attributes";
    Self::MissingAttribute(o) => "missing authenticated attribute {o}";
    Self::DuplicateAttribute(o) => "authenticated attribute {o} appears twice";
    Self::AttributeValueCount(o) => "attribute {o} must have exactly one value";
    Self::ContentTypeMismatch(o) => "contentType attribute {o} does not name the signed content";
    Self::InconsistentDigestAlgorithms => "the signature algorithm's digest differs from the signer's";
    Self::DigestLength => "the signed image digest has the wrong length";
    Self::AlgorithmParameters => "invalid algorithm parameters";
});

super::asn1::impl_from_asn1!(SignatureError);

/// Why the PE certificate table could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateTableError {
    /// Security directory rejected by the PE parser.
    Rejected(Option<WarningKind>),
    /// Table exceeds [`super::MAX_CERTIFICATE_TABLE_SIZE`].
    TooLarge(u64),
    /// First `WIN_CERTIFICATE` entry is malformed.
    Malformed {
        /// File offset of the entry.
        offset: u64,
    },
}

/// Why a signed file is not validly signed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidReason {
    /// Certificate table could not be read.
    CertificateTable(CertificateTableError),
    /// No signature is valid (status of the first signature).
    Signature(SignatureStatus),
    /// Script signature block could not be read (#52).
    ScriptSignatureBlock,
}

/// Overall signing state of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningState {
    /// No embedded signature.
    Unsigned,
    /// At least one valid signature.
    Valid,
    /// Signatures present, but none valid.
    Invalid(InvalidReason),
}

/// One `WIN_CERTIFICATE` entry of the certificate table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateEntry {
    /// File offset of the entry.
    pub offset: u64,
    /// `dwLength` including the 8-byte header.
    pub length: u32,
    /// `wRevision`.
    pub revision: u16,
    /// `wCertificateType`.
    pub certificate_type: u16,
    /// Embedded signature index in [`SignatureReport::signatures`], if read.
    pub signature: Option<usize>,
}

/// Non-fatal anomaly on the certificate table or image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportWarning {
    /// Unsupported `WIN_CERTIFICATE` revision or type was skipped.
    UnknownEntry {
        /// Entry index in [`SignatureReport::entries`].
        entry: usize,
    },
    /// Entry `dwLength` is below 8 or exceeds the table.
    BadEntryLength {
        /// File offset of the entry.
        offset: u64,
        /// Declared `dwLength`.
        length: u32,
    },
    /// Non-zero padding bytes between or after entries.
    UnexpectedTableData {
        /// File offset of the unexpected bytes.
        offset: u64,
    },
    /// Entries exceeded [`super::MAX_CERTIFICATE_ENTRIES`].
    TooManyEntries,
    /// Signatures exceeded [`super::MAX_SIGNATURES`].
    TooManySignatures,
    /// Image layout is non-conformant (#47).
    NonConformantImage,
    /// `tolerate_digest_mismatch` exposed untrusted signer attributes.
    DigestMismatchTolerated {
        /// Signature index.
        signature: usize,
    },
}

/// Options for signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyOptions {
    /// Expose signer attributes (marked untrusted) on [`SignatureStatus::DigestMismatch`].
    pub tolerate_digest_mismatch: bool,
}

/// Verification report for every embedded and nested signature of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureReport {
    /// `WIN_CERTIFICATE` entries in table order.
    pub entries: Vec<CertificateEntry>,
    /// All signatures in [`SignatureInfo::index`] order.
    pub signatures: Vec<SignatureInfo>,
    /// First valid signature with the strongest digest, if any.
    pub primary: Option<usize>,
    /// File's signing state.
    pub signing_state: SigningState,
    /// Echoed [`VerifyOptions::tolerate_digest_mismatch`] setting.
    pub tolerate_digest_mismatch: bool,
    /// Image's Authenticode layout status (#47).
    pub image_status: AuthenticodeStatus,
    /// Table- and image-level warnings.
    pub warnings: Vec<ReportWarning>,
}

impl SignatureReport {
    /// Primary signature, if any.
    #[must_use]
    pub fn primary_signature(&self) -> Option<&SignatureInfo> {
        self.primary.and_then(|i| self.signatures.get(i))
    }
}
