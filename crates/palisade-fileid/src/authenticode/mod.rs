//! Authenticode PE image hashing, signature verification, trust, and validity.

#![forbid(unsafe_code)]

pub(crate) mod asn1;
mod certs;
mod chain;
pub(crate) mod crypto;
pub mod eku;
pub mod hash;
mod image;
mod ocsp;
mod os_check;
pub mod page;
pub(crate) mod pkcs7;
mod revocation;
mod signature;
mod timestamp;
mod trust;
mod validity;
pub(crate) mod verify;
mod x509;

pub use asn1::{Asn1Error, Asn1ErrorKind, ObjectId};
pub use certs::{
    CabinetError, CertSelection, CertificateBundle, ExtractError, ExtractWarning, ExtractedCert,
    Extraction, MAX_BUNDLE_CERTIFICATES, MAX_EXTRACT_INPUT, MAX_EXTRACT_NESTING,
    MAX_EXTRACTED_SIGNATURES, SignedFileKind, extract_certificates,
};
pub use chain::{
    AnchorRef, AnchorSource, CertOrigin, CertificatePin, ChainCert, ChainIssue, ChainPath,
    ChainReport, MAX_CHAIN_ISSUES, MAX_CHAIN_LENGTH, MAX_CHAIN_PATHS, MAX_EMBEDDED_CERTIFICATES,
    MAX_FILE_SIGNATURE_CHECKS, MAX_SIGNATURE_CHECKS, MAX_TRUST_CHECKS, TrustAnchor, TrustConfig,
    WellKnownRoot, WellKnownRootError, build_chain,
};
pub use eku::Eku;
pub use hash::{
    AuthenticodeError, AuthenticodeHashes, AuthenticodeStatus, HashRanges, HashScenario,
    NonConformance, RangeHasher, authenticode_hashes, hash_pe,
};
pub(crate) use image::hash_image_bytes;
pub use image::{
    HEADER_PREFIX_LEN, ImageHashOptions, ImageHashStatus, ImageHashes, hash_image_file,
    hash_image_reader,
};
pub use ocsp::{
    MAX_OCSP_CERTIFICATES, MAX_OCSP_RESPONSES_PER_RESPONSE, MAX_OCSP_SIZE, OcspCertStatus,
    OcspError, OcspResponse, ResponderId, SingleResponse,
};
pub use os_check::{
    Comparison, CrossCheck, MAX_OS_SIGNATURES, OsSignatureResult, OsTrustResult, OsVerdict,
    Outcome, classify, code, cross_check,
};
pub use page::{
    PAGE_SIZE, PageHashCheck, PageHashError, PageHashMismatch, PageHashTables, PageHasher,
    PageLayout, PageMismatchKind, page_hash_table, page_hash_tables, verify_page_hashes,
    verify_signature_page_hashes,
};
pub use palisade_core::VerificationError;
pub use pkcs7::{MAX_CERTIFICATES, MAX_TIMESTAMPS, MAX_WARNINGS};
pub use revocation::{
    CertRevocation, CertificateMatch, Coverage, Crl, CrlEntry, CrlError, MAX_CRL_CHECKS,
    MAX_CRL_ENTRIES, MAX_CRL_SIZE, MAX_CRLS, MAX_OCSP_RESPONSES, RevocationChecker,
    RevocationFailure, RevocationMode, RevocationReason, RevocationSet, RevocationSource,
    RevokedCertificate,
};
pub use signature::{
    BadSignature, CertificateEntry, CertificateTableError, Curve, DigestAlgorithm, InvalidReason,
    KeyAlgorithm, OsCiIssue, PageHashes, ReportWarning, SignatureAlgorithm, SignatureCheck,
    SignatureError, SignatureInfo, SignatureKind, SignatureReport, SignatureStatus,
    SignatureWarning, SignedMetadata, SignerAttributes, SignerIdentifier, SigningState,
    StatementType, TimestampKind, TimestampToken, Unsupported, VerifyOptions,
};
pub use timestamp::{
    MAX_FILE_TIMESTAMPS, MAX_TIMESTAMP_WARNINGS, MAX_TOKEN_CERTIFICATES, TimestampError,
    TimestampInfo, TimestampStatus, TimestampWarning, parse_timestamp_time, verify_timestamps,
};
pub use trust::{
    FilePublisherOsRule, IdentityIssue, NameSource, OsRuleRoot, PackagePublisherError,
    PublisherName, PublisherOsRule, SignerIdentity, SignerTrust, TrustReport, UntrustedReason,
    VendorHint, evaluate_trust,
};
pub use validity::{
    CertificateOptions, ChainRevocation, ErrorIgnoreFlags, ExpiryPolicy, IgnoreFlag, RelaxedCheck,
    SignatureValidity, SignerIssue, TimeValidity, ValidityContext, ValidityPolicy, ValidityReport,
    ValidityWarning, evaluate_validity, status_error,
};
pub use verify::{
    MAX_CERTIFICATE_ENTRIES, MAX_CERTIFICATE_TABLE_SIZE, MAX_NESTING_DEPTH, MAX_SIGNATURES,
    verify_certificate_table, verify_pe, verify_signatures,
};
pub(crate) use x509::signature_digest;
pub use x509::{
    AttributeKind, BasicConstraints, CertSummary, CertificateError, DistinguishedName, KeyUsage,
    NameAttribute,
};
