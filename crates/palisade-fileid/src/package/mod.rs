//! MSIX/APPX app package and bundle parser, block map checker, and Authenticode signature verifier.

#![forbid(unsafe_code)]

/// `AppxBlockMap.xml` parser and verifier.
pub mod blockmap;
/// Package publisher ID, version, family name, and full name helpers.
pub mod identity;
/// Installed-package model, ownership lookup, and app execution alias resolution.
pub mod installed;
/// Package and bundle XML manifest parsers.
pub mod manifest;
pub(crate) mod os_ids;
/// Bounded, namespace-aware XML parser.
pub mod xml;
/// Strict OPC/ZIP archive reader.
pub mod zip;

use palisade_core::bytes::{u16_le, u32_le};

use crate::authenticode::pkcs7::Subject;
use crate::authenticode::verify::{Expected, verify_detached};
use crate::authenticode::{
    CertSummary, DigestAlgorithm, InvalidReason, SignatureKind, SignatureReport, SignatureStatus,
    SigningState,
};
use crate::hash::{AlgorithmSet, Digest, MultiHasher, sha256_of};

pub use identity::{PackageVersion, family_name, full_name, publisher_id};
pub use manifest::{Application, BundleMember, Capability, Dependency, Extension, ManifestError};

use blockmap::BlockMapError;
use zip::{Archive, Member, ZipError};

/// Maximum app package size read (4 GiB).
pub const MAX_PACKAGE_SIZE: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum manifest, block map, content types, or code integrity catalog size (16 MiB).
pub const MAX_METADATA_SIZE: u64 = 16 * 1024 * 1024;
/// Maximum `AppxSignature.p7x` size read (16 MiB).
pub const MAX_SIGNATURE_SIZE: u64 = 16 * 1024 * 1024;

/// SIP subject GUID for an MSIX/APPX package.
pub const SIP_GUID_PACKAGE: [u8; 16] = [
    0x4b, 0xdf, 0xc5, 0x0a, 0x07, 0xce, 0xe2, 0x4d, 0xb7, 0x6e, 0x23, 0xc8, 0x39, 0xa0, 0x9f, 0xd1,
];
/// SIP subject GUID for an MSIX/APPX bundle.
pub const SIP_GUID_BUNDLE: [u8; 16] = [
    0xb3, 0x58, 0x5f, 0x0f, 0xde, 0xaa, 0x9a, 0x4b, 0xa4, 0x34, 0x95, 0x74, 0x2d, 0x92, 0xec, 0xeb,
];

const SIGNATURE: &str = "AppxSignature.p7x";
const BLOCK_MAP: &str = "AppxBlockMap.xml";
const CONTENT_TYPES: &str = "[Content_Types].xml";
const CODE_INTEGRITY: &str = "AppxMetadata/CodeIntegrity.cat";
const MANIFEST: &str = "AppxManifest.xml";
const BUNDLE_MANIFEST: &str = "AppxMetadata/AppxBundleManifest.xml";

/// Fatal error preventing a file from being parsed as an app package or bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageError {
    /// File size exceeds [`MAX_PACKAGE_SIZE`].
    TooLarge(u64),
    /// ZIP container failed strict OPC validation.
    Archive(ZipError),
    /// Archive does not contain exactly one of package or bundle manifest.
    NotPackage,
    /// Manifest member could not be read or exceeded [`MAX_METADATA_SIZE`].
    Member(String),
    /// Manifest XML failed schema validation.
    Manifest(ManifestError),
}

crate::impl_display_error!(PackageError => {
    Self::TooLarge(n) => "package of {n} bytes exceeds {MAX_PACKAGE_SIZE}";
    Self::Archive(e) => "archive: {e}";
    Self::NotPackage => "not an app package or bundle";
    Self::Member(n) => "cannot read {n}";
    Self::Manifest(e) => "manifest: {e}";
});

/// Package-level failure invalidating an otherwise parseable package signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageSignatureIssue {
    /// `AppxSignature.p7x` lacks the `PKCX` prefix or exceeds [`MAX_SIGNATURE_SIZE`].
    BadContainer,
    /// Signature is not the final local record and central directory entry.
    NotLast,
    /// Block map is missing, malformed, or fails content verification.
    BlockMap(BlockMapError),
    /// `[Content_Types].xml` is missing.
    NoContentTypes,
    /// Signer subject DN disagrees with `Identity@Publisher`.
    PublisherMismatch {
        /// Canonical OS-rendered signer subject DN.
        signer: String,
        /// Manifest `Identity@Publisher`.
        publisher: String,
    },
    /// Signer certificate could not be parsed to verify its subject DN.
    SignerUnreadable,
    /// Signed archive lacks ZIP64 end records required by the OS.
    NotZip64,
    /// Required digest input part could not be read or exceeded limits.
    DigestInput(DigestInputError),
}

/// Specific input failure while computing [`signed_digest_checked`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestInputError {
    /// Unmapped metadata part exceeds [`MAX_METADATA_SIZE`].
    TooLarge(String, u64),
    /// Metadata part failed decompression or CRC check.
    Unreadable(String),
    /// Archive end records could not be rewritten for `AXCD`.
    EndRecords,
    /// Block map hash method is unsupported.
    HashMethod,
}

crate::impl_display!(DigestInputError => {
    Self::TooLarge(n, size) => "{n} is {size} bytes, over the {MAX_METADATA_SIZE}-byte limit";
    Self::Unreadable(n) => "{n} cannot be read";
    Self::EndRecords => "the end records cannot be rebuilt";
    Self::HashMethod => "the block map's hash method has no digest";
});

/// Package-level verdict on an embedded `AppxSignature.p7x`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSignatureStatus {
    /// Authenticode verification and all package-level checks passed.
    Valid,
    /// Rejected by a package-level check regardless of cryptographic signature state.
    Rejected(PackageSignatureIssue),
    /// No signature verified and no package-level rejection occurred.
    Invalid,
}

/// Embedded Authenticode signature report combined with any package-level issue.
#[derive(Debug, Clone)]
pub struct PackageSignature {
    /// Underlying Authenticode signature report (demoted if `issue` is `Some`).
    pub report: SignatureReport,
    /// Package-level check failure, if any.
    pub issue: Option<PackageSignatureIssue>,
}

impl PackageSignature {
    /// Returns the package-level verdict.
    #[must_use]
    pub fn status(&self) -> PackageSignatureStatus {
        match (&self.issue, self.report.primary) {
            (Some(issue), _) => PackageSignatureStatus::Rejected(issue.clone()),
            (None, Some(_)) => PackageSignatureStatus::Valid,
            (None, None) => PackageSignatureStatus::Invalid,
        }
    }
}

/// Extracted identity, manifest metadata, and signature verdict for an MSIX/APPX package or bundle.
#[derive(Debug, Clone)]
pub struct PackageIdentity {
    /// `Identity@Name`.
    pub name: String,
    /// `Identity@Publisher` as written.
    pub publisher_dn: String,
    /// Derived 13-character publisher ID.
    pub publisher_id: String,
    /// Package family name.
    pub pfn: String,
    /// Package full name.
    pub full_name: String,
    /// `Identity@Version`.
    pub version: PackageVersion,
    /// Lowercased architecture (empty for neutral or bundles).
    pub arch: String,
    /// `Identity@ResourceId` (empty when absent, `"~"` for bundles).
    pub resource_id: String,
    /// `Properties/DisplayName` (packages only).
    pub display_name: Option<String>,
    /// `Properties/PublisherDisplayName` (packages only).
    pub publisher_display_name: Option<String>,
    /// Whether this is a framework package.
    pub is_framework: bool,
    /// Whether this is a resource package.
    pub is_resource_package: bool,
    /// Declared applications (packages only).
    pub apps: Vec<Application>,
    /// Declared capabilities (packages only).
    pub capabilities: Vec<Capability>,
    /// Declared extensions (packages only).
    pub extensions: Vec<Extension>,
    /// Declared dependencies (packages only).
    pub dependencies: Vec<Dependency>,
    /// Whether this record describes a bundle.
    pub is_bundle: bool,
    /// Listed payload packages (bundles only).
    pub members: Vec<BundleMember>,
    /// Embedded signature report, if `AppxSignature.p7x` is present.
    pub signature: Option<PackageSignature>,
    /// Flat SHA-256 of the entire package file.
    pub flat_sha256: Digest,
}

impl PackageIdentity {
    /// Whether the embedded signature passed Authenticode, digest, block map, and publisher checks.
    #[must_use]
    pub fn signature_valid(&self) -> bool {
        self.signature
            .as_ref()
            .is_some_and(|s| s.issue.is_none() && s.report.primary.is_some())
    }

    /// Whether the package declares the restricted `runFullTrust` capability.
    #[must_use]
    pub fn runs_full_trust(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c.is_restricted() && c.name == "runFullTrust")
    }
}

fn read_metadata(archive: &Archive<'_>, m: &Member) -> Result<Vec<u8>, PackageError> {
    if m.size > MAX_METADATA_SIZE {
        return Err(PackageError::Member(m.name.clone()));
    }
    archive
        .read(m)
        .map_err(|_| PackageError::Member(m.name.clone()))
}

fn is_signature(m: &Member) -> bool {
    zip::fold(&m.part) == zip::fold(SIGNATURE)
}

/// Parses an MSIX/APPX package or bundle from memory.
pub fn parse_package(data: &[u8]) -> Result<PackageIdentity, PackageError> {
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if size > MAX_PACKAGE_SIZE {
        return Err(PackageError::TooLarge(size));
    }
    let archive = Archive::parse(data).map_err(PackageError::Archive)?;
    let mut out = match (archive.member(BUNDLE_MANIFEST), archive.member(MANIFEST)) {
        (Some(b), None) => {
            let m = manifest::parse_bundle_manifest(&read_metadata(&archive, b)?)
                .map_err(PackageError::Manifest)?;
            identity_record(&m.identity, true, data, |r| r.members = m.members)
        }
        (None, Some(p)) => {
            let m = manifest::parse_package_manifest(&read_metadata(&archive, p)?)
                .map_err(PackageError::Manifest)?;
            identity_record(&m.identity, false, data, |r| {
                r.display_name = m.display_name;
                r.publisher_display_name = m.publisher_display_name;
                r.is_framework = m.is_framework;
                r.is_resource_package = m.is_resource_package;
                r.apps = m.applications;
                r.capabilities = m.capabilities;
                r.extensions = m.extensions;
                r.dependencies = m.dependencies;
            })
        }
        _ => return Err(PackageError::NotPackage),
    };
    out.signature = verify_signature(&archive, &out);
    Ok(out)
}

fn identity_record(
    id: &manifest::Identity,
    is_bundle: bool,
    data: &[u8],
    fill: impl FnOnce(&mut PackageIdentity),
) -> PackageIdentity {
    let pid = publisher_id(&id.publisher);
    let mut r = PackageIdentity {
        name: id.name.clone(),
        publisher_dn: id.publisher.clone(),
        pfn: family_name(&id.name, &pid),
        full_name: full_name(&id.name, id.version, &id.arch, &id.resource_id, &pid),
        publisher_id: pid,
        version: id.version,
        arch: id.arch.clone(),
        resource_id: id.resource_id.clone(),
        display_name: None,
        publisher_display_name: None,
        is_framework: false,
        is_resource_package: false,
        apps: Vec::new(),
        capabilities: Vec::new(),
        extensions: Vec::new(),
        dependencies: Vec::new(),
        is_bundle,
        members: Vec::new(),
        signature: None,
        flat_sha256: sha256_of(data),
    };
    fill(&mut r);
    r
}

/// Computes the tagged `APPX` digest blob (`AXPC`/`AXCD`/`AXCT`/`AXBM`, optionally `AXCI`) under `alg`.
#[must_use]
pub fn signed_digest(archive: &Archive<'_>, alg: DigestAlgorithm) -> Option<Vec<u8>> {
    signed_digest_checked(archive, alg).ok().flatten()
}

/// Computes the tagged `APPX` digest blob under `alg`, returning [`DigestInputError`] on unreadable inputs.
pub fn signed_digest_checked(
    archive: &Archive<'_>,
    alg: DigestAlgorithm,
) -> Result<Option<Vec<u8>>, DigestInputError> {
    let h = alg.hash_algorithm().ok_or(DigestInputError::HashMethod)?;
    let one = |feed: &mut dyn FnMut(&mut MultiHasher)| -> Option<Vec<u8>> {
        let mut hasher = MultiHasher::new(AlgorithmSet::from(h));
        feed(&mut hasher);
        hasher.finalize().get(h).map(|d| d.as_bytes().to_vec())
    };
    let member_hash = |name: &str| -> Result<Option<Vec<u8>>, DigestInputError> {
        let Some(m) = archive.member(name) else {
            return Ok(None);
        };
        if m.size > MAX_METADATA_SIZE {
            return Err(DigestInputError::TooLarge(m.name.clone(), m.size));
        }
        let mut hasher = MultiHasher::new(AlgorithmSet::from(h));
        archive
            .stream(m, |c| hasher.update(c))
            .map_err(|_| DigestInputError::Unreadable(m.name.clone()))?;
        Ok(hasher.finalize().get(h).map(|d| d.as_bytes().to_vec()))
    };
    let end = DigestInputError::EndRecords;
    let signed: Vec<&Member> = archive
        .members
        .iter()
        .filter(|m| !is_signature(m))
        .collect();
    let axpc = one(&mut |hasher| {
        for m in &signed {
            hasher.update(archive.bytes(m.local_offset, m.end_offset));
        }
    })
    .ok_or(DigestInputError::HashMethod)?;
    let cd_offset = signed.last().map_or(0, |m| m.end_offset);
    let cd_size = signed
        .iter()
        .try_fold(0_u64, |n, m| {
            n.checked_add(u64::try_from(archive.central_bytes(m).len()).ok()?)
        })
        .ok_or_else(|| end.clone())?;
    let count = u64::try_from(signed.len()).map_err(|_| end.clone())?;
    let mut tail = Vec::new();
    if archive.zip64 {
        tail.extend_from_slice(&0x0606_4b50_u32.to_le_bytes());
        tail.extend_from_slice(&44_u64.to_le_bytes());
        tail.extend_from_slice(archive.bytes(archive.central_end + 12, archive.central_end + 16));
        tail.extend_from_slice(&[0; 8]);
        for v in [count, count, cd_size, cd_offset] {
            tail.extend_from_slice(&v.to_le_bytes());
        }
        tail.extend_from_slice(&0x0706_4b50_u32.to_le_bytes());
        tail.extend_from_slice(&0_u32.to_le_bytes());
        tail.extend_from_slice(&(cd_offset + cd_size).to_le_bytes());
        tail.extend_from_slice(&1_u32.to_le_bytes());
    }
    let eocd_at = if archive.zip64 {
        archive.central_end + 76
    } else {
        archive.central_end
    };
    let eocd = archive.bytes(eocd_at, eocd_at + 22);
    let n16 = |o| match u16_le(eocd, o)? {
        0xffff => Some(0xffff),
        _ => u16::try_from(count).ok(),
    };
    let n32 = |o, v| match u32_le(eocd, o)? {
        u32::MAX => Some(u32::MAX),
        _ => u32::try_from(v).ok(),
    };
    tail.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    tail.extend_from_slice(&[0; 4]);
    for v in [n16(8), n16(10)] {
        tail.extend_from_slice(&v.ok_or_else(|| end.clone())?.to_le_bytes());
    }
    for v in [n32(12, cd_size), n32(16, cd_offset)] {
        tail.extend_from_slice(&v.ok_or_else(|| end.clone())?.to_le_bytes());
    }
    tail.extend_from_slice(&[0; 2]);
    let axcd = one(&mut |hasher| {
        for m in &signed {
            hasher.update(archive.central_bytes(m));
        }
        hasher.update(&tail);
    })
    .ok_or(DigestInputError::HashMethod)?;
    let Some(axct) = member_hash(CONTENT_TYPES)? else {
        return Ok(None);
    };
    let Some(axbm) = member_hash(BLOCK_MAP)? else {
        return Ok(None);
    };
    let mut out = b"APPX".to_vec();
    for (tag, hash) in [
        (b"AXPC", axpc),
        (b"AXCD", axcd),
        (b"AXCT", axct),
        (b"AXBM", axbm),
    ] {
        out.extend_from_slice(tag);
        out.extend_from_slice(&hash);
    }
    if archive.member(CODE_INTEGRITY).is_some() {
        let Some(axci) = member_hash(CODE_INTEGRITY)? else {
            return Ok(None);
        };
        out.extend_from_slice(b"AXCI");
        out.extend_from_slice(&axci);
    }
    Ok(Some(out))
}

fn verify_signature(archive: &Archive<'_>, id: &PackageIdentity) -> Option<PackageSignature> {
    let sig = archive.member(SIGNATURE)?;
    let subject = Subject::SipBlob(if id.is_bundle {
        SIP_GUID_BUNDLE
    } else {
        SIP_GUID_PACKAGE
    });
    let fail = |report: SignatureReport, issue| {
        let mut s = PackageSignature {
            report,
            issue: Some(issue),
        };
        demote(&mut s.report);
        Some(s)
    };
    let empty = || {
        verify_detached(
            &[],
            &Expected::Blob(&|_| None),
            subject,
            SignatureKind::Package,
        )
    };
    let raw = (sig.size <= MAX_SIGNATURE_SIZE)
        .then(|| archive.read(sig).ok())
        .flatten();
    let Some(der) = raw.as_deref().and_then(|r| r.strip_prefix(b"PKCX")) else {
        return fail(empty(), PackageSignatureIssue::BadContainer);
    };
    if !archive.members.last().is_some_and(is_signature) {
        return fail(empty(), PackageSignatureIssue::NotLast);
    }
    if !archive.zip64 {
        return fail(empty(), PackageSignatureIssue::NotZip64);
    }
    let blockmap = archive
        .member(BLOCK_MAP)
        .ok_or_else(|| BlockMapError::Malformed("missing".into()))
        .and_then(|m| {
            if m.size > MAX_METADATA_SIZE {
                return Err(BlockMapError::Malformed("too large".into()));
            }
            archive
                .read(m)
                .map_err(|e| BlockMapError::Malformed(e.to_string()))
        })
        .and_then(|b| blockmap::parse(&b));
    let digest_result = blockmap
        .as_ref()
        .ok()
        .map(|m| signed_digest_checked(archive, m.hash).map(|d| d.map(|d| (m.hash, d))));
    let digest_error = match &digest_result {
        Some(Err(e)) => Some(e.clone()),
        _ => None,
    };
    let digest = digest_result.and_then(Result::ok).flatten();
    let expected = |alg: DigestAlgorithm| {
        digest
            .as_ref()
            .filter(|(a, _)| *a == alg)
            .map(|(_, d)| d.clone())
    };
    let report = verify_detached(
        der,
        &Expected::Blob(&expected),
        subject,
        SignatureKind::Package,
    );
    if archive.member(CONTENT_TYPES).is_none() {
        return fail(report, PackageSignatureIssue::NoContentTypes);
    }
    if let Some(e) = digest_error {
        return fail(report, PackageSignatureIssue::DigestInput(e));
    }
    let map = match blockmap {
        Ok(m) => m,
        Err(e) => return fail(report, PackageSignatureIssue::BlockMap(e)),
    };
    let mut self_signed = false;
    for sig in report.signatures.iter().filter(|s| s.status.is_valid()) {
        let cert = sig
            .signer
            .as_ref()
            .and_then(|s| sig.certs_in_blob.get(s.signer_cert))
            .and_then(|der| CertSummary::from_der(der).ok());
        let Some(cert) = cert else {
            return fail(report, PackageSignatureIssue::SignerUnreadable);
        };
        if !cert.subject.attributes().all(|a| a.is_clean())
            || cert.subject.canonical != id.publisher_dn
        {
            return fail(
                report,
                PackageSignatureIssue::PublisherMismatch {
                    signer: cert.subject.canonical,
                    publisher: id.publisher_dn.clone(),
                },
            );
        }
        if cert.is_self_signed {
            self_signed = true;
        }
    }
    if report.primary.is_some() {
        let budget = if self_signed {
            blockmap::VerifyBudget::SELF_SIGNED
        } else {
            blockmap::VerifyBudget::DEFAULT
        };
        let checked = if id.is_bundle {
            let payloads: Vec<blockmap::Payload<'_>> = id
                .members
                .iter()
                .map(|m| blockmap::Payload {
                    file_name: &m.file_name,
                    offset: m.offset,
                    size: m.size,
                })
                .collect();
            blockmap::verify_with_budget(&map, archive, Some(&payloads), budget)
        } else {
            blockmap::verify_with_budget(&map, archive, None, budget)
        };
        if let Err(e) = checked {
            return fail(report, PackageSignatureIssue::BlockMap(e));
        }
    }
    Some(PackageSignature {
        report,
        issue: None,
    })
}

fn demote(report: &mut SignatureReport) {
    for sig in &mut report.signatures {
        if sig.status.is_valid() {
            sig.status = SignatureStatus::DigestMismatch;
            sig.signer = None;
        }
    }
    report.primary = None;
    report.signing_state = match report.signatures.first() {
        Some(first) => SigningState::Invalid(InvalidReason::Signature(first.status.clone())),
        None => SigningState::Invalid(InvalidReason::Signature(SignatureStatus::DigestMismatch)),
    };
}
