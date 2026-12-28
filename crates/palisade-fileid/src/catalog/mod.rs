//! Catalog-signed files (#51): catalog parsing, signature checks, store, and persistent index.

#![forbid(unsafe_code)]

mod author;
mod ctl;
mod index;
mod settings;
mod store;

pub use author::{
    AuthorError, CatalogEntry, EntryKind, MAX_AUTHORED_MEMBERS, MAX_AUTHORED_TEXT, UnsignedCtl,
    build_catalog,
};
pub use ctl::{
    CatalogMember, CertificateTrustList, CtlError, CtlWarning, MAX_ATTRIBUTES, MAX_CTL_WARNINGS,
    MAX_DECODED_BYTES, MAX_MEMBERS, MAX_NAME_VALUES, MAX_VALUE_BYTES, MemberDigest, MemberTag,
    NameValue, NameValueData, SubjectAlgorithm, parse_ctl,
};
pub use index::{
    CatalogIndex, INDEX_FORMAT, IndexError, IndexMatch, IndexState, IndexedCatalog, IndexedStatus,
    MAX_INDEX_SIZE,
};
pub use settings::{CatalogLookup, CatalogScope, CatalogSettings, LookupSkipped};
pub use store::{
    CatalogMatch, CatalogRecord, CatalogSigner, CatalogSource, CatalogStatus, CatalogStore,
    CatalogStoreBuilder, CatalogValidity, DigestKind, FileDigests, LoadError, LoadReport,
    LookupResult, MAX_LOAD_ERRORS, MAX_MATCHES, StoreLimits, ValidityOptions,
};

use crate::authenticode::asn1;
use crate::authenticode::pkcs7::{self, Warnings};
use crate::authenticode::verify::{check_signature, find_signer_cert, os_ci_issues};
use crate::authenticode::{
    AuthenticodeStatus, BadSignature, DigestAlgorithm, InvalidReason, KeyAlgorithm, SignatureCheck,
    SignatureError, SignatureInfo, SignatureKind, SignatureReport, SignatureStatus,
    SignatureWarning, SignerAttributes, SigningState, TrustConfig, TrustReport, evaluate_trust,
};
use crate::hash::{AlgorithmSet, Digest, HashAlgorithm, hash_bytes};

/// Maximum catalog file size read (64 MiB).
pub const MAX_CATALOG_SIZE: u64 = 64 * 1024 * 1024;
/// Maximum trailing zero-padding bytes tolerated after a catalog's DER envelope.
pub const MAX_TRAILING_ZERO_PADDING: usize = 8;

/// Why a catalog file could not be read or decoded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CatalogError {
    /// File exceeds [`MAX_CATALOG_SIZE`].
    TooLarge(u64),
    /// PKCS#7 SignedData envelope failed to decode or is not `szOID_CTL`.
    Envelope(SignatureError),
    /// Embedded CTL failed to decode.
    Ctl(CtlError),
}

crate::impl_display_error!(CatalogError => {
    Self::TooLarge(n) => "catalog of {n} bytes exceeds {MAX_CATALOG_SIZE}";
    Self::Envelope(e) => "catalog signature: {e}";
    Self::Ctl(e) => "catalog trust list: {e}";
});

/// Non-fatal anomalies in a catalog file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CatalogWarning {
    /// Unsigned trailing bytes follow the SignedData envelope.
    TrailingData {
        /// Number of trailing bytes.
        len: usize,
    },
    /// Nested signer signatures were DER-validated but ignored (count capped at collection limit).
    NestedSignaturesIgnored(usize),
}

/// A parsed catalog file with its decoded CTL and signature report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    /// SHA-256 digest of the signed DER catalog envelope (excluding bounded zero padding).
    pub id: Digest,
    /// File size in bytes.
    pub size: u64,
    /// Decoded certificate trust list.
    pub ctl: CertificateTrustList,
    /// Catalog signature report (single [`SignatureKind::Catalog`] entry, conformant image status).
    pub signatures: SignatureReport,
    /// Non-fatal file-level warnings.
    pub warnings: Vec<CatalogWarning>,
}

impl Catalog {
    /// Returns the catalog's signature info.
    #[must_use]
    pub fn signature(&self) -> Option<&SignatureInfo> {
        self.signatures.signatures.first()
    }
    /// Whether the signature is cryptographically valid (independent of signer trust).
    #[must_use]
    pub fn signature_valid(&self) -> bool {
        self.signatures.primary.is_some()
    }
    /// Evaluates the signer's chain and trust under `config` without file version info.
    #[must_use]
    pub fn trust(&self, config: &TrustConfig) -> TrustReport {
        evaluate_trust(&self.signatures, config, None)
    }
    /// Iterates over every member whose digest equals `digest` under `alg`.
    pub fn members_with_digest<'a>(
        &'a self,
        alg: DigestAlgorithm,
        digest: &'a [u8],
    ) -> impl Iterator<Item = &'a CatalogMember> + 'a {
        self.ctl.members.iter().filter(move |m| {
            m.digest
                .as_ref()
                .is_some_and(|d| d.alg == alg && d.digest == digest)
        })
    }
}

/// Parses a catalog file under strict DER and verifies its PKCS#7 signature.
pub fn parse_catalog(bytes: &[u8]) -> Result<Catalog, CatalogError> {
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > MAX_CATALOG_SIZE {
        return Err(CatalogError::TooLarge(size));
    }
    let (envelope, ctl_tlv, trailing) = pkcs7::parse_envelope(
        bytes,
        0,
        ctl::oid::CTL,
        SignatureError::NotCatalog,
        |content, _| Ok(*content),
    )
    .map_err(CatalogError::Envelope)?;
    let ctl = ctl::parse_ctl_tlv(&ctl_tlv).map_err(CatalogError::Ctl)?;
    asn1::Reader::new(bytes, 0)
        .read(asn1::tag::SEQUENCE)
        .and_then(|tlv| asn1::validate_strict(&tlv))
        .map_err(|e| CatalogError::Envelope(e.into()))?;

    let signed_len = bytes.len().saturating_sub(trailing.len());
    let signed_der = bytes.get(..signed_len).unwrap_or(bytes);
    let mut warnings = Vec::new();
    if !trailing.is_empty() {
        if trailing.len() > MAX_TRAILING_ZERO_PADDING || trailing.iter().any(|&b| b != 0) {
            return Err(CatalogError::Envelope(SignatureError::Asn1(asn1::err(
                asn1::Asn1ErrorKind::TrailingData,
                signed_len,
            ))));
        }
        warnings.push(CatalogWarning::TrailingData {
            len: trailing.len(),
        });
    }
    if !envelope.signer.nested.is_empty() {
        warnings.push(CatalogWarning::NestedSignaturesIgnored(
            envelope.signer.nested.len(),
        ));
    }

    let info = check(&envelope, ctl_tlv.content);
    let valid = info.status.is_valid();
    let signing_state = if valid {
        SigningState::Valid
    } else {
        SigningState::Invalid(InvalidReason::Signature(info.status.clone()))
    };
    let signatures = SignatureReport {
        entries: Vec::new(),
        signatures: vec![info],
        primary: valid.then_some(0),
        signing_state,
        tolerate_digest_mismatch: false,
        image_status: AuthenticodeStatus::Conformant,
        warnings: Vec::new(),
    };
    let id = hash_bytes(signed_der, AlgorithmSet::SHA256)
        .get(HashAlgorithm::Sha256)
        .cloned()
        .ok_or(CatalogError::TooLarge(size))?;
    Ok(Catalog {
        id,
        size,
        ctl,
        signatures,
        warnings,
    })
}

fn check(envelope: &pkcs7::Envelope<'_>, content: &[u8]) -> SignatureInfo {
    let mut warnings = Warnings(envelope.warnings.0.clone());
    let signer = &envelope.signer;
    let signer_cert = find_signer_cert(&envelope.certificates, &signer.sid, &mut warnings);
    let signer_alg = signer.digest_alg.as_ref().ok().copied();
    if !envelope.signer_digest_listed {
        warnings.push(SignatureWarning::SignerDigestNotListed);
    }
    if signer_alg == Some(DigestAlgorithm::Sha1) {
        warnings.push(SignatureWarning::Sha1Digest);
    }
    let signature_valid = check_signature(signer, content, signer_cert.as_ref().map(|(_, c)| c));
    let weak = signer_alg.filter(|a| a.is_broken());
    let status = match (weak, &signature_valid) {
        (Some(alg), _) => SignatureStatus::WeakAlgorithm(alg),
        (None, SignatureCheck::Valid) => SignatureStatus::Valid,
        (None, SignatureCheck::Invalid(why)) => SignatureStatus::BadSignature(*why),
        (None, SignatureCheck::Unsupported(why)) => SignatureStatus::Unsupported(why.clone()),
        (None, SignatureCheck::NotChecked) => {
            SignatureStatus::BadSignature(BadSignature::SignatureInvalid)
        }
    };
    let (key_alg, key_bits) = match &signer_cert {
        Some((_, cert)) => (Some(cert.key_alg.clone()), cert.key_bits),
        None => (None, None),
    };
    if let (Some(KeyAlgorithm::Rsa), Some(bits)) = (&key_alg, key_bits)
        && bits < 2048
    {
        warnings.push(SignatureWarning::SmallRsaKey(bits));
    }
    let os_ci_issues = os_ci_issues(key_alg.as_ref(), key_bits, weak);
    let signer_attrs = match (&status, &signer_cert) {
        (SignatureStatus::Valid, Some((i, _))) => Some(SignerAttributes {
            program_name: signer.opus.program_name.clone(),
            more_info_url: signer.opus.more_info_url.clone(),
            statement_type: signer.statement_type,
            signing_time: signer.signing_time,
            signer_cert: *i,
            signed_metadata: signer.signed_metadata.clone(),
        }),
        _ => None,
    };
    SignatureInfo {
        index: 0,
        total: 1,
        kind: SignatureKind::Catalog,
        entry: 0,
        parent: None,
        depth: 0,
        digest_alg: signer_alg,
        signed_image_digest: None,
        signer_digest_alg: signer_alg,
        sig_alg: Some(signer.sig_alg.clone()),
        key_alg,
        key_bits,
        digest_match: None,
        signature_valid,
        status,
        signer: signer_attrs,
        untrusted_signer_attrs: false,
        signer_id: Some(signer.sid.clone()),
        certs_in_blob: envelope.certificates.iter().map(|c| c.to_vec()).collect(),
        pe_image_flags: None,
        page_hashes: None,
        timestamp_tokens: signer.timestamps.clone(),
        signature_value: signer.signature.to_vec(),
        os_ci_issues,
        warnings: warnings.0,
    }
}
