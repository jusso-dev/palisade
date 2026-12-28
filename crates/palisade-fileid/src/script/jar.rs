//! Pure-Rust JAR signature extraction and verification (`META-INF/*.SF` + `.RSA`/`.EC`/`.DSA`, #95, #98).
//!
//! Reuses [`crate::package::zip`] for bounded ZIP parsing and
//! [`crate::authenticode`] for DER/PKCS#7 decoding, X.509 certificate
//! extraction, and cryptographic verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use serde::Serialize;

use crate::authenticode::asn1::{self, ObjectId, Reader, Tlv, oid, read_oid, read_small_uint, tag};
use crate::authenticode::crypto::{self, Scheme, Verified};
use crate::authenticode::eku;
use crate::authenticode::pkcs7::{self, DigestId};
use crate::authenticode::{
    CertSummary, DigestAlgorithm, KeyUsage, SignatureAlgorithm, SignatureError, SignerIdentifier,
};
use crate::hash::{AlgorithmSet, HashAlgorithm, MultiHasher, hash_bytes};
use crate::package::zip::{Archive, ZipError};

/// Default maximum JAR size read for signature verification (64 MiB).
pub const DEFAULT_MAX_JAR_SIZE: u64 = 64 * 1024 * 1024;
/// Maximum number of signature blocks (`META-INF/*.RSA|.EC|.DSA`) inspected per JAR.
pub const MAX_JAR_SIGNERS: usize = 16;
/// Maximum size of a single `.SF` or signature block file (4 MiB).
pub const MAX_SIG_MEMBER_SIZE: u64 = 4 * 1024 * 1024;
/// Maximum cumulative uncompressed bytes hashed across all entries in a single JAR (256 MiB).
pub const MAX_JAR_UNCOMPRESSED_TOTAL: u64 = 256 * 1024 * 1024;

/// Options for [`verify_jar`] and [`verify_jar_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JarOptions {
    /// Maximum archive file size in bytes.
    pub max_size: u64,
    /// Whether to verify per-entry digests listed in `META-INF/MANIFEST.MF`.
    pub verify_entries: bool,
}

impl Default for JarOptions {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_MAX_JAR_SIZE,
            verify_entries: true,
        }
    }
}

/// Overall signing state of a JAR archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JarSigningState {
    /// No `META-INF/*.RSA`, `.EC`, or `.DSA` signature blocks are present.
    Unsigned,
    /// At least one signature block cryptographically verifies over its `.SF`,
    /// the `.SF` digest matches `META-INF/MANIFEST.MF`, and all checked entries match.
    Valid,
    /// A signature verified over its `.SF`, but manifest or entry digests failed.
    DigestMismatch,
    /// The archive or its signature block is malformed or failed cryptographic checks.
    Invalid(JarInvalidReason),
    /// The file exceeds [`JarOptions::max_size`] and was not read.
    TooLarge {
        /// File size in bytes.
        size: u64,
        /// Configured limit in bytes.
        limit: u64,
    },
}

/// Why a JAR failed signature inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JarInvalidReason {
    /// Archive failed ZIP structural parsing.
    Zip(String),
    /// A signature block exists without `META-INF/MANIFEST.MF`.
    MissingManifest,
    /// A signature block exists without its paired `.SF` file.
    MissingSignatureFile(String),
    /// Signature block PKCS#7 DER is malformed.
    MalformedPkcs7(String),
    /// Signature cryptographic verification failed.
    InvalidSignature,
    /// Signing certificate could not be located in the PKCS#7 block.
    MissingSignerCertificate,
    /// Unsupported signature or digest algorithm.
    UnsupportedAlgorithm(String),
}

/// Verification status of one JAR signature block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JarSignerStatus {
    /// Cryptographically valid over `.SF`, manifest, and verified entries.
    Valid,
    /// PKCS#7 signature over `.SF` verified, but manifest or entry digests failed.
    DigestMismatch,
    /// Signature failed cryptographic or structural checks.
    Invalid(JarInvalidReason),
}

/// One extracted JAR signer from a `META-INF/<BASE>.{RSA,EC,DSA}` + `.SF` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JarSigner {
    /// Signature block member name (for example `META-INF/CERT.RSA`).
    pub block_name: String,
    /// Signature file member name (for example `META-INF/CERT.SF`).
    pub sf_name: String,
    /// Verification status for this signer.
    pub status: JarSignerStatus,
    /// Digest algorithm used by `SignerInfo`, if recognised.
    pub digest_algorithm: Option<DigestAlgorithm>,
    /// Signature algorithm used by `SignerInfo`, if recognised.
    pub signature_algorithm: Option<SignatureAlgorithm>,
    /// Matched leaf signing certificate, if found and parsed.
    pub signer_cert: Option<CertSummary>,
    /// All parsed X.509 certificates embedded in the PKCS#7 block.
    pub certificates: Vec<CertSummary>,
    /// Whether the `.SF` manifest digest header matched `META-INF/MANIFEST.MF`.
    pub manifest_digest_ok: bool,
    /// Number of manifest entries whose digests were checked.
    pub entries_checked: usize,
    /// Entry names whose manifest digest did not match the archive member.
    pub entries_failed: Vec<String>,
    /// Non-fatal warnings recorded for this signer.
    pub warnings: Vec<String>,
}

/// Verification report for a JAR archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JarSignatureReport {
    /// Input size in bytes.
    pub size: u64,
    /// Overall signing state.
    pub signing_state: JarSigningState,
    /// Extracted signers (one per `META-INF/*.{RSA,EC,DSA}` block, capped at [`MAX_JAR_SIGNERS`]).
    pub signers: Vec<JarSigner>,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
}

impl JarSignatureReport {
    /// Returns the first valid signer, if any.
    #[must_use]
    pub fn primary_signer(&self) -> Option<&JarSigner> {
        self.signers
            .iter()
            .find(|s| s.status == JarSignerStatus::Valid)
            .or_else(|| self.signers.first())
    }
}

/// Verifies JAR signatures in `data`.
#[must_use]
pub fn verify_jar(data: &[u8], options: &JarOptions) -> JarSignatureReport {
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if size > options.max_size {
        return JarSignatureReport {
            size,
            signing_state: JarSigningState::TooLarge {
                size,
                limit: options.max_size,
            },
            signers: Vec::new(),
            warnings: Vec::new(),
        };
    }

    let archive = match Archive::parse_standard(data) {
        Ok(a) => a,
        Err(e) => {
            return JarSignatureReport {
                size,
                signing_state: JarSigningState::Invalid(JarInvalidReason::Zip(e.to_string())),
                signers: Vec::new(),
                warnings: Vec::new(),
            };
        }
    };

    let mut warnings = Vec::new();
    let mut blocks: Vec<(String, String)> = Vec::new();
    for m in &archive.members {
        if let Some(base) = signature_block_base(&m.name) {
            if blocks.len() >= MAX_JAR_SIGNERS {
                warnings.push(format!(
                    "JAR contains more than {MAX_JAR_SIGNERS} signature blocks; extras ignored"
                ));
                break;
            }
            blocks.push((m.name.clone(), format!("META-INF/{base}.SF")));
        }
    }

    if blocks.is_empty() {
        return JarSignatureReport {
            size,
            signing_state: JarSigningState::Unsigned,
            signers: Vec::new(),
            warnings,
        };
    }

    let Some(manifest_member) = find_member_ci(&archive, "META-INF/MANIFEST.MF") else {
        return JarSignatureReport {
            size,
            signing_state: JarSigningState::Invalid(JarInvalidReason::MissingManifest),
            signers: Vec::new(),
            warnings,
        };
    };
    let manifest_bytes = match read_bounded_member(&archive, manifest_member, MAX_SIG_MEMBER_SIZE) {
        Ok(b) => b,
        Err(e) => {
            return JarSignatureReport {
                size,
                signing_state: JarSigningState::Invalid(JarInvalidReason::Zip(e.to_string())),
                signers: Vec::new(),
                warnings,
            };
        }
    };

    let Some(manifest_sections) = parse_manifest_sections(&manifest_bytes) else {
        return JarSignatureReport {
            size,
            signing_state: JarSigningState::DigestMismatch,
            signers: Vec::new(),
            warnings: vec![
                "META-INF/MANIFEST.MF contains invalid UTF-8 or duplicate entry names".to_owned(),
            ],
        };
    };

    let mut signers = Vec::with_capacity(blocks.len());
    for (block_name, sf_name) in blocks {
        let signer = verify_one_signer(
            &archive,
            &block_name,
            &sf_name,
            &manifest_bytes,
            &manifest_sections,
            options.verify_entries,
        );
        signers.push(signer);
    }

    let signing_state = if signers.iter().any(|s| s.status == JarSignerStatus::Valid) {
        JarSigningState::Valid
    } else if signers
        .iter()
        .any(|s| s.status == JarSignerStatus::DigestMismatch)
    {
        JarSigningState::DigestMismatch
    } else if let Some(JarSignerStatus::Invalid(reason)) = signers.first().map(|s| &s.status) {
        JarSigningState::Invalid(reason.clone())
    } else {
        JarSigningState::Unsigned
    };

    JarSignatureReport {
        size,
        signing_state,
        signers,
        warnings,
    }
}

/// Reads the regular file at `path` within [`JarOptions::max_size`] and verifies its JAR signatures.
///
/// # Errors
///
/// Returns any underlying I/O error if `path` cannot be opened or is not a regular file.
pub fn verify_jar_file(path: &Path, options: &JarOptions) -> std::io::Result<JarSignatureReport> {
    let not_a_file = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    let file = crate::hash::open_without_blocking(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(not_a_file());
    }
    let size = meta.len();
    if size > options.max_size {
        return Ok(JarSignatureReport {
            size,
            signing_state: JarSigningState::TooLarge {
                size,
                limit: options.max_size,
            },
            signers: Vec::new(),
            warnings: Vec::new(),
        });
    }
    let mut data = Vec::new();
    file.take(options.max_size.saturating_add(1))
        .read_to_end(&mut data)?;
    Ok(verify_jar(&data, options))
}

fn signature_block_base(name: &str) -> Option<&str> {
    let rest = strip_meta_inf_prefix(name)?;
    // Must be directly inside META-INF/, not in a subdirectory.
    if rest.contains('/') {
        return None;
    }
    let (base, ext) = rest.rsplit_once('.')?;
    if base.is_empty() {
        return None;
    }
    if ext.eq_ignore_ascii_case("RSA")
        || ext.eq_ignore_ascii_case("EC")
        || ext.eq_ignore_ascii_case("DSA")
    {
        Some(base)
    } else {
        None
    }
}

fn strip_meta_inf_prefix(name: &str) -> Option<&str> {
    let (dir, rest) = name.split_once('/')?;
    dir.eq_ignore_ascii_case("META-INF").then_some(rest)
}

fn find_member_ci<'a>(
    archive: &'a Archive<'a>,
    name: &str,
) -> Option<&'a crate::package::zip::Member> {
    archive
        .members
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case(name))
}

fn read_bounded_member(
    archive: &Archive<'_>,
    member: &crate::package::zip::Member,
    limit: u64,
) -> Result<Vec<u8>, ZipError> {
    if member.size > limit {
        return Err(ZipError::TooLarge(member.name.clone()));
    }
    archive.read(member)
}

fn verify_one_signer(
    archive: &Archive<'_>,
    block_name: &str,
    sf_name: &str,
    manifest_bytes: &[u8],
    manifest_sections: &ManifestSections,
    verify_entries: bool,
) -> JarSigner {
    let mut signer = JarSigner {
        block_name: block_name.to_owned(),
        sf_name: sf_name.to_owned(),
        status: JarSignerStatus::Invalid(JarInvalidReason::InvalidSignature),
        digest_algorithm: None,
        signature_algorithm: None,
        signer_cert: None,
        certificates: Vec::new(),
        manifest_digest_ok: false,
        entries_checked: 0,
        entries_failed: Vec::new(),
        warnings: Vec::new(),
    };

    let Some(sf_member) = find_member_ci(archive, sf_name) else {
        signer.status =
            JarSignerStatus::Invalid(JarInvalidReason::MissingSignatureFile(sf_name.to_owned()));
        return signer;
    };
    let Some(block_member) = find_member_ci(archive, block_name) else {
        signer.status =
            JarSignerStatus::Invalid(JarInvalidReason::Zip(format!("missing block {block_name}")));
        return signer;
    };
    let sf_bytes = match read_bounded_member(archive, sf_member, MAX_SIG_MEMBER_SIZE) {
        Ok(b) => b,
        Err(e) => {
            signer.status = JarSignerStatus::Invalid(JarInvalidReason::Zip(e.to_string()));
            return signer;
        }
    };
    let block_bytes = match read_bounded_member(archive, block_member, MAX_SIG_MEMBER_SIZE) {
        Ok(b) => b,
        Err(e) => {
            signer.status = JarSignerStatus::Invalid(JarInvalidReason::Zip(e.to_string()));
            return signer;
        }
    };

    let parsed = match parse_detached_pkcs7(&block_bytes) {
        Ok(p) => p,
        Err(e) => {
            signer.status =
                JarSignerStatus::Invalid(JarInvalidReason::MalformedPkcs7(e.to_string()));
            return signer;
        }
    };

    signer.digest_algorithm = parsed.digest_alg.as_ref().ok().copied();
    signer.signature_algorithm = Some(parsed.sig_alg.clone());

    let mut matched_cert_key = None;
    let mut matched_count = 0usize;
    for raw_cert in &parsed.certificates {
        if let Ok(summary) = CertSummary::from_der(raw_cert) {
            if let Ok(c) = pkcs7::parse_certificate(raw_cert)
                && pkcs7::matches(&c, &parsed.sid)
            {
                matched_count += 1;
                if signer.signer_cert.is_none() {
                    signer.signer_cert = Some(summary.clone());
                    matched_cert_key = c.key;
                }
            }
            signer.certificates.push(summary);
        } else {
            signer
                .warnings
                .push("skipped unparseable X.509 certificate in PKCS#7 block".to_owned());
        }
    }

    if matched_count > 1 {
        signer.status = JarSignerStatus::Invalid(JarInvalidReason::MalformedPkcs7(
            "ambiguous signer certificate matches in PKCS#7 block".to_owned(),
        ));
        return signer;
    }
    let Some(cert_key) = matched_cert_key else {
        signer.status = JarSignerStatus::Invalid(JarInvalidReason::MissingSignerCertificate);
        return signer;
    };
    if let Some(leaf) = &signer.signer_cert
        && (!leaf.permits_eku(&eku::CODE_SIGNING.id())
            || leaf
                .key_usage
                .is_some_and(|ku| !ku.contains(KeyUsage::DIGITAL_SIGNATURE)))
    {
        signer.warnings.push(
            "signing certificate does not permit code signing or digitalSignature key usage"
                .to_owned(),
        );
        signer.status = JarSignerStatus::Invalid(JarInvalidReason::InvalidSignature);
        return signer;
    }

    // Determine message to verify: either DER SET OF signedAttrs (after verifying
    // messageDigest == H(sf_bytes)) or sf_bytes directly when signedAttrs is absent.
    let Ok(digest_alg) = parsed.digest_alg else {
        signer.status = JarSignerStatus::Invalid(JarInvalidReason::UnsupportedAlgorithm(
            "unsupported digest algorithm".to_owned(),
        ));
        return signer;
    };
    let Some(hash_alg) = digest_alg.hash_algorithm() else {
        signer.status = JarSignerStatus::Invalid(JarInvalidReason::UnsupportedAlgorithm(format!(
            "unsupported digest algorithm {digest_alg:?}"
        )));
        return signer;
    };

    let signed_payload: &[u8] = if let Some(ref signed_attrs) = parsed.signed_attrs {
        let Some(expected_md) = parsed.message_digest else {
            signer.status = JarSignerStatus::Invalid(JarInvalidReason::MalformedPkcs7(
                "signed attributes missing messageDigest".to_owned(),
            ));
            return signer;
        };
        let actual_md = hash_bytes(&sf_bytes, AlgorithmSet::from(hash_alg));
        let Some(actual_digest) = actual_md.get(hash_alg) else {
            signer.status = JarSignerStatus::Invalid(JarInvalidReason::InvalidSignature);
            return signer;
        };
        if actual_digest.as_bytes() != expected_md {
            signer.status = JarSignerStatus::DigestMismatch;
            return signer;
        }
        signed_attrs
    } else {
        &sf_bytes
    };

    let Some(scheme) = to_crypto_scheme(&parsed.sig_alg) else {
        signer.status = JarSignerStatus::Invalid(JarInvalidReason::UnsupportedAlgorithm(format!(
            "unsupported signature algorithm {:?}",
            parsed.sig_alg
        )));
        return signer;
    };

    match crypto::verify(
        scheme,
        cert_key.to_public_key(),
        signed_payload,
        parsed.signature,
    ) {
        Verified::Valid => {}
        Verified::Invalid => {
            signer.status = JarSignerStatus::Invalid(JarInvalidReason::InvalidSignature);
            return signer;
        }
        Verified::Unsupported(u) => {
            signer.status =
                JarSignerStatus::Invalid(JarInvalidReason::UnsupportedAlgorithm(format!("{u:?}")));
            return signer;
        }
    }

    // Verify .SF manifest digest header against META-INF/MANIFEST.MF.
    let Some(sf_sections) = parse_manifest_sections(&sf_bytes) else {
        signer
            .warnings
            .push("signature file (.SF) contains invalid UTF-8 or duplicate entries".to_owned());
        signer.status = JarSignerStatus::DigestMismatch;
        return signer;
    };
    let manifest_ok = verify_sf_against_manifest(&sf_sections, manifest_bytes, manifest_sections);
    signer.manifest_digest_ok = manifest_ok;
    if !manifest_ok {
        signer.status = JarSignerStatus::DigestMismatch;
        return signer;
    }

    if verify_entries {
        let (checked, failed) = verify_manifest_entries(archive, manifest_sections);
        signer.entries_checked = checked;
        signer.entries_failed = failed;
        if !signer.entries_failed.is_empty() {
            signer.status = JarSignerStatus::DigestMismatch;
            return signer;
        }
    }

    signer.status = JarSignerStatus::Valid;
    signer
}

fn to_crypto_scheme(alg: &SignatureAlgorithm) -> Option<Scheme> {
    match alg {
        SignatureAlgorithm::RsaPkcs1(d) => Some(Scheme::RsaPkcs1(*d)),
        SignatureAlgorithm::RsaPss { digest, .. } => Some(Scheme::RsaPss(*digest)),
        SignatureAlgorithm::Ecdsa(d) => Some(Scheme::Ecdsa(*d)),
        _ => None,
    }
}

struct DetachedSignedData<'a> {
    certificates: Vec<&'a [u8]>,
    sid: SignerIdentifier,
    digest_alg: DigestId,
    sig_alg: SignatureAlgorithm,
    signed_attrs: Option<Vec<u8>>,
    message_digest: Option<&'a [u8]>,
    signature: &'a [u8],
}

fn parse_detached_pkcs7(der: &[u8]) -> Result<DetachedSignedData<'_>, SignatureError> {
    let mut outer = Reader::new(der, 0);
    let content_info = outer.read(tag::SEQUENCE)?;
    outer.finish()?;
    let mut ci = content_info.reader();
    let outer_type = read_oid(&mut ci)?;
    if outer_type != oid::SIGNED_DATA {
        return Err(SignatureError::NotSignedData(ObjectId::from_der(
            outer_type,
        )));
    }
    let explicit = ci.read(tag::context_cons(0))?;
    ci.finish()?;
    let sd = explicit.inner(tag::SEQUENCE)?;

    let mut r = sd.reader();
    read_small_uint(&mut r)?; // version
    let _digest_algorithms = r.read(tag::SET)?;

    // encapContentInfo: SEQUENCE { contentType OID (id-data) } — detached JAR
    // signatures must not carry embedded eContent.
    let mut encap = r.read(tag::SEQUENCE)?.reader();
    let content_type = read_oid(&mut encap)?;
    if content_type != oid::DATA {
        return Err(SignatureError::ContentTypeMismatch(ObjectId::from_der(
            content_type,
        )));
    }
    encap.finish()?;

    // Optional certificates [0] IMPLICIT
    let mut certificates = Vec::new();
    if let Some(set) = r.read_optional(tag::context_cons(0))? {
        let mut certs = set.reader();
        while !certs.is_empty() {
            let choice = certs.read_any()?;
            asn1::validate(&choice)?;
            if choice.tag == tag::SEQUENCE && certificates.len() < pkcs7::MAX_CERTIFICATES {
                certificates.push(choice.raw);
            }
        }
    }
    // Optional CRLs [1] IMPLICIT
    if let Some(crls) = r.read_optional(tag::context_cons(1))? {
        let mut c = crls.reader();
        while !c.is_empty() {
            asn1::validate(&c.read(tag::SEQUENCE)?)?;
        }
    }

    let signer_infos = r.read(tag::SET)?;
    r.finish()?;

    let mut infos = signer_infos.reader();
    let first = infos.read_any()?;
    if !infos.is_empty() {
        return Err(SignatureError::SignerCount(2));
    }

    let mut si = first.expect(tag::SEQUENCE)?.reader();
    let _si_version = read_small_uint(&mut si)?;
    let sid = pkcs7::parse_sid(&mut si)?;
    let digest_alg = pkcs7::parse_digest_alg(&si.read(tag::SEQUENCE)?)?;
    let attrs_opt = si.read_optional(tag::context_cons(0))?;
    let sig_alg_id = si.read(tag::SEQUENCE)?;
    let signature = si.read(tag::OCTET_STRING)?.content;
    let _unsigned = si.read_optional(tag::context_cons(1))?;
    si.finish()?;

    let sig_alg = pkcs7::parse_signature_alg(&sig_alg_id, &digest_alg)?;

    let (signed_attrs, message_digest) = if let Some(attrs) = attrs_opt {
        let mut bytes = attrs.raw.to_vec();
        if let Some(b0) = bytes.first_mut() {
            *b0 = tag::SET;
        }
        let md = extract_message_digest_from_attrs(&attrs)?;
        (Some(bytes), md)
    } else {
        (None, None)
    };

    Ok(DetachedSignedData {
        certificates,
        sid,
        digest_alg,
        sig_alg,
        signed_attrs,
        message_digest,
        signature,
    })
}

fn extract_message_digest_from_attrs<'a>(
    attrs: &Tlv<'a>,
) -> Result<Option<&'a [u8]>, SignatureError> {
    let mut r = attrs.reader();
    let mut md = None;
    let mut saw_content_type = false;
    while !r.is_empty() {
        let (attr_type, values) = pkcs7::read_attribute(&mut r)?;
        if attr_type == oid::MESSAGE_DIGEST {
            if md.is_some() {
                return Err(SignatureError::DuplicateAttribute(ObjectId::from_der(
                    attr_type,
                )));
            }
            let v = pkcs7::single_value(attr_type, &values)?.expect(tag::OCTET_STRING)?;
            md = Some(v.content);
        } else if attr_type == oid::CONTENT_TYPE {
            if saw_content_type {
                return Err(SignatureError::DuplicateAttribute(ObjectId::from_der(
                    attr_type,
                )));
            }
            let v = pkcs7::single_value(attr_type, &values)?.expect(tag::OID)?;
            if v.content != oid::DATA {
                return Err(SignatureError::ContentTypeMismatch(ObjectId::from_der(
                    v.content,
                )));
            }
            saw_content_type = true;
        }
    }
    if !saw_content_type {
        return Err(SignatureError::MissingAttribute(ObjectId::from_der(
            oid::CONTENT_TYPE,
        )));
    }
    Ok(md)
}

struct ManifestSections {
    main_headers: BTreeMap<String, String>,
    main_raw: Vec<u8>,
    entries: Vec<(String, BTreeMap<String, String>, Vec<u8>)>,
}

fn parse_manifest_sections(bytes: &[u8]) -> Option<ManifestSections> {
    let mut main_headers = BTreeMap::new();
    let mut main_raw = Vec::new();
    let mut entries = Vec::new();
    let mut seen_names = BTreeSet::new();

    // Split into raw sections separated by blank lines while preserving raw bytes per section.
    // Headers are decoded from a separate copy, so the bytes digested never drift.
    let mut offset = 0usize;
    let mut first = true;
    while offset < bytes.len() {
        let start = offset;
        let mut end = offset;
        while end < bytes.len() {
            // Find end of current line
            let line_end = find_line_end(bytes, end);
            let line = bytes.get(end..line_end).unwrap_or_default();
            let trimmed = strip_line_ending(line);
            end = line_end;
            if trimmed.is_empty() {
                break;
            }
        }
        let section_bytes = bytes.get(start..end)?;
        let headers = parse_headers(section_bytes)?;
        if first {
            first = false;
            main_headers = headers;
            main_raw = section_bytes.to_vec();
        } else {
            // Every non-main section must identify an entry via `Name:`.
            let name = headers.get("name").cloned()?;
            if name.is_empty() || !seen_names.insert(name.clone()) {
                return None;
            }
            entries.push((name, headers, section_bytes.to_vec()));
        }
        offset = end;
        // Skip any additional consecutive blank lines.
        while offset < bytes.len() {
            let next_end = find_line_end(bytes, offset);
            let blank = bytes
                .get(offset..next_end)
                .is_none_or(|s| strip_line_ending(s).is_empty());
            if blank {
                offset = next_end;
            } else {
                break;
            }
        }
    }

    Some(ManifestSections {
        main_headers,
        main_raw,
        entries,
    })
}

fn find_line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\n' {
            return i + 1;
        }
        if b == b'\r' {
            return if bytes.get(i + 1) == Some(&b'\n') {
                i + 2
            } else {
                i + 1
            };
        }
        i += 1;
    }
    bytes.len()
}

fn strip_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Parses one raw section's headers. `None` if it is not strict UTF-8.
fn parse_headers(section: &[u8]) -> Option<BTreeMap<String, String>> {
    // Lines fold at a byte count, which may fall inside a character, so
    // unfold first and decode after.
    let mut unfolded: Vec<Vec<u8>> = Vec::new();
    let mut offset = 0usize;
    while offset < section.len() {
        let end = find_line_end(section, offset);
        let line = strip_line_ending(section.get(offset..end)?);
        offset = end;
        if line.is_empty() {
            continue;
        }
        if let Some(cont) = line.strip_prefix(b" ") {
            if let Some(last) = unfolded.last_mut() {
                last.extend_from_slice(cont);
            } else {
                // Continues nothing: ignored, but still held to strict UTF-8.
                std::str::from_utf8(cont).ok()?;
            }
        } else {
            unfolded.push(line.to_vec());
        }
    }
    let mut map = BTreeMap::new();
    for line in unfolded {
        let line = String::from_utf8(line).ok()?;
        let (k, v) = line.split_once(':')?;
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() || map.insert(key, v.trim().to_owned()).is_some() {
            return None;
        }
    }
    Some(map)
}

const ENTRY_DIGEST_HEADERS: &[(&str, HashAlgorithm)] = &[
    ("sha-256-digest", HashAlgorithm::Sha256),
    ("sha256-digest", HashAlgorithm::Sha256),
    ("sha-384-digest", HashAlgorithm::Sha384),
    ("sha-512-digest", HashAlgorithm::Sha512),
    ("sha-1-digest", HashAlgorithm::Sha1),
    ("sha1-digest", HashAlgorithm::Sha1),
];

fn verify_sf_against_manifest(
    sf: &ManifestSections,
    manifest_bytes: &[u8],
    manifest: &ManifestSections,
) -> bool {
    const DIGEST_HEADERS: &[(&str, HashAlgorithm)] = &[
        ("sha-256-digest-manifest", HashAlgorithm::Sha256),
        ("sha256-digest-manifest", HashAlgorithm::Sha256),
        ("sha-384-digest-manifest", HashAlgorithm::Sha384),
        ("sha-512-digest-manifest", HashAlgorithm::Sha512),
        ("sha-1-digest-manifest", HashAlgorithm::Sha1),
        ("sha1-digest-manifest", HashAlgorithm::Sha1),
    ];

    let mut checked_any = false;
    for &(header, alg) in DIGEST_HEADERS {
        if let Some(expected_b64) = sf.main_headers.get(header) {
            checked_any = true;
            if !digest_matches_b64(manifest_bytes, alg, expected_b64) {
                return false;
            }
        }
    }
    if checked_any {
        return true;
    }

    // Fallback when whole-manifest digest is absent: verify BOTH
    // `*-Digest-Manifest-Main-Attributes` AND every per-section entry digest in
    // `.SF` against the corresponding raw section in `MANIFEST.MF`.
    const MAIN_ATTR_HEADERS: &[(&str, HashAlgorithm)] = &[
        (
            "sha-256-digest-manifest-main-attributes",
            HashAlgorithm::Sha256,
        ),
        (
            "sha-384-digest-manifest-main-attributes",
            HashAlgorithm::Sha384,
        ),
        (
            "sha-512-digest-manifest-main-attributes",
            HashAlgorithm::Sha512,
        ),
        ("sha-1-digest-manifest-main-attributes", HashAlgorithm::Sha1),
        ("sha1-digest-manifest-main-attributes", HashAlgorithm::Sha1),
    ];
    for &(header, alg) in MAIN_ATTR_HEADERS {
        if let Some(expected_b64) = sf.main_headers.get(header) {
            checked_any = true;
            if !digest_matches_b64(&manifest.main_raw, alg, expected_b64) {
                return false;
            }
        }
    }
    if !checked_any {
        return false;
    }

    let sf_by_name: BTreeMap<&str, &BTreeMap<String, String>> = sf
        .entries
        .iter()
        .map(|(name, headers, _)| (name.as_str(), headers))
        .collect();
    for (name, _, raw_section) in &manifest.entries {
        let Some(sf_headers) = sf_by_name.get(name.as_str()) else {
            return false;
        };
        let mut section_checked = false;
        for &(hdr, alg) in ENTRY_DIGEST_HEADERS {
            if let Some(expected_b64) = sf_headers.get(hdr) {
                section_checked = true;
                if !digest_matches_b64(raw_section, alg, expected_b64) {
                    return false;
                }
            }
        }
        if !section_checked {
            return false;
        }
    }
    true
}

/// Returns `true` for JAR signing-related files directly under `META-INF/`
/// (which cannot self-digest) and zero-byte directory entries.
fn is_signing_related_or_dir(name: &str, size: u64) -> bool {
    if name.ends_with('/') {
        return size == 0;
    }
    let Some(rest) = strip_meta_inf_prefix(name) else {
        return false;
    };
    if rest.contains('/') {
        return false;
    }
    if rest.eq_ignore_ascii_case("MANIFEST.MF") {
        return true;
    }
    // `get`, as byte 4 of an untrusted name may fall inside a character.
    // Match Java's `SignatureFileVerifier.isSigningRelated`: `SIG-*` with no
    // extension or a 1..=3 ASCII alphanumeric extension (never e.g. `.class`).
    if rest
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("SIG-"))
    {
        return match rest.rsplit_once('.') {
            None => true,
            Some((_, ext)) => {
                (1..=3).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric())
            }
        };
    }
    if let Some((base, ext)) = rest.rsplit_once('.')
        && !base.is_empty()
    {
        return ext.eq_ignore_ascii_case("SF")
            || ext.eq_ignore_ascii_case("RSA")
            || ext.eq_ignore_ascii_case("EC")
            || ext.eq_ignore_ascii_case("DSA");
    }
    false
}

fn verify_manifest_entries(
    archive: &Archive<'_>,
    manifest: &ManifestSections,
) -> (usize, Vec<String>) {
    let mut checked = 0usize;
    let mut failed = Vec::new();
    let mut covered = BTreeSet::new();
    let mut total_uncompressed = 0_u64;

    for (name, headers, _) in &manifest.entries {
        let mut entry_digests = Vec::new();
        let mut alg_set = AlgorithmSet::EMPTY;
        for &(hdr, alg) in ENTRY_DIGEST_HEADERS {
            if let Some(val) = headers.get(hdr) {
                entry_digests.push((alg, val.as_str()));
                alg_set.insert(alg);
            }
        }
        if entry_digests.is_empty() {
            continue;
        }
        checked += 1;
        covered.insert(name.as_str());
        let Some(member) = archive.members.iter().find(|m| m.name == *name) else {
            failed.push(name.clone());
            continue;
        };
        let next_total = total_uncompressed.saturating_add(member.size);
        if next_total > MAX_JAR_UNCOMPRESSED_TOTAL {
            failed.push(name.clone());
            continue;
        }
        total_uncompressed = next_total;
        let mut hasher = MultiHasher::new(alg_set);
        if archive
            .stream(member, |chunk| hasher.update(chunk))
            .is_err()
        {
            failed.push(name.clone());
            continue;
        }
        let hashes = hasher.finalize();
        let all_ok = entry_digests.iter().all(|(alg, b64)| {
            let Some(expected) = super::decode_base64(b64.trim().as_bytes()) else {
                return false;
            };
            hashes
                .get(*alg)
                .is_some_and(|actual| actual.as_bytes() == expected.as_slice())
        });
        if !all_ok {
            failed.push(name.clone());
        }
    }

    // Every non-directory archive member outside signing-related META-INF files
    // MUST be covered by a verified digest in META-INF/MANIFEST.MF.
    for member in &archive.members {
        if !is_signing_related_or_dir(&member.name, member.size)
            && !covered.contains(member.name.as_str())
        {
            failed.push(member.name.clone());
        }
    }

    (checked, failed)
}

fn digest_matches_b64(data: &[u8], alg: HashAlgorithm, expected_b64: &str) -> bool {
    let Some(expected) = super::decode_base64(expected_b64.trim().as_bytes()) else {
        return false;
    };
    let hashes = hash_bytes(data, AlgorithmSet::from(alg));
    hashes
        .get(alg)
        .is_some_and(|actual| actual.as_bytes() == expected.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::zip::crc;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    fn b64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else if len <= 0xff {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x31, &body)
    }

    fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x06, oid_bytes)
    }

    fn der_int(bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x02, bytes)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = vec![0x00];
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn build_self_signed_ec_cert(key: &EcdsaKeyPair, cn: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let rng = SystemRandom::new();
        let cn_oid = der_oid(&[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(0x0c, cn.as_bytes());
        let atv = der_seq(&[&cn_oid, &cn_val]);
        let rdn = der_set(&[&atv]);
        let name = der_seq(&[&rdn]);

        let version = der_tlv(0xa0, &der_int(&[2]));
        let serial_bytes = [0x01, 0x23, 0x45];
        let serial = der_int(&serial_bytes);
        let sig_alg = der_seq(&[&der_oid(oid::ECDSA_WITH_SHA256)]);
        let not_before = der_tlv(0x17, b"260101000000Z");
        let not_after = der_tlv(0x17, b"300101000000Z");
        let validity = der_seq(&[&not_before, &not_after]);
        let spki_alg = der_seq(&[&der_oid(oid::EC_PUBLIC_KEY), &der_oid(oid::P256)]);
        let spki = der_seq(&[&spki_alg, &der_bit_string(key.public_key().as_ref())]);

        let tbs = der_seq(&[&version, &serial, &sig_alg, &name, &validity, &name, &spki]);
        let sig = key.sign(&rng, &tbs).unwrap();
        let cert = der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]);
        (cert, name, serial_bytes.to_vec())
    }

    fn build_detached_pkcs7(
        key: &EcdsaKeyPair,
        cert: &[u8],
        issuer: &[u8],
        serial: &[u8],
        sf_bytes: &[u8],
        with_signed_attrs: bool,
    ) -> Vec<u8> {
        let rng = SystemRandom::new();
        let sha256_alg = der_seq(&[&der_oid(oid::SHA256), &der_tlv(0x05, &[])]);
        let digest_algs = der_set(&[&sha256_alg]);
        let encap = der_seq(&[&der_oid(oid::DATA)]);
        let certs_ctx = der_tlv(0xa0, cert);

        let sid = der_seq(&[issuer, &der_int(serial)]);
        let sig_alg = der_seq(&[&der_oid(oid::ECDSA_WITH_SHA256)]);

        let (attrs_ctx, sig_bytes) = if with_signed_attrs {
            let ct_attr = der_seq(&[
                &der_oid(oid::CONTENT_TYPE),
                &der_set(&[&der_oid(oid::DATA)]),
            ]);
            let sf_hash = hash_bytes(sf_bytes, AlgorithmSet::SHA256)
                .get(HashAlgorithm::Sha256)
                .unwrap()
                .as_bytes()
                .to_vec();
            let md_attr = der_seq(&[
                &der_oid(oid::MESSAGE_DIGEST),
                &der_set(&[&der_tlv(0x04, &sf_hash)]),
            ]);
            let attrs_set = der_set(&[&ct_attr, &md_attr]);
            let sig = key.sign(&rng, &attrs_set).unwrap();
            let mut ctx = attrs_set;
            ctx[0] = 0xa0;
            (Some(ctx), sig.as_ref().to_vec())
        } else {
            let sig = key.sign(&rng, sf_bytes).unwrap();
            (None, sig.as_ref().to_vec())
        };

        let si_ver = der_int(&[1]);
        let sig_octet = der_tlv(0x04, &sig_bytes);
        let mut si_parts: Vec<&[u8]> = vec![&si_ver, &sid, &sha256_alg];
        if let Some(ref a) = attrs_ctx {
            si_parts.push(a);
        }
        si_parts.push(&sig_alg);
        si_parts.push(&sig_octet);
        let signer_info = der_seq(&si_parts);
        let signer_infos = der_set(&[&signer_info]);

        let sd_ver = der_int(&[1]);
        let signed_data = der_seq(&[&sd_ver, &digest_algs, &encap, &certs_ctx, &signer_infos]);
        der_seq(&[&der_oid(oid::SIGNED_DATA), &der_tlv(0xa0, &signed_data)])
    }

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = u32::try_from(out.len()).unwrap();
            let c = crc(data);
            let sz = u32::try_from(data.len()).unwrap();
            let nlen = u16::try_from(name.len()).unwrap();

            // Local file header
            out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes()); // stored
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            // Central directory header
            central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&c.to_le_bytes());
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&nlen.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = u32::try_from(out.len()).unwrap();
        let cd_size = u32::try_from(central.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&central);

        // EOCD
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    fn make_signed_jar(with_signed_attrs: bool, tamper_class: bool, tamper_sf: bool) -> Vec<u8> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let (cert, issuer, serial) = build_self_signed_ec_cert(&key, "Test JAR Signer");

        let class_bytes = b"\xCA\xFE\xBA\xBEhello-jar-bytecode";
        let class_digest = hash_bytes(class_bytes, AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .unwrap()
            .as_bytes()
            .to_vec();
        let manifest = format!(
            "Manifest-Version: 1.0\r\nCreated-By: test\r\n\r\nName: app/Main.class\r\nSHA-256-Digest: {}\r\n\r\n",
            b64_encode(&class_digest)
        );
        let manifest_digest = hash_bytes(manifest.as_bytes(), AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .unwrap()
            .as_bytes()
            .to_vec();
        let sf = format!(
            "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {}\r\n\r\n",
            b64_encode(&manifest_digest)
        );
        let pkcs7 = build_detached_pkcs7(
            &key,
            &cert,
            &issuer,
            &serial,
            sf.as_bytes(),
            with_signed_attrs,
        );

        let final_class: &[u8] = if tamper_class {
            b"\xCA\xFE\xBA\xBEtampered-bytecode!!"
        } else {
            class_bytes
        };
        let final_sf = if tamper_sf {
            format!("{sf}Extra: tampered\r\n")
        } else {
            sf
        };
        build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", final_sf.as_bytes()),
            ("META-INF/CERT.EC", &pkcs7),
            ("app/Main.class", final_class),
        ])
    }

    #[test]
    fn valid_signed_jar_with_signed_attrs_and_direct_signature() {
        for with_attrs in [true, false] {
            let jar = make_signed_jar(with_attrs, false, false);
            let report = verify_jar(&jar, &JarOptions::default());
            assert_eq!(
                report.signing_state,
                JarSigningState::Valid,
                "with_attrs={with_attrs}"
            );
            let signer = report.primary_signer().expect("primary signer");
            assert_eq!(signer.status, JarSignerStatus::Valid);
            assert!(signer.manifest_digest_ok);
            assert_eq!(signer.entries_checked, 1);
            assert!(signer.entries_failed.is_empty());
            assert_eq!(
                signer
                    .signer_cert
                    .as_ref()
                    .and_then(|c| c.subject.common_name()),
                Some("Test JAR Signer")
            );
        }
    }

    #[test]
    fn tampered_class_reports_digest_mismatch() {
        let jar = make_signed_jar(true, true, false);
        let report = verify_jar(&jar, &JarOptions::default());
        assert_eq!(report.signing_state, JarSigningState::DigestMismatch);
        assert_eq!(
            report.signers[0].entries_failed,
            vec!["app/Main.class".to_owned()]
        );
    }

    #[test]
    fn tampered_sf_fails_verification() {
        let jar_attrs = make_signed_jar(true, false, true);
        let r1 = verify_jar(&jar_attrs, &JarOptions::default());
        assert_eq!(r1.signing_state, JarSigningState::DigestMismatch);

        let jar_direct = make_signed_jar(false, false, true);
        let r2 = verify_jar(&jar_direct, &JarOptions::default());
        assert_eq!(
            r2.signing_state,
            JarSigningState::Invalid(JarInvalidReason::InvalidSignature)
        );
    }

    #[test]
    fn unsigned_jar_and_missing_sf_and_malformed_zip() {
        let unsigned = build_zip(&[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
            ("app/Main.class", b"abc"),
        ]);
        assert_eq!(
            verify_jar(&unsigned, &JarOptions::default()).signing_state,
            JarSigningState::Unsigned
        );

        let missing_sf = build_zip(&[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
            ("META-INF/CERT.RSA", b"not-der"),
        ]);
        assert_eq!(
            verify_jar(&missing_sf, &JarOptions::default()).signing_state,
            JarSigningState::Invalid(JarInvalidReason::MissingSignatureFile(
                "META-INF/CERT.SF".to_owned()
            ))
        );

        let bad = verify_jar(b"not a zip", &JarOptions::default());
        assert!(matches!(
            bad.signing_state,
            JarSigningState::Invalid(JarInvalidReason::Zip(_))
        ));
    }

    #[test]
    fn rejects_unsigned_injected_entries_duplicate_zip_members_and_main_attrs_only_sf() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let (cert, issuer, serial) = build_self_signed_ec_cert(&key, "Test JAR Signer");

        let class_bytes = b"\xCA\xFE\xBA\xBEgood-bytecode";
        let class_digest = hash_bytes(class_bytes, AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .unwrap()
            .as_bytes()
            .to_vec();
        let main_section = "Manifest-Version: 1.0\r\nCreated-By: test\r\n\r\n";
        let entry_section = format!(
            "Name: app/Main.class\r\nSHA-256-Digest: {}\r\n\r\n",
            b64_encode(&class_digest)
        );
        let manifest = format!("{main_section}{entry_section}");
        let manifest_digest = hash_bytes(manifest.as_bytes(), AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .unwrap()
            .as_bytes()
            .to_vec();
        let sf = format!(
            "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {}\r\n\r\n",
            b64_encode(&manifest_digest)
        );
        let pkcs7 = build_detached_pkcs7(&key, &cert, &issuer, &serial, sf.as_bytes(), true);

        // 1. Injected unsigned file outside META-INF must fail with DigestMismatch.
        let injected = build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", sf.as_bytes()),
            ("META-INF/CERT.EC", &pkcs7),
            ("app/Main.class", class_bytes),
            ("app/Evil.class", b"\xCA\xFE\xBA\xBEevil"),
        ]);
        let r_inj = verify_jar(&injected, &JarOptions::default());
        assert_eq!(r_inj.signing_state, JarSigningState::DigestMismatch);
        assert_eq!(
            r_inj.signers[0].entries_failed,
            vec!["app/Evil.class".to_owned()]
        );

        // 2. Duplicate ZIP entries (polyglot attack) must fail ZIP validation.
        let dup_zip = build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", sf.as_bytes()),
            ("META-INF/CERT.EC", &pkcs7),
            ("app/Main.class", class_bytes),
            ("app/Main.class", b"\xCA\xFE\xBA\xBEevil-second"),
        ]);
        let r_dup = verify_jar(&dup_zip, &JarOptions::default());
        assert!(matches!(
            r_dup.signing_state,
            JarSigningState::Invalid(JarInvalidReason::Zip(_))
        ));

        // 3. `.SF` with ONLY `*-Digest-Manifest-Main-Attributes` (no per-section digest)
        //    must be rejected; adding the matching per-section `.SF` digest passes.
        let main_digest = hash_bytes(main_section.as_bytes(), AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .unwrap()
            .as_bytes()
            .to_vec();
        let sf_main_only = format!(
            "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest-Main-Attributes: {}\r\n\r\n",
            b64_encode(&main_digest)
        );
        let pkcs7_main_only =
            build_detached_pkcs7(&key, &cert, &issuer, &serial, sf_main_only.as_bytes(), true);
        let jar_main_only = build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", sf_main_only.as_bytes()),
            ("META-INF/CERT.EC", &pkcs7_main_only),
            ("app/Main.class", class_bytes),
        ]);
        assert_eq!(
            verify_jar(&jar_main_only, &JarOptions::default()).signing_state,
            JarSigningState::DigestMismatch
        );

        let entry_sec_digest = hash_bytes(entry_section.as_bytes(), AlgorithmSet::SHA256)
            .get(HashAlgorithm::Sha256)
            .unwrap()
            .as_bytes()
            .to_vec();
        let sf_with_entry = format!(
            "{sf_main_only}Name: app/Main.class\r\nSHA-256-Digest: {}\r\n\r\n",
            b64_encode(&entry_sec_digest)
        );
        let pkcs7_with_entry = build_detached_pkcs7(
            &key,
            &cert,
            &issuer,
            &serial,
            sf_with_entry.as_bytes(),
            true,
        );
        let jar_with_entry = build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", sf_with_entry.as_bytes()),
            ("META-INF/CERT.EC", &pkcs7_with_entry),
            ("app/Main.class", class_bytes),
        ]);
        assert_eq!(
            verify_jar(&jar_with_entry, &JarOptions::default()).signing_state,
            JarSigningState::Valid
        );

        // 4. Non-UTF-8 bytes in MANIFEST.MF fail closed without offset drift.
        assert!(parse_manifest_sections(b"Manifest-Version: 1.0\r\n\xff\xfe\r\n").is_none());
    }

    fn sha256_b64(data: &[u8]) -> String {
        b64_encode(
            hash_bytes(data, AlgorithmSet::SHA256)
                .get(HashAlgorithm::Sha256)
                .unwrap()
                .as_bytes(),
        )
    }

    #[test]
    fn signing_related_names_may_hold_multibyte_characters() {
        // Byte 4 after `META-INF/` falls inside the last character.
        assert!(!is_signing_related_or_dir("META-INF/aaa\u{e9}", 0));
        assert!(!is_signing_related_or_dir("META-INF/a\u{1f600}", 0));
        assert!(!is_signing_related_or_dir("META-INF/SIG", 0));
        assert!(is_signing_related_or_dir("META-INF/sig-\u{e9}", 0));
        assert!(is_signing_related_or_dir("meta-inf/SIG-key", 0));
        assert!(is_signing_related_or_dir("META-INF/SIG-key.RSA", 16));
        assert!(!is_signing_related_or_dir("META-INF/SIG-evil.class", 16));
        assert!(is_signing_related_or_dir("app/", 0));
        assert!(!is_signing_related_or_dir("app/", 4));
    }

    #[test]
    fn rejects_pkcs7_trailing_bytes_duplicate_headers_nonempty_dirs_and_sig_class() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let (cert, issuer, serial) = build_self_signed_ec_cert(&key, "Test JAR Signer");
        let class_bytes = b"\xCA\xFE\xBA\xBEgood";
        let manifest = format!(
            "Manifest-Version: 1.0\r\n\r\nName: app/Main.class\r\nSHA-256-Digest: {}\r\n\r\n",
            sha256_b64(class_bytes)
        );
        let sf = format!(
            "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {}\r\n\r\n",
            sha256_b64(manifest.as_bytes())
        );
        let pkcs7 = build_detached_pkcs7(&key, &cert, &issuer, &serial, sf.as_bytes(), true);

        // 1. Trailing garbage after PKCS#7 ContentInfo must fail closed.
        let mut trailing_p7 = pkcs7.clone();
        trailing_p7.extend_from_slice(b"junk");
        let jar_trailing = build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", sf.as_bytes()),
            ("META-INF/CERT.EC", &trailing_p7),
            ("app/Main.class", class_bytes),
        ]);
        assert!(matches!(
            verify_jar(&jar_trailing, &JarOptions::default()).signing_state,
            JarSigningState::Invalid(JarInvalidReason::MalformedPkcs7(_))
        ));

        // 2. Non-empty trailing-slash "directory" entry must not bypass manifest coverage.
        let jar_nonempty_dir = build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", sf.as_bytes()),
            ("META-INF/CERT.EC", &pkcs7),
            ("app/Main.class", class_bytes),
            ("evil/", b"smuggled-payload"),
        ]);
        let r_dir = verify_jar(&jar_nonempty_dir, &JarOptions::default());
        assert_eq!(r_dir.signing_state, JarSigningState::DigestMismatch);
        assert_eq!(r_dir.signers[0].entries_failed, vec!["evil/".to_owned()]);

        // 3. `META-INF/SIG-*.class` must not be exempted as signing-related.
        let jar_sig_class = build_zip(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("META-INF/CERT.SF", sf.as_bytes()),
            ("META-INF/CERT.EC", &pkcs7),
            ("app/Main.class", class_bytes),
            ("META-INF/SIG-evil.class", b"\xCA\xFE\xBA\xBE"),
        ]);
        let r_sig = verify_jar(&jar_sig_class, &JarOptions::default());
        assert_eq!(r_sig.signing_state, JarSigningState::DigestMismatch);
        assert_eq!(
            r_sig.signers[0].entries_failed,
            vec!["META-INF/SIG-evil.class".to_owned()]
        );

        // 4. Duplicate header keys, missing colons, and unnamed non-main sections are rejected.
        assert!(
            parse_manifest_sections(
                b"Manifest-Version: 1.0\r\n\r\nName: a\r\nSHA-256-Digest: x\r\nSHA-256-Digest: y\r\n"
            )
            .is_none()
        );
        assert!(
            parse_manifest_sections(b"Manifest-Version: 1.0\r\ngarbage-no-colon\r\n").is_none()
        );
        assert!(
            parse_manifest_sections(b"Manifest-Version: 1.0\r\n\r\nSHA-256-Digest: orphan\r\n")
                .is_none()
        );
    }

    #[test]
    fn folded_multibyte_names_verify_against_the_raw_section_bytes() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let (cert, issuer, serial) = build_self_signed_ec_cert(&key, "Test JAR Signer");
        let class_bytes = b"\xCA\xFE\xBA\xBEfolded-name";
        let name = "app/caf\u{e9}.class";

        // The fold splits U+00E9 (c3 a9) across the continuation line.
        let section = |digest: &str| {
            let mut out = b"Name: app/caf\xc3\r\n \xa9.class\r\nSHA-256-Digest: ".to_vec();
            out.extend_from_slice(digest.as_bytes());
            out.extend_from_slice(b"\r\n\r\n");
            out
        };
        let main_section = b"Manifest-Version: 1.0\r\n\r\n";
        let entry_section = section(&sha256_b64(class_bytes));
        let manifest = [main_section.as_slice(), &entry_section].concat();
        // No whole-manifest digest, so the per-section digests are what is checked.
        let mut sf = format!(
            "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest-Main-Attributes: {}\r\n\r\n",
            sha256_b64(main_section)
        )
        .into_bytes();
        sf.extend_from_slice(&section(&sha256_b64(&entry_section)));

        let parsed = parse_manifest_sections(&manifest).expect("folded manifest");
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].0, name);
        assert_eq!(parsed.entries[0].2, entry_section);

        let pkcs7 = build_detached_pkcs7(&key, &cert, &issuer, &serial, &sf, true);
        let jar = build_zip(&[
            ("META-INF/MANIFEST.MF", &manifest),
            ("META-INF/CERT.SF", &sf),
            ("META-INF/CERT.EC", &pkcs7),
            (name, class_bytes),
        ]);
        assert_eq!(
            verify_jar(&jar, &JarOptions::default()).signing_state,
            JarSigningState::Valid
        );

        // Still strict: a character left incomplete once unfolded is refused.
        assert!(parse_manifest_sections(b"Name: caf\xc3\r\n .class\r\n").is_none());
        assert!(parse_manifest_sections(b" \xff\r\n").is_none());
    }
}
