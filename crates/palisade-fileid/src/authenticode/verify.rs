//! PE certificate table walking and Authenticode signature verification (#48).

#![forbid(unsafe_code)]

use super::crypto::{self, Scheme, Verified};
use super::hash::{AuthenticodeError, AuthenticodeHashes, HashRanges, image_digests};
use super::pkcs7::{self, CertKey, Certificate, SignedData, Signer, Subject, Warnings};
use super::signature::{
    BadSignature, CertificateEntry, CertificateTableError, DigestAlgorithm, InvalidReason,
    KeyAlgorithm, OsCiIssue, ReportWarning, SignatureAlgorithm, SignatureCheck, SignatureInfo,
    SignatureKind, SignatureReport, SignatureStatus, SignatureWarning, SignerAttributes,
    SignerIdentifier, SigningState, Unsupported, VerifyOptions,
};
use super::trust::best_by_digest;
use crate::hash::{AlgorithmSet, hash_bytes};
use crate::pe::{self, DataDirectoryKind, ParseOptions, PeError, PeInfo};

/// Maximum `WIN_CERTIFICATE` entries read from one table.
pub const MAX_CERTIFICATE_ENTRIES: usize = 16;
/// Maximum certificate table size read: 16 MiB.
pub const MAX_CERTIFICATE_TABLE_SIZE: u64 = 16 * 1024 * 1024;
/// Maximum nested signature depth below an embedded signature.
pub const MAX_NESTING_DEPTH: u8 = 8;
/// Maximum total signatures (embedded and nested) read from one file.
pub const MAX_SIGNATURES: usize = 32;

const REVISIONS: [u16; 2] = [0x0100, 0x0200];
const PKCS_SIGNED_DATA: u16 = 0x0002;
const ENTRY_HEADER: usize = 8;
const ENTRY_ALIGNMENT: usize = 8;

/// Parses PE headers from `data` and verifies its embedded and nested signatures.
pub fn verify_pe(data: &[u8], options: &VerifyOptions) -> Result<SignatureReport, PeError> {
    let info = pe::parse_with(data, &ParseOptions::metadata_only())?;
    let image =
        image_digests(data, &info, AlgorithmSet::ALL).unwrap_or_else(|_| AuthenticodeHashes {
            digests: Vec::new(),
            hashed_bytes: 0,
            status: HashRanges::from_pe(&info).status().clone(),
            page_hashes: None,
            policy_header: None,
        });
    Ok(verify_certificate_table(data, &info, &image, options))
}

/// Computes Authenticode digests for `data` and verifies its signatures.
pub fn verify_signatures(
    data: &[u8],
    info: &PeInfo,
    options: &VerifyOptions,
) -> Result<SignatureReport, AuthenticodeError> {
    let image = image_digests(data, info, AlgorithmSet::ALL)?;
    Ok(verify_certificate_table(data, info, &image, options))
}

/// Verifies signatures in `data`'s certificate table against precomputed `image` digests.
#[must_use]
pub fn verify_certificate_table(
    data: &[u8],
    info: &PeInfo,
    image: &AuthenticodeHashes,
    options: &VerifyOptions,
) -> SignatureReport {
    let mut report = SignatureReport {
        entries: Vec::new(),
        signatures: Vec::new(),
        primary: None,
        signing_state: SigningState::Unsigned,
        tolerate_digest_mismatch: options.tolerate_digest_mismatch,
        image_status: image.status.clone(),
        warnings: Vec::new(),
    };
    if !image.status.is_conformant() {
        report.warnings.push(ReportWarning::NonConformantImage);
    }
    let table_error = match read_table(data, info) {
        Ok(Some((table, offset))) => walk_table(table, offset, image, options, &mut report),
        Ok(None) => None,
        Err(e) => Some(e),
    };
    finalize_report(&mut report, table_error);
    report
}

fn finalize_report(report: &mut SignatureReport, table_error: Option<CertificateTableError>) {
    let total = report.signatures.len();
    for sig in &mut report.signatures {
        sig.total = total;
    }
    report.primary = select_primary(&report.signatures);
    report.signing_state = match (report.primary, table_error, report.signatures.first()) {
        (Some(_), _, _) => SigningState::Valid,
        (None, _, Some(first)) => {
            SigningState::Invalid(InvalidReason::Signature(first.status.clone()))
        }
        (None, Some(e), None) => SigningState::Invalid(InvalidReason::CertificateTable(e)),
        (None, None, None) => SigningState::Unsigned,
    };
}

fn read_table<'a>(
    data: &'a [u8],
    info: &PeInfo,
) -> Result<Option<(&'a [u8], u64)>, CertificateTableError> {
    let Some(table) = info.certificate_table else {
        let declared = info
            .data_directories
            .get(DataDirectoryKind::Security.index())
            .is_some_and(|entry| entry.size != 0);
        return if declared {
            Err(CertificateTableError::Rejected(
                info.certificate_table_issue.clone(),
            ))
        } else {
            Ok(None)
        };
    };
    if table.size > MAX_CERTIFICATE_TABLE_SIZE {
        return Err(CertificateTableError::TooLarge(table.size));
    }
    let bytes = usize::try_from(table.offset)
        .ok()
        .zip(usize::try_from(table.size).ok())
        .and_then(|(offset, size)| data.get(offset..offset.checked_add(size)?))
        .ok_or(CertificateTableError::Rejected(None))?;
    Ok(Some((bytes, table.offset)))
}

fn file_offset(table_offset: u64, pos: usize) -> u64 {
    table_offset.saturating_add(u64::try_from(pos).unwrap_or(u64::MAX))
}

fn walk_table(
    table: &[u8],
    table_offset: u64,
    image: &AuthenticodeHashes,
    options: &VerifyOptions,
    report: &mut SignatureReport,
) -> Option<CertificateTableError> {
    let (mut pos, mut malformed) = (0_usize, None);
    while pos < table.len() {
        let rest = table.get(pos..).unwrap_or_default();
        if rest.len() < ENTRY_HEADER {
            if pos == 0 {
                malformed = Some(CertificateTableError::Malformed {
                    offset: file_offset(table_offset, pos),
                });
            } else if rest.iter().any(|b| *b != 0) {
                report.warnings.push(ReportWarning::UnexpectedTableData {
                    offset: file_offset(table_offset, pos),
                });
            }
            break;
        }
        if report.entries.len() >= MAX_CERTIFICATE_ENTRIES {
            report.warnings.push(ReportWarning::TooManyEntries);
            break;
        }
        let word = |at: usize| {
            rest.get(at..at + 4)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes)
        };
        let half = |at: usize| {
            rest.get(at..at + 2)
                .and_then(|b| b.try_into().ok())
                .map(u16::from_le_bytes)
        };
        let (Some(length), Some(revision), Some(certificate_type)) = (word(0), half(4), half(6))
        else {
            break;
        };
        let offset = file_offset(table_offset, pos);
        let body = usize::try_from(length)
            .ok()
            .filter(|len| *len >= ENTRY_HEADER)
            .and_then(|len| rest.get(ENTRY_HEADER..len));
        let Some(body) = body else {
            report
                .warnings
                .push(ReportWarning::BadEntryLength { offset, length });
            if report.signatures.is_empty() {
                malformed = Some(CertificateTableError::Malformed { offset });
            }
            break;
        };
        let entry_index = report.entries.len();
        report.entries.push(CertificateEntry {
            offset,
            length,
            revision,
            certificate_type,
            signature: None,
        });
        if REVISIONS.contains(&revision) && certificate_type == PKCS_SIGNED_DATA {
            if report.signatures.len() < MAX_SIGNATURES {
                let index = report.signatures.len();
                if let Some(entry) = report.entries.get_mut(entry_index) {
                    entry.signature = Some(index);
                }
                let expected = Expected::Digests(image);
                let mut walker = Walker {
                    image: &expected,
                    options,
                    report,
                    entry: entry_index,
                    subject: Subject::PeImage,
                };
                walker.signature(
                    body,
                    pos.saturating_add(ENTRY_HEADER),
                    SignatureKind::Embedded,
                    None,
                    0,
                );
            } else if !report.warnings.contains(&ReportWarning::TooManySignatures) {
                report.warnings.push(ReportWarning::TooManySignatures);
            }
        } else {
            report
                .warnings
                .push(ReportWarning::UnknownEntry { entry: entry_index });
        }

        let end = pos.saturating_add(ENTRY_HEADER).saturating_add(body.len());
        let next = end
            .checked_add(ENTRY_ALIGNMENT - 1)
            .map_or(table.len(), |v| v & !(ENTRY_ALIGNMENT - 1))
            .min(table.len());
        if table
            .get(end..next)
            .is_some_and(|pad| pad.iter().any(|b| *b != 0))
        {
            report.warnings.push(ReportWarning::UnexpectedTableData {
                offset: file_offset(table_offset, end),
            });
        }
        pos = next;
    }
    malformed
}

pub(crate) enum Expected<'r> {
    Digests(&'r AuthenticodeHashes),
    Blob(&'r dyn Fn(DigestAlgorithm) -> Option<Vec<u8>>),
}

impl Expected<'_> {
    fn matches(&self, alg: DigestAlgorithm, signed: &[u8]) -> Option<bool> {
        match self {
            Self::Digests(d) => alg
                .hash_algorithm()
                .and_then(|h| d.get(h))
                .map(|d| d.as_bytes() == signed),
            Self::Blob(f) => f(alg).map(|b| b == signed),
        }
    }

    fn conformant(&self) -> bool {
        match self {
            Self::Digests(d) => d.status.is_conformant(),
            Self::Blob(_) => true,
        }
    }
}

struct Walker<'r> {
    image: &'r Expected<'r>,
    options: &'r VerifyOptions,
    report: &'r mut SignatureReport,
    entry: usize,
    subject: Subject,
}

impl Walker<'_> {
    fn signature(
        &mut self,
        der: &[u8],
        base: usize,
        kind: SignatureKind,
        parent: Option<usize>,
        depth: u8,
    ) {
        let index = self.report.signatures.len();
        let (mut info, nested) = match pkcs7::parse_content_info_for(der, base, self.subject) {
            Ok((signed, trailing)) => {
                let mut info = check(&signed, self.image, self.options);
                let all_zero = trailing.iter().all(|b| *b == 0);
                if !trailing.is_empty() && (trailing.len() >= ENTRY_ALIGNMENT || !all_zero) {
                    let mut warnings = Warnings(std::mem::take(&mut info.warnings));
                    warnings.push(SignatureWarning::TrailingData {
                        len: trailing.len(),
                        all_zero,
                    });
                    info.warnings = warnings.0;
                }
                (info, signed.signer.nested)
            }
            Err(e) => (blank(SignatureStatus::Malformed(e)), Vec::new()),
        };
        info.index = index;
        info.kind = kind;
        info.entry = self.entry;
        info.parent = parent;
        info.depth = depth;
        if info.untrusted_signer_attrs {
            self.report
                .warnings
                .push(ReportWarning::DigestMismatchTolerated { signature: index });
        }
        self.report.signatures.push(info);

        for (child, offset) in nested {
            let warning = if depth >= MAX_NESTING_DEPTH {
                Some(SignatureWarning::NestingTooDeep)
            } else if self.report.signatures.len() >= MAX_SIGNATURES {
                if !self
                    .report
                    .warnings
                    .contains(&ReportWarning::TooManySignatures)
                {
                    self.report.warnings.push(ReportWarning::TooManySignatures);
                }
                Some(SignatureWarning::LimitReached)
            } else {
                None
            };
            match warning {
                Some(w) => {
                    if let Some(me) = self.report.signatures.get_mut(index) {
                        let mut warnings = Warnings(std::mem::take(&mut me.warnings));
                        warnings.push(w);
                        me.warnings = warnings.0;
                    }
                }
                None => {
                    self.signature(child, offset, SignatureKind::Nested, Some(index), depth + 1)
                }
            }
        }
    }
}

pub(crate) fn verify_detached(
    der: &[u8],
    content: &Expected<'_>,
    subject: Subject,
    kind: SignatureKind,
) -> SignatureReport {
    let options = VerifyOptions::default();
    let image_status = match content {
        Expected::Digests(d) => d.status.clone(),
        Expected::Blob(_) => super::AuthenticodeStatus::Conformant,
    };
    let mut report = SignatureReport {
        entries: Vec::new(),
        signatures: Vec::new(),
        primary: None,
        signing_state: SigningState::Unsigned,
        tolerate_digest_mismatch: false,
        image_status,
        warnings: Vec::new(),
    };
    let mut walker = Walker {
        image: content,
        options: &options,
        report: &mut report,
        entry: 0,
        subject,
    };
    walker.signature(der, 0, kind, None, 0);
    finalize_report(&mut report, None);
    report
}

pub(crate) fn blank(status: SignatureStatus) -> SignatureInfo {
    SignatureInfo {
        index: 0,
        total: 0,
        kind: SignatureKind::Embedded,
        entry: 0,
        parent: None,
        depth: 0,
        digest_alg: None,
        signed_image_digest: None,
        signer_digest_alg: None,
        sig_alg: None,
        key_alg: None,
        key_bits: None,
        digest_match: None,
        signature_valid: SignatureCheck::NotChecked,
        status,
        signer: None,
        untrusted_signer_attrs: false,
        signer_id: None,
        certs_in_blob: Vec::new(),
        pe_image_flags: None,
        page_hashes: None,
        timestamp_tokens: Vec::new(),
        signature_value: Vec::new(),
        os_ci_issues: vec![OsCiIssue::SignerUnknown],
        warnings: Vec::new(),
    }
}

pub(crate) fn check(
    sd: &SignedData<'_>,
    image: &Expected<'_>,
    options: &VerifyOptions,
) -> SignatureInfo {
    let mut warnings = Warnings(sd.warnings.0.clone());
    let (signer, indirect) = (&sd.signer, &sd.indirect);
    let signer_cert = find_signer_cert(&sd.certificates, &signer.sid, &mut warnings);

    let image_alg = indirect.digest_alg.as_ref().ok().copied();
    let signer_alg = signer.digest_alg.as_ref().ok().copied();
    if !sd.signer_digest_listed {
        warnings.push(SignatureWarning::SignerDigestNotListed);
    }
    if image_alg == Some(DigestAlgorithm::Sha1) || signer_alg == Some(DigestAlgorithm::Sha1) {
        warnings.push(SignatureWarning::Sha1Digest);
    }
    if image_alg.is_some() && signer_alg.is_some() && image_alg != signer_alg {
        warnings.push(SignatureWarning::DigestAlgorithmsDiffer);
    }

    let signature_valid = check_signature(
        signer,
        indirect.content,
        signer_cert.as_ref().map(|(_, c)| c),
    );
    let digest_match = indirect
        .digest_alg
        .as_ref()
        .ok()
        .and_then(|&alg| image.matches(alg, indirect.digest));
    let weak = [image_alg, signer_alg]
        .into_iter()
        .flatten()
        .find(|a| a.is_broken());
    let status = if let Some(alg) = weak {
        SignatureStatus::WeakAlgorithm(alg)
    } else {
        match (&signature_valid, digest_match) {
            (SignatureCheck::Invalid(why), _) => SignatureStatus::BadSignature(*why),
            (SignatureCheck::Unsupported(why), _) => SignatureStatus::Unsupported(why.clone()),
            (SignatureCheck::NotChecked, _) => {
                SignatureStatus::BadSignature(BadSignature::SignatureInvalid)
            }
            (SignatureCheck::Valid, Some(true)) if !image.conformant() => {
                SignatureStatus::NonConformantImage
            }
            (SignatureCheck::Valid, Some(true)) => SignatureStatus::Valid,
            (SignatureCheck::Valid, Some(false)) => SignatureStatus::DigestMismatch,
            (SignatureCheck::Valid, None) => {
                SignatureStatus::Unsupported(match &indirect.digest_alg {
                    Ok(alg) => Unsupported::ImageDigestUnavailable(*alg),
                    Err(oid) => Unsupported::UnknownDigest(oid.clone()),
                })
            }
        }
    };

    let (key_alg, key_bits) = signer_cert.as_ref().map_or((None, None), |(_, cert)| {
        (Some(cert.key_alg.clone()), cert.key_bits)
    });
    let os_ci_issues = os_ci_issues(key_alg.as_ref(), key_bits, weak);
    if let (Some(KeyAlgorithm::Rsa), Some(bits)) = (&key_alg, key_bits)
        && bits < 2048
    {
        warnings.push(SignatureWarning::SmallRsaKey(bits));
    }

    let tolerated = options.tolerate_digest_mismatch && status == SignatureStatus::DigestMismatch;
    let signer_attrs = match (&status, &signer_cert) {
        (SignatureStatus::Valid, Some((i, _))) => Some(*i),
        (SignatureStatus::DigestMismatch, Some((i, _))) if tolerated => Some(*i),
        _ => None,
    }
    .map(|signer_cert| SignerAttributes {
        program_name: signer.opus.program_name.clone(),
        more_info_url: signer.opus.more_info_url.clone(),
        statement_type: signer.statement_type,
        signing_time: signer.signing_time,
        signer_cert,
        signed_metadata: signer.signed_metadata.clone(),
    });

    SignatureInfo {
        digest_alg: image_alg,
        signed_image_digest: Some(indirect.digest.to_vec()),
        signer_digest_alg: signer_alg,
        sig_alg: Some(signer.sig_alg.clone()),
        key_alg,
        key_bits,
        digest_match,
        signature_valid,
        status,
        untrusted_signer_attrs: tolerated && signer_attrs.is_some(),
        signer: signer_attrs,
        signer_id: Some(signer.sid.clone()),
        certs_in_blob: sd.certificates.iter().map(|c| c.to_vec()).collect(),
        pe_image_flags: indirect.pe_image_flags,
        page_hashes: indirect.page_hashes.clone(),
        timestamp_tokens: signer.timestamps.clone(),
        signature_value: signer.signature.to_vec(),
        os_ci_issues,
        warnings: warnings.0,
        ..blank(SignatureStatus::Valid)
    }
}

pub(crate) fn find_signer_cert<'a>(
    certificates: &[&'a [u8]],
    sid: &SignerIdentifier,
    warnings: &mut Warnings,
) -> Option<(usize, Certificate<'a>)> {
    let mut signer_cert: Option<(usize, Certificate<'a>)> = None;
    for (i, der) in certificates.iter().enumerate() {
        match pkcs7::parse_certificate(der) {
            Ok(cert) if pkcs7::matches(&cert, sid) => {
                if signer_cert.is_some() {
                    warnings.push(SignatureWarning::AmbiguousSignerCertificate);
                } else {
                    signer_cert = Some((i, cert));
                }
            }
            Ok(_) => {}
            Err(_) => warnings.push(SignatureWarning::UnparseableCertificate(i)),
        }
    }
    signer_cert
}

pub(crate) fn check_signature(
    signer: &Signer<'_>,
    content: &[u8],
    cert: Option<&Certificate<'_>>,
) -> SignatureCheck {
    let signer_alg = match &signer.digest_alg {
        Ok(alg) => *alg,
        Err(oid) => return SignatureCheck::Unsupported(Unsupported::UnknownDigest(oid.clone())),
    };
    let Some(hash_alg) = signer_alg.hash_algorithm() else {
        return SignatureCheck::Unsupported(Unsupported::WeakAlgorithm(signer_alg));
    };
    let content_digest = hash_bytes(content, AlgorithmSet::from(hash_alg));
    if !content_digest
        .get(hash_alg)
        .is_some_and(|d| d.as_bytes() == signer.message_digest)
    {
        return SignatureCheck::Invalid(BadSignature::MessageDigestMismatch);
    }
    let Some(cert) = cert else {
        return SignatureCheck::Invalid(BadSignature::SignerCertificateNotFound);
    };
    let scheme = match scheme(&signer.sig_alg, signer_alg) {
        Ok(scheme) => scheme,
        Err(why) => return SignatureCheck::Unsupported(why),
    };
    let Some(key) = cert.key.map(CertKey::to_public_key) else {
        return SignatureCheck::Unsupported(Unsupported::KeyAlgorithm(cert.key_alg.clone()));
    };
    match crypto::verify(scheme, key, &signer.signed_attrs, signer.signature) {
        Verified::Valid => SignatureCheck::Valid,
        Verified::Invalid => SignatureCheck::Invalid(BadSignature::SignatureInvalid),
        Verified::Unsupported(why) => SignatureCheck::Unsupported(why),
    }
}

pub(crate) fn scheme(
    alg: &SignatureAlgorithm,
    signer_alg: DigestAlgorithm,
) -> Result<Scheme, Unsupported> {
    match alg {
        SignatureAlgorithm::RsaPkcs1(d) => Ok(Scheme::RsaPkcs1(*d)),
        SignatureAlgorithm::Ecdsa(d) => Ok(Scheme::Ecdsa(*d)),
        SignatureAlgorithm::RsaPss {
            digest,
            mgf1_digest,
            salt_len,
        } => {
            let salt_matches = usize::try_from(*salt_len).is_ok_and(|s| s == digest.digest_len());
            if *digest == signer_alg && mgf1_digest == digest && salt_matches {
                Ok(Scheme::RsaPss(*digest))
            } else {
                Err(Unsupported::PssParameters)
            }
        }
        other => Err(Unsupported::SignatureAlgorithm(other.clone())),
    }
}

pub(crate) fn os_ci_issues(
    key_alg: Option<&KeyAlgorithm>,
    key_bits: Option<u32>,
    weak: Option<DigestAlgorithm>,
) -> Vec<OsCiIssue> {
    let mut issues = Vec::new();
    match (key_alg, key_bits) {
        (None, _) => issues.push(OsCiIssue::SignerUnknown),
        (Some(KeyAlgorithm::Rsa), Some(bits)) if bits > 4096 => {
            issues.push(OsCiIssue::RsaKeyTooLarge(bits))
        }
        (Some(KeyAlgorithm::Rsa), _) => {}
        (Some(other), _) => issues.push(OsCiIssue::NotRsa(other.clone())),
    }
    if let Some(alg) = weak {
        issues.push(OsCiIssue::WeakDigest(alg));
    }
    issues
}

pub(crate) fn select_primary(signatures: &[SignatureInfo]) -> Option<usize> {
    best_by_digest(
        signatures
            .iter()
            .filter(|s| s.status.is_valid())
            .map(|s| (s.index, s.digest_alg, s.signer_digest_alg)),
    )
}
