//! Certificate extraction from PE images, cabinets, and PKCS#7 blobs (#49).

#![forbid(unsafe_code)]

use std::collections::HashSet;

use serde::Serialize;

use super::asn1::{self, Asn1Error, Reader, Tlv, oid, read_oid, tag};
use super::chain::{MAX_FILE_SIGNATURE_CHECKS, TrustConfig, build_chain_within};
use super::pkcs7;
use super::signature::SignerIdentifier;
use super::x509::{self, Budget, CertSummary};
use crate::pe::{self, DataDirectoryKind, ParseOptions};

/// Maximum signatures (outer and nested) read from one file.
pub const MAX_EXTRACTED_SIGNATURES: usize = super::MAX_SIGNATURES;
/// Maximum nested signature depth followed.
pub const MAX_EXTRACT_NESTING: usize = super::MAX_NESTING_DEPTH as usize;
/// Maximum certificates held by a [`CertificateBundle`].
pub const MAX_BUNDLE_CERTIFICATES: usize = 65_536;
/// Maximum input size read: 256 MiB.
pub const MAX_EXTRACT_INPUT: usize = 256 * 1024 * 1024;

/// File kind from which certificates were extracted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignedFileKind {
    /// PE image certificate table.
    PeImage,
    /// Cabinet (`MSCF`) signature.
    Cabinet,
    /// Bare PKCS#7 SignedData (`.p7`, `.p7b`, `.cat`, etc.).
    Pkcs7,
}

/// Which certificates to retain during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertSelection {
    /// Every certificate.
    #[default]
    All,
    /// Each signature's signer certificate.
    Leaf,
    /// Self-signed root of each signer's as-provided chain, when embedded.
    Root,
}

/// Why certificate extraction failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractError {
    /// Input exceeds [`MAX_EXTRACT_INPUT`].
    TooLarge(usize),
    /// Input is not a PE image, cabinet, or PKCS#7 SignedData.
    UnknownFormat,
    /// PE image failed to parse.
    Pe(String),
    /// Cabinet header or signature location is invalid.
    Cabinet(CabinetError),
    /// File has a known format but no signature.
    Unsigned,
    /// Outer signature is not valid DER.
    Asn1(Asn1Error),
}

crate::impl_display_error!(ExtractError => {
    Self::TooLarge(n) => "{n} bytes is larger than {MAX_EXTRACT_INPUT}";
    Self::UnknownFormat => "not a PE image, a cabinet or a PKCS#7 SignedData";
    Self::Pe(e) => "PE image: {e}";
    Self::Cabinet(e) => "cabinet: {e}";
    Self::Unsigned => "the file carries no signature";
    Self::Asn1(e) => "signature: invalid DER: {e}";
});

/// Why a cabinet signature could not be located.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CabinetError {
    /// Header is shorter than its fixed fields.
    Truncated,
    /// Header `cbCabinet` exceeds the file length.
    LengthMismatch {
        /// Declared length.
        declared: u32,
        /// Actual file length.
        actual: usize,
    },
    /// Reserved header area is too short for a signature location.
    ReserveTooShort(u16),
    /// Signature location lies outside the file or inside `cbCabinet`.
    SignatureOutOfRange {
        /// Signature offset.
        offset: u32,
        /// Signature length.
        size: u32,
    },
    /// `cbCabinet` is smaller than the fixed header.
    TooShort(u32),
    /// Reserved area names a zero-length signature.
    EmptySignature,
}

crate::impl_display_error!(CabinetError => {
    Self::Truncated => "truncated header";
    Self::LengthMismatch { declared, actual } => "header says {declared} bytes, the file has only {actual}";
    Self::ReserveTooShort(n) => "reserved header area of {n} bytes holds no signature";
    Self::SignatureOutOfRange { offset, size } => "signature at {offset} ({size} bytes) is outside the file or inside the cabinet";
    Self::TooShort(n) => "header says the cabinet is only {n} bytes";
    Self::EmptySignature => "the signature location is empty";
});

/// One certificate extracted from a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtractedCert {
    /// Signature index in read order (outer, then nested).
    pub signature: usize,
    /// Whether this is that signature's signer certificate.
    pub is_signer: bool,
    /// Whether this is the self-signed root of the as-provided chain.
    pub is_root: bool,
    /// Parsed certificate summary.
    pub cert: CertSummary,
}

/// Non-fatal issue encountered during extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExtractWarning {
    /// A certificate could not be parsed and was skipped.
    UnparseableCertificate {
        /// Signature index.
        signature: usize,
        /// Position among that signature's certificates.
        position: usize,
    },
    /// A nested or later signature is invalid DER and was skipped.
    UnreadableSignature {
        /// Index it would have had.
        signature: usize,
    },
    /// Signer certificate was not found among embedded certificates.
    SignerNotFound {
        /// Signature index.
        signature: usize,
    },
    /// An extraction limit or signature-check budget was reached.
    LimitReached,
}

/// Result of [`extract_certificates`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Extraction {
    /// Detected signed file kind.
    pub kind: SignedFileKind,
    /// Number of signatures read.
    pub signatures: usize,
    /// Deduplicated certificates matching [`CertSelection`].
    pub certificates: Vec<ExtractedCert>,
    /// Non-fatal warnings encountered.
    pub warnings: Vec<ExtractWarning>,
}

/// Extracts certificates embedded in a signed PE, cabinet, or PKCS#7 blob.
pub fn extract_certificates(
    data: &[u8],
    selection: CertSelection,
) -> Result<Extraction, ExtractError> {
    if data.len() > MAX_EXTRACT_INPUT {
        return Err(ExtractError::TooLarge(data.len()));
    }
    let mut table_warnings = Vec::new();
    let (kind, blobs) = if data.starts_with(b"MZ") {
        (
            SignedFileKind::PeImage,
            pe_blobs(data, &mut table_warnings)?,
        )
    } else if data.starts_with(b"MSCF") {
        let blob = cabinet_signature(data).map_err(ExtractError::Cabinet)?;
        (
            SignedFileKind::Cabinet,
            if blob.is_empty() {
                Vec::new()
            } else {
                vec![blob]
            },
        )
    } else if data.first() == Some(&tag::SEQUENCE) {
        (SignedFileKind::Pkcs7, vec![data])
    } else {
        return Err(ExtractError::UnknownFormat);
    };
    if blobs.is_empty() {
        return Err(ExtractError::Unsigned);
    }

    let mut walker = Walker::default();
    for w in table_warnings {
        walker.warn(w);
    }
    for (i, blob) in blobs.iter().enumerate() {
        if let Err(e) = walker.signature(blob, 0) {
            if i == 0 && walker.signatures.is_empty() {
                return Err(ExtractError::Asn1(e));
            }
            walker.warn(ExtractWarning::UnreadableSignature {
                signature: walker.signatures.len(),
            });
        }
    }

    let mut budget = Budget::new(MAX_FILE_SIGNATURE_CHECKS);
    let mut certificates = Vec::new();
    let mut cert_warnings = Vec::new();
    for (index, sig) in walker.signatures.iter().enumerate() {
        let mut parsed: Vec<Option<CertSummary>> = Vec::with_capacity(sig.certs.len());
        for (position, der) in sig.certs.iter().enumerate() {
            let mut one = Budget::new(budget.left().min(1));
            let result = x509::parse_within(der, &mut one);
            budget.absorb(&one);
            match result {
                Ok(c) => parsed.push(Some(c)),
                Err(_) => {
                    cert_warnings.push(ExtractWarning::UnparseableCertificate {
                        signature: index,
                        position,
                    });
                    parsed.push(None);
                }
            }
        }
        let signer = sig.sid.as_ref().and_then(|sid| {
            sig.certs.iter().enumerate().position(|(i, der)| {
                parsed.get(i).is_some_and(Option::is_some)
                    && pkcs7::parse_certificate(der).is_ok_and(|c| pkcs7::matches(&c, sid))
            })
        });
        if signer.is_none() {
            cert_warnings.push(ExtractWarning::SignerNotFound { signature: index });
        }
        let signer_thumbprint = signer
            .and_then(|s| parsed.get(s))
            .and_then(Option::as_ref)
            .map(|c| c.sha256_thumbprint.clone());
        let owned: Vec<Vec<u8>> = sig.certs.iter().map(|c| c.to_vec()).collect();
        let root_thumbprint = signer
            .and_then(|s| build_chain_within(&owned, s, &TrustConfig::new(), &mut budget).ok())
            .and_then(|chain| chain.root_cert().map(|r| r.sha256_thumbprint.clone()));
        let mut seen = HashSet::new();
        for cert in parsed.into_iter().flatten() {
            if !seen.insert(cert.sha256_thumbprint.clone()) {
                continue;
            }
            let is_signer = signer_thumbprint.as_deref() == Some(cert.sha256_thumbprint.as_str());
            let is_root = root_thumbprint.as_deref() == Some(cert.sha256_thumbprint.as_str());
            let keep = match selection {
                CertSelection::All => true,
                CertSelection::Leaf => is_signer,
                CertSelection::Root => is_root,
            };
            if keep {
                certificates.push(ExtractedCert {
                    signature: index,
                    is_signer,
                    is_root,
                    cert,
                });
            }
        }
    }
    if budget.exhausted {
        walker.warn(ExtractWarning::LimitReached);
    }
    let mut warnings = walker.warnings;
    warnings.extend(cert_warnings);
    Ok(Extraction {
        kind,
        signatures: walker.signatures.len(),
        certificates,
        warnings,
    })
}

fn pe_blobs<'a>(
    data: &'a [u8],
    warnings: &mut Vec<ExtractWarning>,
) -> Result<Vec<&'a [u8]>, ExtractError> {
    let info = pe::parse_with(data, &ParseOptions::metadata_only())
        .map_err(|e| ExtractError::Pe(e.to_string()))?;
    let Some(table) = info.certificate_table else {
        let declared = info
            .data_directories
            .get(DataDirectoryKind::Security.index())
            .is_some_and(|entry| entry.size != 0);
        return if declared {
            Err(ExtractError::Pe(
                "the certificate table is declared but invalid".to_owned(),
            ))
        } else {
            Ok(Vec::new())
        };
    };
    if table.size > super::MAX_CERTIFICATE_TABLE_SIZE {
        return Err(ExtractError::Pe(format!(
            "certificate table of {} bytes is too large",
            table.size
        )));
    }
    let table = usize::try_from(table.offset)
        .ok()
        .zip(usize::try_from(table.size).ok())
        .and_then(|(offset, size)| data.get(offset..offset.checked_add(size)?))
        .ok_or_else(|| ExtractError::Pe("certificate table outside the file".to_owned()))?;
    let mut blobs = Vec::new();
    let (mut pos, mut entries) = (0_usize, 0_usize);
    while pos < table.len() {
        if entries >= super::MAX_CERTIFICATE_ENTRIES {
            warnings.push(ExtractWarning::LimitReached);
            break;
        }
        entries += 1;
        let header = table.get(pos..pos.saturating_add(8));
        let length = header
            .and_then(|h| h.get(0..4))
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .and_then(|l| usize::try_from(l).ok())
            .filter(|l| *l >= 8);
        let body = length.and_then(|l| table.get(pos.saturating_add(8)..pos.checked_add(l)?));
        let (Some(header), Some(length), Some(body)) = (header, length, body) else {
            if pos == 0 {
                return Err(ExtractError::Pe(
                    "the first certificate table entry is malformed".to_owned(),
                ));
            }
            break;
        };
        let kind = header
            .get(6..8)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes);
        if kind == Some(2) {
            let mut r = Reader::new(body, 0);
            blobs.push(r.read(tag::SEQUENCE).map_or(body, |tlv| tlv.raw));
        }
        let next = pos.saturating_add(length).saturating_add(7) & !7;
        if next <= pos {
            break;
        }
        pos = next;
    }
    Ok(blobs)
}

fn cabinet_signature(data: &[u8]) -> Result<&[u8], CabinetError> {
    const FIXED: usize = 36;
    const RESERVE_PRESENT: u16 = 0x0004;
    let u16_at = |at: usize| {
        data.get(at..at + 2)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes)
    };
    let u32_at = |at: usize| {
        data.get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let (Some(declared), Some(flags)) = (u32_at(8), u16_at(30)) else {
        return Err(CabinetError::Truncated);
    };
    if data.len() < FIXED {
        return Err(CabinetError::Truncated);
    }
    if usize::try_from(declared).is_ok_and(|d| d < FIXED) {
        return Err(CabinetError::TooShort(declared));
    }
    let Some(cabinet_end) = usize::try_from(declared).ok().filter(|d| *d <= data.len()) else {
        return Err(CabinetError::LengthMismatch {
            declared,
            actual: data.len(),
        });
    };
    if flags & RESERVE_PRESENT == 0 {
        return Ok(&[]);
    }
    let Some(reserve) = u16_at(FIXED) else {
        return Err(CabinetError::Truncated);
    };
    let area = FIXED + 4;
    if reserve < 12 {
        return Err(CabinetError::ReserveTooShort(reserve));
    }
    let (Some(offset), Some(size)) = (u32_at(area + 4), u32_at(area + 8)) else {
        return Err(CabinetError::Truncated);
    };
    let range = usize::try_from(offset)
        .ok()
        .zip(usize::try_from(size).ok())
        .filter(|(o, _)| *o >= cabinet_end.max(area + usize::from(reserve)))
        .and_then(|(o, s)| data.get(o..o.checked_add(s)?));
    if size == 0 {
        return Err(CabinetError::EmptySignature);
    }
    let blob = range.ok_or(CabinetError::SignatureOutOfRange { offset, size })?;
    let mut r = Reader::new(blob, 0);
    Ok(r.read(tag::SEQUENCE).map_or(blob, |tlv| tlv.raw))
}

struct Found<'a> {
    certs: Vec<&'a [u8]>,
    sid: Option<SignerIdentifier>,
}

#[derive(Default)]
struct Walker<'a> {
    signatures: Vec<Found<'a>>,
    attempts: usize,
    warnings: Vec<ExtractWarning>,
}

impl<'a> Walker<'a> {
    fn warn(&mut self, w: ExtractWarning) {
        if !self.warnings.contains(&w) {
            self.warnings.push(w);
        }
    }

    fn signature(&mut self, der: &'a [u8], depth: usize) -> Result<(), Asn1Error> {
        if self.attempts >= MAX_EXTRACTED_SIGNATURES || depth > MAX_EXTRACT_NESTING {
            self.warn(ExtractWarning::LimitReached);
            return Ok(());
        }
        self.attempts += 1;
        let mut outer = Reader::new(der, 0);
        let content_info = outer.read(tag::SEQUENCE)?;
        let mut ci = content_info.reader();
        if read_oid(&mut ci)? != oid::SIGNED_DATA {
            return Err(content_info.error(asn1::Asn1ErrorKind::InvalidValue));
        }
        let explicit = ci.read(tag::context_cons(0))?;
        ci.finish()?;
        let mut r = explicit.inner(tag::SEQUENCE)?.reader();
        for t in [tag::INTEGER, tag::SET, tag::SEQUENCE] {
            asn1::validate(&r.read(t)?)?;
        }
        let mut certs = Vec::new();
        if let Some(set) = r.read_optional(tag::context_cons(0))? {
            let mut c = set.reader();
            while !c.is_empty() {
                let choice = c.read_any()?;
                asn1::validate(&choice)?;
                if choice.tag == tag::SEQUENCE {
                    if certs.len() < super::MAX_CERTIFICATES {
                        certs.push(choice.raw);
                    } else {
                        self.warn(ExtractWarning::LimitReached);
                    }
                }
            }
        }
        if let Some(crls) = r.read_optional(tag::context_cons(1))? {
            asn1::validate(&crls)?;
        }
        let infos = r.read(tag::SET)?;
        r.finish()?;
        let (mut sid, mut nested, mut first) = (None, Vec::new(), true);
        let mut i = infos.reader();
        while !i.is_empty() {
            let info = i.read(tag::SEQUENCE)?;
            if first {
                let truncated;
                (sid, nested, truncated) = signer_info(&info)?;
                if truncated {
                    self.warn(ExtractWarning::LimitReached);
                }
                first = false;
            } else {
                asn1::validate(&info)?;
            }
        }
        self.signatures.push(Found { certs, sid });
        for child in nested {
            let index = self.signatures.len();
            if self.signature(child, depth + 1).is_err() {
                self.warn(ExtractWarning::UnreadableSignature { signature: index });
            }
        }
        Ok(())
    }
}

type SignerParts<'a> = (Option<SignerIdentifier>, Vec<&'a [u8]>, bool);

fn signer_info<'a>(info: &Tlv<'a>) -> Result<SignerParts<'a>, Asn1Error> {
    let mut r = info.reader();
    r.read(tag::INTEGER)?;
    let sid_start = r.clone();
    let sid = pkcs7::parse_sid(&mut r).ok();
    if sid.is_none() {
        r = sid_start;
        asn1::validate(&r.read_any()?)?;
    }
    let (mut nested, mut truncated) = (Vec::new(), false);
    while !r.is_empty() {
        let field = r.read_any()?;
        if field.tag != tag::context_cons(1) {
            asn1::validate(&field)?;
            continue;
        }
        let mut attrs = field.reader();
        while !attrs.is_empty() {
            let attr = attrs.read(tag::SEQUENCE)?;
            let mut a = attr.reader();
            let id = read_oid(&mut a)?;
            let values = a.read(tag::SET)?;
            a.finish()?;
            if id == oid::NESTED_SIGNATURE {
                let mut v = values.reader();
                while !v.is_empty() {
                    let value = v.read_any()?;
                    if nested.len() < MAX_EXTRACTED_SIGNATURES {
                        nested.push(value.raw);
                    } else {
                        truncated = true;
                    }
                }
            } else {
                asn1::validate(&values)?;
            }
        }
    }
    Ok((sid, nested, truncated))
}

/// Deduplicated collection of certificates (by SHA-256 thumbprint), up to [`MAX_BUNDLE_CERTIFICATES`].
#[derive(Debug, Clone, Default)]
pub struct CertificateBundle {
    certificates: Vec<CertSummary>,
    seen: HashSet<String>,
    /// Whether certificates past [`MAX_BUNDLE_CERTIFICATES`] were dropped.
    pub truncated: bool,
}

impl CertificateBundle {
    /// Creates an empty bundle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds all certificates from `extraction`, returning how many were new.
    pub fn add(&mut self, extraction: &Extraction) -> usize {
        extraction
            .certificates
            .iter()
            .filter(|c| self.insert(&c.cert))
            .count()
    }

    /// Inserts one certificate, returning whether it was new.
    pub fn insert(&mut self, cert: &CertSummary) -> bool {
        if self.seen.contains(&cert.sha256_thumbprint) {
            return false;
        }
        if self.certificates.len() >= MAX_BUNDLE_CERTIFICATES {
            self.truncated = true;
            return false;
        }
        self.seen.insert(cert.sha256_thumbprint.clone());
        self.certificates.push(cert.clone());
        true
    }

    /// Certificates in first-seen order.
    #[must_use]
    pub fn certificates(&self) -> &[CertSummary] {
        &self.certificates
    }

    /// Concatenated PEM encoding of all certificates.
    #[must_use]
    pub fn to_pem(&self) -> String {
        self.certificates.iter().map(CertSummary::pem).collect()
    }

    /// Iterator of `("<sha256>.cer", der_bytes)` pairs.
    pub fn der_files(&self) -> impl Iterator<Item = (String, &[u8])> {
        self.certificates
            .iter()
            .map(|c| (format!("{}.cer", c.sha256_thumbprint), c.der.as_slice()))
    }
}
