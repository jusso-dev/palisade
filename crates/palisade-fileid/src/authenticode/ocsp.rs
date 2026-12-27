//! Strict RFC 6960 OCSP response parsing and issuer/responder verification (#50).

#![forbid(unsafe_code)]

use serde::Serialize;

use super::asn1::{self, Asn1Error, Asn1ErrorKind, ObjectId, Tlv, oid, read_oid, tag};
use super::crypto::Verified;
use super::eku;
use super::revocation::RevocationReason;
use super::signature::{DigestAlgorithm, SignatureAlgorithm};
use super::x509::{self, CertSummary, KeyUsage};
use crate::hash::{AlgorithmSet, HashAlgorithm, hash_bytes};

/// Maximum OCSP response size read by [`OcspResponse::from_der`]: 1 MiB.
pub const MAX_OCSP_SIZE: usize = 1024 * 1024;
/// Maximum `SingleResponse` entries accepted per OCSP response.
pub const MAX_OCSP_RESPONSES_PER_RESPONSE: usize = 256;
/// Maximum responder certificates accepted per OCSP response.
pub const MAX_OCSP_CERTIFICATES: usize = 8;

const OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// Why an OCSP response was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OcspError {
    /// Invalid DER encoding.
    Asn1(Asn1Error),
    /// Response exceeds [`MAX_OCSP_SIZE`].
    TooLarge(usize),
    /// `responseStatus` is not `successful` (0).
    Unsuccessful(u32),
    /// Response type is not `id-pkix-ocsp-basic`.
    UnsupportedType(ObjectId),
    /// `ResponseData` version is not v1.
    UnsupportedVersion(u32),
    /// Invalid algorithm parameters.
    AlgorithmParameters,
    /// `CertID` hash algorithm is not SHA-1 or SHA-256.
    UnsupportedCertIdHash(ObjectId),
    /// `CertID` hash length does not match its algorithm.
    CertIdHashLength,
    /// Responder name could not be parsed.
    BadName,
    /// Undefined `revocationReason` code.
    BadReason(u32),
    /// Too many `SingleResponse`s or certificates.
    TooMany,
    /// Responder certificate failed to parse.
    Certificate,
    /// Extension appears more than once.
    DuplicateExtension(ObjectId),
    /// Critical extension is not processed.
    UnhandledCriticalExtension(ObjectId),
}

crate::impl_display_error!(OcspError => {
    Self::Asn1(e) => "invalid DER: {e}";
    Self::TooLarge(n) => "OCSP response of {n} bytes is larger than {MAX_OCSP_SIZE}";
    Self::Unsuccessful(s) => "OCSP response status {s} is not successful";
    Self::UnsupportedType(o) => "OCSP response type {o} is not basic";
    Self::UnsupportedVersion(v) => "OCSP response version {v} is not v1";
    Self::AlgorithmParameters => "invalid algorithm parameters";
    Self::UnsupportedCertIdHash(o) => "CertID hash algorithm {o} is not supported";
    Self::CertIdHashLength => "a CertID hash has the wrong length";
    Self::BadName => "invalid responder name";
    Self::BadReason(r) => "undefined revocation reason {r}";
    Self::TooMany => "too many responses or certificates";
    Self::Certificate => "a responder certificate does not parse";
    Self::DuplicateExtension(o) => "extension {o} appears twice";
    Self::UnhandledCriticalExtension(o) => "unprocessed critical OCSP extension {o}";
});

asn1::impl_from_asn1!(OcspError);

/// How an OCSP response identifies its signer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponderId {
    /// `byName`: DER-encoded responder subject `Name`.
    #[serde(serialize_with = "super::x509::serialize_hex")]
    ByName(Vec<u8>),
    /// `byKey`: SHA-1 hex digest of responder `subjectPublicKey`.
    ByKey(String),
}

/// Certificate status in one `SingleResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OcspCertStatus {
    /// `good`.
    Good,
    /// `revoked`.
    Revoked {
        /// `revocationTime` in Unix seconds.
        at: i64,
        /// `revocationReason` (defaults to `Unspecified`).
        reason: RevocationReason,
    },
    /// `unknown`.
    Unknown,
}

/// One OCSP `SingleResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SingleResponse {
    /// `CertID` hash algorithm (SHA-1 or SHA-256).
    pub hash_alg: DigestAlgorithm,
    /// `issuerNameHash` in hex.
    pub issuer_name_hash: String,
    /// `issuerKeyHash` in hex.
    pub issuer_key_hash: String,
    /// `serialNumber` in lowercase hex.
    pub serial: String,
    /// Reported certificate status.
    pub status: OcspCertStatus,
    /// `thisUpdate` in Unix seconds.
    pub this_update: i64,
    /// Optional `nextUpdate` in Unix seconds.
    pub next_update: Option<i64>,
}

impl SingleResponse {
    /// Whether this `CertID` matches `cert` issued by `issuer`.
    #[must_use]
    pub fn names(&self, cert: &CertSummary, issuer: &CertSummary) -> bool {
        if cert.issuer.der != issuer.subject.der
            || x509::canonicalize_serial_str(&self.serial)
                != x509::canonicalize_serial_str(&cert.serial)
        {
            return false;
        }
        if let (Some(aki), Some(ski)) = (&cert.authority_key_id, &issuer.subject_key_id)
            && aki != ski
        {
            return false;
        }
        let Some((name, key)) = self
            .hash_alg
            .hash_algorithm()
            .and_then(|alg| cert_id_hashes(issuer, alg))
        else {
            return false;
        };
        name.eq_ignore_ascii_case(&self.issuer_name_hash)
            && key.eq_ignore_ascii_case(&self.issuer_key_hash)
    }

    /// Whether `thisUpdate <= now <= nextUpdate` (`false` when `nextUpdate` is absent).
    #[must_use]
    pub fn is_current(&self, now: i64) -> bool {
        self.this_update <= now && self.next_update.is_some_and(|next| now <= next)
    }
}

fn cert_id_hashes(issuer: &CertSummary, alg: HashAlgorithm) -> Option<(String, String)> {
    let key = subject_public_key(issuer)?;
    let set = AlgorithmSet::from(alg);
    let name = hash_bytes(&issuer.subject.der, set).get(alg)?.to_string();
    let key = hash_bytes(key, set).get(alg)?.to_string();
    Some((name, key))
}

fn subject_public_key(cert: &CertSummary) -> Option<&[u8]> {
    let c = asn1::single(&cert.der, 0, tag::SEQUENCE).ok()?;
    let tbs = c.reader().read(tag::SEQUENCE).ok()?;
    let mut t = tbs.reader();
    if t.peek_tag() == Some(tag::context_cons(0)) {
        t.read_any().ok()?;
    }
    for _ in 0..5 {
        t.read_any().ok()?;
    }
    let spki = t.read(tag::SEQUENCE).ok()?;
    let mut s = spki.reader();
    s.read(tag::SEQUENCE).ok()?;
    asn1::bit_string_octets(&s.read(tag::BIT_STRING).ok()?).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signer {
    Issuer,
    Delegated {
        responder: usize,
        valid_from: i64,
        valid_until: i64,
    },
    None,
    NotChecked,
}

impl Signer {
    pub(crate) fn valid_at(self, now: i64) -> bool {
        match self {
            Self::Issuer => true,
            Self::Delegated {
                valid_from,
                valid_until,
                ..
            } => valid_from <= now && now <= valid_until,
            Self::None | Self::NotChecked => false,
        }
    }

    pub(crate) fn vouches(self, answer: &SingleResponse, now: i64) -> bool {
        match self {
            Self::Issuer => true,
            Self::Delegated { .. } => {
                matches!(answer.status, OcspCertStatus::Revoked { .. }) || self.valid_at(now)
            }
            Self::None | Self::NotChecked => false,
        }
    }
}

fn spend(budget: &mut usize) -> bool {
    if *budget == 0 {
        false
    } else {
        *budget -= 1;
        true
    }
}

/// Parsed OCSP response; signature is checked against an issuer when queried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OcspResponse {
    /// Responder identifier.
    pub responder: ResponderId,
    /// `producedAt` in Unix seconds.
    pub produced_at: i64,
    /// `SingleResponse` entries in order.
    pub responses: Vec<SingleResponse>,
    /// Response signature algorithm.
    pub sig_alg: SignatureAlgorithm,
    /// Certificates carried in the response.
    pub certificates: Vec<CertSummary>,
    #[serde(skip)]
    tbs: Vec<u8>,
    #[serde(skip)]
    signature: Vec<u8>,
}

impl OcspResponse {
    /// Parses a DER `OCSPResponse`.
    pub fn from_der(der: &[u8]) -> Result<Self, OcspError> {
        if der.len() > MAX_OCSP_SIZE {
            return Err(OcspError::TooLarge(der.len()));
        }
        let mut o = asn1::single(der, 0, tag::SEQUENCE)?.reader();
        let status = asn1::small_uint(&o.read(tag::ENUMERATED)?)?;
        if status != 0 {
            return Err(OcspError::Unsuccessful(status));
        }
        let explicit = o.read(tag::context_cons(0))?;
        o.finish()?;
        let mut b = explicit.inner(tag::SEQUENCE)?.reader();
        let kind = read_oid(&mut b)?;
        if kind != OCSP_BASIC {
            return Err(OcspError::UnsupportedType(ObjectId::from_der(kind)));
        }
        let basic_octets = b.read(tag::OCTET_STRING)?;
        b.finish()?;
        parse_basic(&basic_octets.inner(tag::SEQUENCE)?)
    }

    pub(crate) fn signer_for(&self, issuer: &CertSummary, budget: &mut usize) -> Signer {
        if self.names_responder(issuer) {
            if !spend(budget) {
                return Signer::NotChecked;
            }
            if self.signature_valid(issuer) {
                return Signer::Issuer;
            }
        }
        self.signer_for_delegates(issuer, budget)
    }

    pub(crate) fn signer_for_delegates(&self, issuer: &CertSummary, budget: &mut usize) -> Signer {
        let mut ran_out = false;
        for (index, r) in self.certificates.iter().enumerate() {
            let eligible = self.names_responder(r)
                && r.issuer.der == issuer.subject.der
                && match (&r.authority_key_id, &issuer.subject_key_id) {
                    (Some(aki), Some(ski)) => aki == ski,
                    _ => true,
                }
                && r.has_eku(&eku::OCSP_SIGNING.id())
                && r.key_usage
                    .is_none_or(|ku| ku.contains(KeyUsage::DIGITAL_SIGNATURE))
                && r.unhandled_critical_extensions.is_empty()
                && r.not_before <= self.produced_at
                && self.produced_at <= r.not_after;
            if !eligible {
                continue;
            }
            if !spend(budget) {
                ran_out = true;
                break;
            }
            if !issued_by(r, issuer) {
                continue;
            }
            if !spend(budget) {
                ran_out = true;
                break;
            }
            if self.signature_valid(r) {
                return Signer::Delegated {
                    responder: index,
                    valid_from: r.not_before,
                    valid_until: r.not_after,
                };
            }
        }
        if ran_out {
            Signer::NotChecked
        } else {
            Signer::None
        }
    }

    /// Whether `issuer` or an authorized delegated responder signed this response.
    #[must_use]
    pub fn verified_by(&self, issuer: &CertSummary) -> bool {
        let mut budget = self.max_checks();
        !matches!(
            self.signer_for(issuer, &mut budget),
            Signer::None | Signer::NotChecked
        )
    }

    /// Maximum signature verifications checking this response can perform.
    #[must_use]
    pub fn max_checks(&self) -> usize {
        1 + 2 * self.certificates.len()
    }

    pub(crate) fn signed_by(&self, issuer: &CertSummary) -> bool {
        self.names_responder(issuer) && self.signature_valid(issuer)
    }

    pub(crate) fn names_responder(&self, cert: &CertSummary) -> bool {
        match &self.responder {
            ResponderId::ByName(name) => cert.subject.der == *name,
            ResponderId::ByKey(hash) => subject_public_key(cert)
                .and_then(|k| {
                    hash_bytes(k, AlgorithmSet::SHA1)
                        .get(HashAlgorithm::Sha1)
                        .map(ToString::to_string)
                })
                .is_some_and(|h| h.eq_ignore_ascii_case(hash)),
        }
    }

    fn signature_valid(&self, signer: &CertSummary) -> bool {
        x509::verify_tbs(&self.tbs, &self.signature, &self.sig_alg, signer) == Verified::Valid
    }

    /// Verified `SingleResponse`s for `cert` under `issuer` that count at `now`.
    #[must_use]
    pub fn answers_for<'a>(
        &'a self,
        cert: &'a CertSummary,
        issuer: &'a CertSummary,
        now: i64,
    ) -> Vec<&'a SingleResponse> {
        let answers: Vec<&SingleResponse> = self.responses_for(cert, issuer).collect();
        if answers.is_empty() {
            return Vec::new();
        }
        let mut budget = self.max_checks();
        let signer = self.signer_for(issuer, &mut budget);
        answers
            .into_iter()
            .filter(|a| signer.vouches(a, now))
            .collect()
    }

    /// Matching `SingleResponse`s for `cert` under `issuer`, without checking signatures.
    pub fn responses_for<'a>(
        &'a self,
        cert: &'a CertSummary,
        issuer: &'a CertSummary,
    ) -> impl Iterator<Item = &'a SingleResponse> + 'a {
        self.responses.iter().filter(move |r| r.names(cert, issuer))
    }
}

fn issued_by(child: &CertSummary, issuer: &CertSummary) -> bool {
    x509::verify_cert(child, issuer) == Verified::Valid
}

fn parse_basic(basic: &Tlv<'_>) -> Result<OcspResponse, OcspError> {
    let mut r = basic.reader();
    let tbs = r.read(tag::SEQUENCE)?;
    let sig_alg = x509::signature_algorithm(&r.read(tag::SEQUENCE)?)
        .map_err(|_| OcspError::AlgorithmParameters)?;
    let signature = asn1::bit_string_octets(&r.read(tag::BIT_STRING)?)?;
    let mut certificates = Vec::new();
    if let Some(explicit) = r.read_optional(tag::context_cons(0))? {
        let mut l = explicit.inner(tag::SEQUENCE)?.reader();
        while !l.is_empty() {
            let cert = l.read(tag::SEQUENCE)?;
            if certificates.len() >= MAX_OCSP_CERTIFICATES {
                return Err(OcspError::TooMany);
            }
            certificates.push(CertSummary::from_der(cert.raw).map_err(|_| OcspError::Certificate)?);
        }
    }
    r.finish()?;

    let mut t = tbs.reader();
    if let Some(version) = t.read_optional(tag::context_cons(0))? {
        let n = asn1::small_uint(&version.inner(tag::INTEGER)?)?;
        if n == 0 {
            return Err(version.error(Asn1ErrorKind::InvalidValue).into());
        }
        return Err(OcspError::UnsupportedVersion(n.saturating_add(1)));
    }
    let responder = match t.peek_tag() {
        Some(t1) if t1 == tag::context_cons(1) => {
            let name = t.read_any()?.inner(tag::SEQUENCE)?;
            x509::parse_name(&name).map_err(|_| OcspError::BadName)?;
            ResponderId::ByName(name.raw.to_vec())
        }
        Some(t2) if t2 == tag::context_cons(2) => {
            let hash = t.read_any()?.inner(tag::OCTET_STRING)?;
            if hash.content.len() != 20 {
                return Err(hash.error(Asn1ErrorKind::InvalidValue).into());
            }
            ResponderId::ByKey(x509::hex(hash.content))
        }
        _ => {
            return Err(asn1::err(
                Asn1ErrorKind::Missing {
                    expected: tag::context_cons(1),
                },
                t.offset(),
            )
            .into());
        }
    };
    let produced_at = generalized_time(&t.read(tag::GENERALIZED_TIME)?)?;
    let mut responses = Vec::new();
    let mut l = t.read(tag::SEQUENCE)?.reader();
    while !l.is_empty() {
        if responses.len() >= MAX_OCSP_RESPONSES_PER_RESPONSE {
            return Err(OcspError::TooMany);
        }
        responses.push(parse_single(&l.read(tag::SEQUENCE)?)?);
    }
    if let Some(explicit) = t.read_optional(tag::context_cons(1))? {
        check_extensions(&explicit.inner(tag::SEQUENCE)?)?;
    }
    t.finish()?;
    Ok(OcspResponse {
        responder,
        produced_at,
        responses,
        sig_alg,
        certificates,
        tbs: tbs.raw.to_vec(),
        signature: signature.to_vec(),
    })
}

fn parse_single(single: &Tlv<'_>) -> Result<SingleResponse, OcspError> {
    let mut s = single.reader();
    let mut c = s.read(tag::SEQUENCE)?.reader();
    let mut a = c.read(tag::SEQUENCE)?.reader();
    let alg_oid = read_oid(&mut a)?;
    if !a.is_empty() {
        let p = a.read_any()?;
        if p.tag != tag::NULL || !p.content.is_empty() {
            return Err(OcspError::AlgorithmParameters);
        }
    }
    a.finish()?;
    let hash_alg = match alg_oid {
        oid::SHA1 => DigestAlgorithm::Sha1,
        oid::SHA256 => DigestAlgorithm::Sha256,
        other => return Err(OcspError::UnsupportedCertIdHash(ObjectId::from_der(other))),
    };
    let name_hash = c.read(tag::OCTET_STRING)?.content;
    let key_hash = c.read(tag::OCTET_STRING)?.content;
    let serial = asn1::integer_bytes(&c.read(tag::INTEGER)?)?;
    c.finish()?;
    let len = hash_alg.digest_len();
    if name_hash.len() != len || key_hash.len() != len {
        return Err(OcspError::CertIdHashLength);
    }

    let status_tlv = s.read_any()?;
    let status = match status_tlv.tag {
        t if t == tag::context_prim(0) && status_tlv.content.is_empty() => OcspCertStatus::Good,
        t if t == tag::context_cons(1) => {
            let mut ri = status_tlv.reader();
            let at = generalized_time(&ri.read(tag::GENERALIZED_TIME)?)?;
            let reason = match ri.read_optional(tag::context_cons(0))? {
                Some(explicit) => {
                    let n = asn1::small_uint(&explicit.inner(tag::ENUMERATED)?)?;
                    RevocationReason::from_code(n).ok_or(OcspError::BadReason(n))?
                }
                None => RevocationReason::Unspecified,
            };
            ri.finish()?;
            OcspCertStatus::Revoked { at, reason }
        }
        t if t == tag::context_prim(2) && status_tlv.content.is_empty() => OcspCertStatus::Unknown,
        _ => return Err(status_tlv.error(Asn1ErrorKind::InvalidValue).into()),
    };
    let this_update = generalized_time(&s.read(tag::GENERALIZED_TIME)?)?;
    let next_update = match s.read_optional(tag::context_cons(0))? {
        Some(explicit) => Some(generalized_time(&explicit.inner(tag::GENERALIZED_TIME)?)?),
        None => None,
    };
    if let Some(explicit) = s.read_optional(tag::context_cons(1))? {
        check_extensions(&explicit.inner(tag::SEQUENCE)?)?;
    }
    s.finish()?;
    Ok(SingleResponse {
        hash_alg,
        issuer_name_hash: x509::hex(name_hash),
        issuer_key_hash: x509::hex(key_hash),
        serial: x509::canonical_serial_hex(serial),
        status,
        this_update,
        next_update,
    })
}

fn generalized_time(tlv: &Tlv<'_>) -> Result<i64, OcspError> {
    Ok(asn1::time(&(*tlv).expect(tag::GENERALIZED_TIME)?)?)
}

fn check_extensions(list: &Tlv<'_>) -> Result<(), OcspError> {
    let mut l = list.reader();
    if l.is_empty() {
        return Err(list.error(Asn1ErrorKind::InvalidValue).into());
    }
    let mut seen = std::collections::HashSet::new();
    while !l.is_empty() {
        let (id, critical, _) = asn1::read_extension(&mut l)?;
        if !seen.insert(id) {
            return Err(OcspError::DuplicateExtension(ObjectId::from_der(id)));
        }
        if critical {
            return Err(OcspError::UnhandledCriticalExtension(ObjectId::from_der(
                id,
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_response_serial_comparison_canonicalizes_leading_zeros() {
        let root =
            CertSummary::from_der(include_bytes!("../../tests/fixtures/ocsp/root.der")).unwrap();
        let mut leaf =
            CertSummary::from_der(include_bytes!("../../tests/fixtures/ocsp/leaf.der")).unwrap();
        let mut resp =
            OcspResponse::from_der(include_bytes!("../../tests/fixtures/ocsp/good-by-root.der"))
                .unwrap();
        assert_eq!(resp.responses[0].serial, "1001");
        leaf.serial = "0080ab".to_owned();
        resp.responses[0].serial = "80AB".to_owned();
        assert!(resp.responses[0].names(&leaf, &root));
        leaf.serial = "80ab".to_owned();
        resp.responses[0].serial = "000080ab".to_owned();
        assert!(resp.responses[0].names(&leaf, &root));
    }
}
