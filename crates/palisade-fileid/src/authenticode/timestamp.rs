//! Authenticode timestamp parsing and verification (legacy countersignatures and RFC 3161 tokens).

#![forbid(unsafe_code)]

use serde::Serialize;

use super::asn1::{self, Asn1Error, ObjectId, Tlv, oid, read_oid, read_small_uint, tag};
use super::chain::{ChainReport, MAX_FILE_SIGNATURE_CHECKS, TrustConfig, build_chain_within};
use super::crypto::{self, Verified};
use super::eku;
use super::pkcs7::{self, CertKey, DigestId};
use super::signature::{
    DigestAlgorithm, SignatureAlgorithm, SignatureError, SignatureInfo, SignerIdentifier,
    TimestampKind, Unsupported,
};
use super::verify;
use super::x509::{self, Budget, CertSummary, CertificateError, KeyUsage};
use crate::hash::{AlgorithmSet, hash_bytes};

/// Maximum timestamps verified for one file; later ones report [`TimestampStatus::NotChecked`].
pub const MAX_FILE_TIMESTAMPS: usize = 32;
/// Maximum certificates kept from one RFC 3161 token.
pub const MAX_TOKEN_CERTIFICATES: usize = super::MAX_CERTIFICATES;
/// Maximum warnings kept for one timestamp.
pub const MAX_TIMESTAMP_WARNINGS: usize = 16;

/// Why a timestamp could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TimestampError {
    /// Invalid DER encoding.
    Asn1(Asn1Error),
    /// Shared signature-parsing component (algorithm identifier or attribute) is invalid.
    Signature(SignatureError),
    /// RFC 3161 token is not a `signedData` ContentInfo.
    NotSignedData(ObjectId),
    /// Token's content type is not `id-ct-TSTInfo`.
    NotTstInfo(ObjectId),
    /// Token has no encapsulated content.
    MissingContent,
    /// Token does not have exactly one SignerInfo.
    SignerCount(usize),
    /// Timestamp's SignerInfo has no authenticated attributes.
    MissingAuthenticatedAttributes,
    /// A required authenticated attribute is missing.
    MissingAttribute(ObjectId),
    /// An authenticated attribute appears more than once.
    DuplicateAttribute(ObjectId),
    /// A `TSTInfo` extension appears more than once.
    DuplicateExtension(ObjectId),
    /// The `contentType` attribute names the wrong type.
    ContentTypeMismatch(ObjectId),
    /// The `TSTInfo` version is not 1.
    UnsupportedVersion(u32),
    /// `genTime` is not a GeneralizedTime.
    NotGeneralizedTime,
    /// `accuracy` millis or micros is outside 1..=999.
    BadAccuracy,
    /// Message imprint length does not match its algorithm's output.
    DigestLength,
    /// `TSTInfo` has an unprocessed critical extension.
    CriticalExtension(ObjectId),
    /// The `tsa` name could not be parsed.
    TsaName(CertificateError),
    /// The signer certificate could not be parsed into a chain.
    SignerCertificate(CertificateError),
}

crate::impl_display_error!(TimestampError => {
    Self::Asn1(e) => "invalid DER: {e}";
    Self::Signature(e) => "{e}";
    Self::NotSignedData(o) => "token content type {o} is not signedData";
    Self::NotTstInfo(o) => "token content type {o} is not TSTInfo";
    Self::MissingContent => "the token has no content";
    Self::SignerCount(n) => "{n} SignerInfos; a token has exactly one";
    Self::MissingAuthenticatedAttributes => "no authenticated attributes";
    Self::MissingAttribute(o) => "missing authenticated attribute {o}";
    Self::DuplicateAttribute(o) => "authenticated attribute {o} appears twice";
    Self::DuplicateExtension(o) => "TSTInfo extension {o} appears twice";
    Self::ContentTypeMismatch(o) => "unexpected contentType attribute {o}";
    Self::UnsupportedVersion(v) => "TSTInfo version {v} is not 1";
    Self::NotGeneralizedTime => "genTime is not a GeneralizedTime";
    Self::BadAccuracy => "accuracy millis or micros out of range";
    Self::DigestLength => "the message imprint has the wrong length";
    Self::CriticalExtension(o) => "unprocessed critical TSTInfo extension {o}";
    Self::TsaName(e) => "invalid tsa name: {e}";
    Self::SignerCertificate(e) => "invalid TSA certificate: {e}";
});

asn1::impl_from_asn1!(TimestampError);

impl From<SignatureError> for TimestampError {
    fn from(e: SignatureError) -> Self {
        match e {
            SignatureError::Asn1(e) => Self::Asn1(e),
            other => Self::Signature(other),
        }
    }
}

type Result<T> = std::result::Result<T, TimestampError>;

/// Verdict on one timestamp; anything except [`TimestampStatus::Valid`] is unused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TimestampStatus {
    /// Every check passed.
    Valid,
    /// Timestamp could not be parsed.
    Malformed(TimestampError),
    /// Timestamp imprint or countersignature `messageDigest` does not match primary signature value.
    ImprintMismatch,
    /// RFC 3161 token's `messageDigest` does not match its `TSTInfo`.
    ContentDigestMismatch,
    /// No certificate matches the timestamp's signer identifier.
    SignerCertificateNotFound,
    /// Timestamp's signature does not verify with its signer certificate's key.
    SignatureInvalid,
    /// Signer certificate does not match the ESS `signingCertificate` attribute.
    SigningCertificateMismatch,
    /// A digest is MD2 or MD5.
    WeakAlgorithm(DigestAlgorithm),
    /// Timestamp could not be verified due to an unsupported algorithm or parameter.
    Unsupported(Unsupported),
    /// TSA certificate chains to no anchor in the TSA trust configuration.
    UntrustedTsa,
    /// TSA chain required relaxing an issuer's basic constraints, which is disallowed for TSAs.
    TsaBasicConstraintsRelaxed,
    /// TSA chain is not in force for the Time Stamping EKU.
    MissingTimeStampingEku,
    /// TSA certificate's key usage omits `digitalSignature`.
    TsaKeyUsage,
    /// Timestamp time (widened by accuracy) lies outside a TSA chain certificate's validity.
    TsaNotValidAtTime,
    /// A certificate in the TSA chain is revoked (set by [`super::evaluate_validity`]).
    TsaRevoked,
    /// Revocation state of a TSA chain certificate could not be obtained under fail-closed policy.
    TsaRevocationUnknown,
    /// Timestamp uses SHA-1 past the configured cutoff (set by [`super::evaluate_validity`]).
    Sha1PastCutoff,
    /// Not verified because [`MAX_FILE_TIMESTAMPS`] were already checked for this file.
    NotChecked,
}

impl TimestampStatus {
    /// Whether the status is [`TimestampStatus::Valid`].
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }
}

/// Non-fatal anomaly observed on a timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TimestampWarning {
    /// Token has no ESS `signingCertificate` attribute.
    NoSigningCertificateAttribute,
    /// Unknown authenticated attribute was ignored.
    UnknownAttribute(ObjectId),
    /// SignerInfo version does not match its signer identifier form.
    SignerVersionMismatch(u32),
    /// TSA certificate lists extended key usages beyond Time Stamping.
    TsaEkuNotSole,
    /// `tsa` field is not a directory name and is not reported.
    TsaNameNotDirectory,
    /// Token holds more than [`MAX_TOKEN_CERTIFICATES`] certificates; extras ignored.
    TooManyCertificates,
    /// Non-X.509 `CertificateChoices` entry was skipped.
    NonX509Certificate,
    /// Timestamp imprint or signer digest uses SHA-1.
    Sha1Digest,
    /// More than [`MAX_TIMESTAMP_WARNINGS`] warnings; extras dropped.
    WarningsTruncated,
}

/// One verified timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimestampInfo {
    /// Position in [`SignatureInfo::timestamp_tokens`].
    pub index: usize,
    /// Legacy countersignature or RFC 3161 token.
    pub kind: TimestampKind,
    /// Stated UTC time in Unix seconds (`signingTime` or `genTime` truncated); `None` if unparsed.
    pub time: Option<i64>,
    /// Stated accuracy rounded up to whole seconds (plus 1 if `genTime` had a fraction).
    pub accuracy_secs: u64,
    /// Digest algorithm over the primary signature value.
    pub digest_alg: Option<DigestAlgorithm>,
    /// Digest algorithm used by the timestamp's SignerInfo.
    pub signer_digest_alg: Option<DigestAlgorithm>,
    /// RFC 3161 TSA policy OID.
    pub policy: Option<ObjectId>,
    /// RFC 3161 serial number as lowercase hex.
    pub serial_number: Option<String>,
    /// Canonical DN of the RFC 3161 `tsa` directoryName, if present (informational).
    pub tsa_name: Option<String>,
    /// TSA (signer) certificate, if found and parsed.
    pub tsa_cert: Option<CertSummary>,
    /// TSA certificate chains built against the TSA trust configuration.
    pub tsa_chain: Option<ChainReport>,
    /// Verification verdict.
    pub status: TimestampStatus,
    /// Whether [`Self::status`] is [`TimestampStatus::Valid`].
    pub valid: bool,
    /// Non-fatal warnings.
    pub warnings: Vec<TimestampWarning>,
}

impl TimestampInfo {
    /// Earliest time the timestamp allows (`time - accuracy_secs`).
    #[must_use]
    pub fn earliest(&self) -> Option<i64> {
        self.time
            .map(|t| t.saturating_sub(accuracy_i64(self.accuracy_secs)))
    }

    /// Latest time the timestamp allows (`time + accuracy_secs`).
    #[must_use]
    pub fn latest(&self) -> Option<i64> {
        self.time
            .map(|t| t.saturating_add(accuracy_i64(self.accuracy_secs)))
    }

    /// Whether the imprint or signer digest is SHA-1.
    #[must_use]
    pub fn uses_sha1(&self) -> bool {
        self.digest_alg == Some(DigestAlgorithm::Sha1)
            || self.signer_digest_alg == Some(DigestAlgorithm::Sha1)
    }

    pub(crate) fn set_status(&mut self, status: TimestampStatus) {
        self.valid = status.is_valid();
        self.status = status;
    }
}

fn accuracy_i64(secs: u64) -> i64 {
    i64::try_from(secs).unwrap_or(i64::MAX)
}

#[derive(Debug, Default)]
struct Warnings(Vec<TimestampWarning>);

impl Warnings {
    fn push(&mut self, warning: TimestampWarning) {
        asn1::push_capped(
            &mut self.0,
            warning,
            MAX_TIMESTAMP_WARNINGS,
            TimestampWarning::WarningsTruncated,
        );
    }
}

#[derive(Debug)]
pub(crate) struct TimestampBudget {
    tokens_left: usize,
    pub(crate) checks: Budget,
}

impl TimestampBudget {
    pub(crate) const fn for_file() -> Self {
        Self {
            tokens_left: MAX_FILE_TIMESTAMPS,
            checks: Budget::new(MAX_FILE_SIGNATURE_CHECKS),
        }
    }

    fn take_token(&mut self) -> bool {
        if self.tokens_left == 0 {
            false
        } else {
            self.tokens_left -= 1;
            true
        }
    }
}

/// Parses and verifies every timestamp of `sig` against TSA trust configuration `tsa`.
#[must_use]
pub fn verify_timestamps(sig: &SignatureInfo, tsa: &TrustConfig) -> Vec<TimestampInfo> {
    verify_timestamps_within(sig, tsa, &mut TimestampBudget::for_file())
}

pub(crate) fn verify_timestamps_within(
    sig: &SignatureInfo,
    tsa: &TrustConfig,
    budget: &mut TimestampBudget,
) -> Vec<TimestampInfo> {
    sig.timestamp_tokens
        .iter()
        .enumerate()
        .map(|(index, token)| {
            let mut info = blank(index, token.kind);
            if budget.take_token() {
                verify_one(
                    &mut info,
                    &token.der,
                    &sig.signature_value,
                    &sig.certs_in_blob,
                    tsa,
                    &mut budget.checks,
                );
            } else {
                info.set_status(TimestampStatus::NotChecked);
            }
            info
        })
        .collect()
}

fn blank(index: usize, kind: TimestampKind) -> TimestampInfo {
    TimestampInfo {
        index,
        kind,
        time: None,
        accuracy_secs: 0,
        digest_alg: None,
        signer_digest_alg: None,
        policy: None,
        serial_number: None,
        tsa_name: None,
        tsa_cert: None,
        tsa_chain: None,
        status: TimestampStatus::NotChecked,
        valid: false,
        warnings: Vec::new(),
    }
}

struct TsSigner<'a> {
    sid: SignerIdentifier,
    digest_alg: DigestId,
    signed_attrs: Vec<u8>,
    content_type: Option<&'a [u8]>,
    message_digest: Option<&'a [u8]>,
    signing_time: Option<i64>,
    signing_certs: Vec<EssCertId<'a>>,
    sig_alg: SignatureAlgorithm,
    signature: &'a [u8],
}

struct EssCertId<'a> {
    alg: DigestId,
    hash: &'a [u8],
}

struct Token<'a> {
    tst: TstInfo<'a>,
    tst_der: &'a [u8],
    certificates: Vec<&'a [u8]>,
    signer: TsSigner<'a>,
}

struct TstInfo<'a> {
    policy: &'a [u8],
    imprint_alg: DigestId,
    imprint: &'a [u8],
    serial: &'a [u8],
    time: i64,
    accuracy_secs: u64,
    tsa_name: Option<String>,
}

fn verify_one(
    info: &mut TimestampInfo,
    der: &[u8],
    signature_value: &[u8],
    outer_certs: &[Vec<u8>],
    tsa: &TrustConfig,
    checks: &mut Budget,
) {
    let mut warnings = Warnings::default();
    let status = match info.kind {
        TimestampKind::Rfc3161 => verify_rfc3161(
            info,
            der,
            signature_value,
            outer_certs,
            tsa,
            checks,
            &mut warnings,
        ),
        TimestampKind::CounterSignature => verify_legacy(
            info,
            der,
            signature_value,
            outer_certs,
            tsa,
            checks,
            &mut warnings,
        ),
    };
    if info.uses_sha1() {
        warnings.push(TimestampWarning::Sha1Digest);
    }
    info.warnings = warnings.0;
    info.set_status(status);
}

fn missing_attr(id: &[u8]) -> TimestampStatus {
    TimestampStatus::Malformed(TimestampError::MissingAttribute(ObjectId::from_der(id)))
}

fn verify_rfc3161(
    info: &mut TimestampInfo,
    der: &[u8],
    signature_value: &[u8],
    outer_certs: &[Vec<u8>],
    tsa: &TrustConfig,
    checks: &mut Budget,
    warnings: &mut Warnings,
) -> TimestampStatus {
    let token = match parse_token(der, warnings) {
        Ok(token) => token,
        Err(e) => return TimestampStatus::Malformed(e),
    };
    info.time = Some(token.tst.time);
    info.accuracy_secs = token.tst.accuracy_secs;
    info.digest_alg = token.tst.imprint_alg.as_ref().ok().copied();
    info.signer_digest_alg = token.signer.digest_alg.as_ref().ok().copied();
    info.policy = Some(ObjectId::from_der(token.tst.policy));
    info.serial_number = Some(x509::hex(token.tst.serial));
    info.tsa_name.clone_from(&token.tst.tsa_name);

    if let Err(status) = check_digest(&token.tst.imprint_alg, token.tst.imprint, signature_value) {
        return status;
    }
    match token.signer.content_type {
        Some(oid::TST_INFO) => {}
        Some(other) => {
            return TimestampStatus::Malformed(TimestampError::ContentTypeMismatch(
                ObjectId::from_der(other),
            ));
        }
        None => return missing_attr(oid::CONTENT_TYPE),
    }
    let Some(message_digest) = token.signer.message_digest else {
        return missing_attr(oid::MESSAGE_DIGEST);
    };
    if let Err(status) = check_digest(&token.signer.digest_alg, message_digest, token.tst_der) {
        return match status {
            TimestampStatus::ImprintMismatch => TimestampStatus::ContentDigestMismatch,
            other => other,
        };
    }
    if token.signer.signing_certs.is_empty() {
        warnings.push(TimestampWarning::NoSigningCertificateAttribute);
    }
    let certs: Vec<Vec<u8>> = token
        .certificates
        .iter()
        .map(|c| c.to_vec())
        .chain(outer_certs.iter().cloned())
        .collect();
    verify_signer_and_tsa(info, &token.signer, &certs, tsa, checks, warnings)
}

fn verify_legacy(
    info: &mut TimestampInfo,
    der: &[u8],
    signature_value: &[u8],
    outer_certs: &[Vec<u8>],
    tsa: &TrustConfig,
    checks: &mut Budget,
    warnings: &mut Warnings,
) -> TimestampStatus {
    let signer = match asn1::single(der, 0, tag::SEQUENCE)
        .map_err(TimestampError::from)
        .and_then(|info| parse_ts_signer(&info, warnings))
    {
        Ok(signer) => signer,
        Err(e) => return TimestampStatus::Malformed(e),
    };
    info.digest_alg = signer.digest_alg.as_ref().ok().copied();
    info.signer_digest_alg = info.digest_alg;
    info.time = signer.signing_time;
    if let Some(ct) = signer.content_type.filter(|ct| *ct != oid::DATA) {
        return TimestampStatus::Malformed(TimestampError::ContentTypeMismatch(
            ObjectId::from_der(ct),
        ));
    }
    let Some(message_digest) = signer.message_digest else {
        return missing_attr(oid::MESSAGE_DIGEST);
    };
    if signer.signing_time.is_none() {
        return missing_attr(oid::SIGNING_TIME);
    }
    if let Err(status) = check_digest(&signer.digest_alg, message_digest, signature_value) {
        return status;
    }
    verify_signer_and_tsa(info, &signer, outer_certs, tsa, checks, warnings)
}

fn check_digest(
    alg: &DigestId,
    digest: &[u8],
    data: &[u8],
) -> std::result::Result<(), TimestampStatus> {
    let alg = match alg {
        Ok(alg) => *alg,
        Err(oid) => {
            return Err(TimestampStatus::Unsupported(Unsupported::UnknownDigest(
                oid.clone(),
            )));
        }
    };
    if alg.is_broken() {
        return Err(TimestampStatus::WeakAlgorithm(alg));
    }
    let Some(hash_alg) = alg.hash_algorithm() else {
        return Err(TimestampStatus::WeakAlgorithm(alg));
    };
    let computed = hash_bytes(data, AlgorithmSet::from(hash_alg));
    if computed
        .get(hash_alg)
        .is_some_and(|d| d.as_bytes() == digest)
    {
        Ok(())
    } else {
        Err(TimestampStatus::ImprintMismatch)
    }
}

fn verify_signer_and_tsa(
    info: &mut TimestampInfo,
    signer: &TsSigner<'_>,
    certs: &[Vec<u8>],
    tsa: &TrustConfig,
    checks: &mut Budget,
    warnings: &mut Warnings,
) -> TimestampStatus {
    let signer_alg = match &signer.digest_alg {
        Ok(alg) if alg.is_broken() => return TimestampStatus::WeakAlgorithm(*alg),
        Ok(alg) => *alg,
        Err(oid) => return TimestampStatus::Unsupported(Unsupported::UnknownDigest(oid.clone())),
    };
    let Some((cert_index, cert)) = certs.iter().enumerate().find_map(|(i, der)| {
        pkcs7::parse_certificate(der)
            .ok()
            .filter(|c| pkcs7::matches(c, &signer.sid))
            .map(|c| (i, c))
    }) else {
        return TimestampStatus::SignerCertificateNotFound;
    };
    let scheme = match verify::scheme(&signer.sig_alg, signer_alg) {
        Ok(scheme) => scheme,
        Err(why) => return TimestampStatus::Unsupported(why),
    };
    let Some(key) = cert.key.map(CertKey::to_public_key) else {
        return TimestampStatus::Unsupported(Unsupported::KeyAlgorithm(cert.key_alg.clone()));
    };
    match crypto::verify(scheme, key, &signer.signed_attrs, signer.signature) {
        Verified::Valid => {}
        Verified::Invalid => return TimestampStatus::SignatureInvalid,
        Verified::Unsupported(why) => return TimestampStatus::Unsupported(why),
    }
    let cert_der = certs.get(cert_index).map(Vec::as_slice).unwrap_or_default();
    for ess in &signer.signing_certs {
        if let Err(status) = check_digest(&ess.alg, ess.hash, cert_der) {
            return match status {
                TimestampStatus::ImprintMismatch => TimestampStatus::SigningCertificateMismatch,
                other => other,
            };
        }
    }
    let chain = match build_chain_within(certs, cert_index, tsa, checks) {
        Ok(chain) => chain,
        Err(e) => return TimestampStatus::Malformed(TimestampError::SignerCertificate(e)),
    };
    info.tsa_cert = chain.leaf_cert().cloned();
    let status = judge_tsa(info, &chain, warnings);
    info.tsa_chain = Some(chain);
    status
}

fn judge_tsa(
    info: &TimestampInfo,
    chain: &ChainReport,
    warnings: &mut Warnings,
) -> TimestampStatus {
    if !chain.full_chain.anchored {
        return TimestampStatus::UntrustedTsa;
    }
    if !chain.basic_constraints_ignored.is_empty() {
        return TimestampStatus::TsaBasicConstraintsRelaxed;
    }
    if !chain.chain_has_eku(&eku::TIME_STAMPING.id()) {
        return TimestampStatus::MissingTimeStampingEku;
    }
    let leaf = chain.leaf_cert();
    if leaf
        .and_then(|c| c.extended_key_usage.as_ref())
        .is_some_and(|l| l.len() > 1)
    {
        warnings.push(TimestampWarning::TsaEkuNotSole);
    }
    if leaf
        .and_then(|c| c.key_usage)
        .is_some_and(|ku| !ku.contains(KeyUsage::DIGITAL_SIGNATURE))
    {
        return TimestampStatus::TsaKeyUsage;
    }
    let (Some(earliest), Some(latest)) = (info.earliest(), info.latest()) else {
        return TimestampStatus::TsaNotValidAtTime;
    };
    if chain
        .full_chain_certs()
        .any(|c| earliest < c.not_before || latest > c.not_after)
    {
        return TimestampStatus::TsaNotValidAtTime;
    }
    TimestampStatus::Valid
}

fn parse_token<'a>(der: &'a [u8], warnings: &mut Warnings) -> Result<Token<'a>> {
    let content_info = asn1::single(der, 0, tag::SEQUENCE)?;
    let mut ci = content_info.reader();
    let content_type = read_oid(&mut ci)?;
    if content_type != oid::SIGNED_DATA {
        return Err(TimestampError::NotSignedData(ObjectId::from_der(
            content_type,
        )));
    }
    let explicit = ci.read(tag::context_cons(0))?;
    ci.finish()?;
    let mut r = explicit.inner(tag::SEQUENCE)?.reader();
    read_small_uint(&mut r)?;
    let mut d = r.read(tag::SET)?.reader();
    while !d.is_empty() {
        let _listed = pkcs7::parse_digest_alg(&d.read(tag::SEQUENCE)?)?;
    }

    let mut e = r.read(tag::SEQUENCE)?.reader();
    let econtent_type = read_oid(&mut e)?;
    if econtent_type != oid::TST_INFO {
        return Err(TimestampError::NotTstInfo(ObjectId::from_der(
            econtent_type,
        )));
    }
    let content = e
        .read_optional(tag::context_cons(0))?
        .ok_or(TimestampError::MissingContent)?;
    e.finish()?;
    let octets = content.inner(tag::OCTET_STRING)?;
    let tst = parse_tst_info(octets.content, octets.content_offset, warnings)?;

    let mut certificates = Vec::new();
    if let Some(set) = r.read_optional(tag::context_cons(0))? {
        let mut certs = set.reader();
        while !certs.is_empty() {
            let choice = certs.read_any()?;
            asn1::validate(&choice)?;
            if choice.tag != tag::SEQUENCE {
                warnings.push(TimestampWarning::NonX509Certificate);
            } else if certificates.len() < MAX_TOKEN_CERTIFICATES {
                certificates.push(choice.raw);
            } else {
                warnings.push(TimestampWarning::TooManyCertificates);
            }
        }
    }
    if let Some(crls) = r.read_optional(tag::context_cons(1))? {
        asn1::validate(&crls)?;
    }
    let signer_infos = r.read(tag::SET)?;
    r.finish()?;
    let mut infos = signer_infos.reader();
    let (mut count, mut first) = (0_usize, None);
    while !infos.is_empty() {
        let info = infos.read_any()?;
        count = count.saturating_add(1);
        if first.is_none() {
            first = Some(info);
        }
    }
    let signer = match (count, first) {
        (1, Some(info)) => parse_ts_signer(&info, warnings)?,
        _ => return Err(TimestampError::SignerCount(count)),
    };
    Ok(Token {
        tst,
        tst_der: octets.content,
        certificates,
        signer,
    })
}

fn parse_tst_info<'a>(der: &'a [u8], base: usize, warnings: &mut Warnings) -> Result<TstInfo<'a>> {
    let seq = asn1::single(der, base, tag::SEQUENCE)?;
    let mut r = seq.reader();
    let version = read_small_uint(&mut r)?;
    if version != 1 {
        return Err(TimestampError::UnsupportedVersion(version));
    }
    let policy = read_oid(&mut r)?;
    let imprint = r.read(tag::SEQUENCE)?;
    let mut m = imprint.reader();
    let imprint_alg = pkcs7::parse_digest_alg(&m.read(tag::SEQUENCE)?)?;
    let hashed = m.read(tag::OCTET_STRING)?.content;
    m.finish()?;
    if let Ok(alg) = imprint_alg
        && hashed.len() != alg.digest_len()
    {
        return Err(TimestampError::DigestLength);
    }
    let serial = asn1::integer_bytes(&r.read(tag::INTEGER)?)?;
    let gen_time = match r.read_any()? {
        t if t.tag == tag::GENERALIZED_TIME => t,
        _ => return Err(TimestampError::NotGeneralizedTime),
    };
    let time = asn1::time(&gen_time)?;
    let fraction = u64::from(gen_time.content.contains(&b'.'));
    let accuracy_secs = match r.read_optional(tag::SEQUENCE)? {
        Some(acc) => parse_accuracy(&acc)?,
        None => 0,
    }
    .saturating_add(fraction);
    if let Some(ordering) = r.read_optional(tag::BOOLEAN)?
        && !asn1::boolean(&ordering)?
    {
        return Err(ordering.error(asn1::Asn1ErrorKind::InvalidValue).into());
    }
    if let Some(nonce) = r.read_optional(tag::INTEGER)? {
        asn1::integer_bytes(&nonce)?;
    }
    let mut tsa_name = None;
    if let Some(tsa) = r.read_optional(tag::context_cons(0))? {
        let mut t = tsa.reader();
        let name = t.read_any()?;
        t.finish()?;
        asn1::validate(&name)?;
        if name.tag == tag::context_cons(4) {
            tsa_name = Some(
                x509::parse_name(&name.inner(tag::SEQUENCE)?)
                    .map_err(TimestampError::TsaName)?
                    .canonical,
            );
        } else if name.tag & 0xc0 == 0x80
            && name.tag & 0x1f <= 8
            && name.tag != tag::context_prim(4)
        {
            warnings.push(TimestampWarning::TsaNameNotDirectory);
        } else {
            return Err(name
                .error(asn1::Asn1ErrorKind::UnexpectedTag {
                    expected: tag::context_cons(4),
                    found: name.tag,
                })
                .into());
        }
    }
    if let Some(extensions) = r.read_optional(tag::context_cons(1))? {
        let mut l = extensions.reader();
        if l.is_empty() {
            return Err(extensions.error(asn1::Asn1ErrorKind::InvalidValue).into());
        }
        let mut seen = std::collections::HashSet::new();
        while !l.is_empty() {
            let (id, critical, _) = asn1::read_extension(&mut l)?;
            if !seen.insert(id) {
                return Err(TimestampError::DuplicateExtension(ObjectId::from_der(id)));
            }
            if critical {
                return Err(TimestampError::CriticalExtension(ObjectId::from_der(id)));
            }
        }
    }
    r.finish()?;
    Ok(TstInfo {
        policy,
        imprint_alg,
        imprint: hashed,
        serial,
        time,
        accuracy_secs,
        tsa_name,
    })
}

fn parse_accuracy(accuracy: &Tlv<'_>) -> Result<u64> {
    let mut r = accuracy.reader();
    let seconds = match r.read_optional(tag::INTEGER)? {
        Some(s) => u64::from(asn1::small_uint(&s)?),
        None => 0,
    };
    let mut fraction = false;
    for field in [tag::context_prim(0), tag::context_prim(1)] {
        if let Some(part) = r.read_optional(field)? {
            if !(1..=999).contains(&asn1::small_uint(&part)?) {
                return Err(TimestampError::BadAccuracy);
            }
            fraction = true;
        }
    }
    r.finish()?;
    Ok(seconds.saturating_add(u64::from(fraction)))
}

fn set_once<T>(slot: &mut Option<T>, val: T, attr_type: &[u8]) -> Result<()> {
    if slot.replace(val).is_some() {
        Err(TimestampError::DuplicateAttribute(ObjectId::from_der(
            attr_type,
        )))
    } else {
        Ok(())
    }
}

fn parse_ts_signer<'a>(info: &Tlv<'a>, warnings: &mut Warnings) -> Result<TsSigner<'a>> {
    let mut r = info.expect(tag::SEQUENCE)?.reader();
    let version = read_small_uint(&mut r)?;
    let sid = pkcs7::parse_sid(&mut r)?;
    if version != pkcs7::sid_version(&sid) {
        warnings.push(TimestampWarning::SignerVersionMismatch(version));
    }
    let digest_alg = pkcs7::parse_digest_alg(&r.read(tag::SEQUENCE)?)?;
    let attrs = r
        .read_optional(tag::context_cons(0))?
        .ok_or(TimestampError::MissingAuthenticatedAttributes)?;
    let sig_alg_id = r.read(tag::SEQUENCE)?;
    let signature = r.read(tag::OCTET_STRING)?.content;
    if let Some(unsigned) = r.read_optional(tag::context_cons(1))? {
        asn1::validate(&unsigned)?;
    }
    r.finish()?;
    let sig_alg = pkcs7::parse_signature_alg(&sig_alg_id, &digest_alg)?;

    let mut signed_attrs = attrs.raw.to_vec();
    if let Some(first) = signed_attrs.first_mut() {
        *first = tag::SET;
    }
    let (mut content_type, mut message_digest, mut signing_time) = (None, None, None);
    let (mut ess_v1, mut ess_v2) = (None, None);
    let mut a = attrs.reader();
    while !a.is_empty() {
        let (attr_type, values) = pkcs7::read_attribute(&mut a)?;
        match attr_type {
            oid::CONTENT_TYPE => {
                set_once(
                    &mut content_type,
                    asn1::oid_bytes(&pkcs7::single_value(attr_type, &values)?)?,
                    attr_type,
                )?;
            }
            oid::MESSAGE_DIGEST => {
                let v = pkcs7::single_value(attr_type, &values)?.expect(tag::OCTET_STRING)?;
                set_once(&mut message_digest, v.content, attr_type)?;
            }
            oid::SIGNING_TIME => {
                set_once(
                    &mut signing_time,
                    asn1::time(&pkcs7::single_value(attr_type, &values)?)?,
                    attr_type,
                )?;
            }
            oid::SIGNING_CERTIFICATE | oid::SIGNING_CERTIFICATE_V2 => {
                let v2 = attr_type == oid::SIGNING_CERTIFICATE_V2;
                let parsed =
                    parse_signing_certificate(&pkcs7::single_value(attr_type, &values)?, v2)?;
                set_once(
                    if v2 { &mut ess_v2 } else { &mut ess_v1 },
                    parsed,
                    attr_type,
                )?;
            }
            other => {
                asn1::validate(&values)?;
                warnings.push(TimestampWarning::UnknownAttribute(ObjectId::from_der(
                    other,
                )));
            }
        }
    }
    Ok(TsSigner {
        sid,
        digest_alg,
        signed_attrs,
        content_type,
        message_digest,
        signing_time,
        signing_certs: ess_v1.into_iter().chain(ess_v2).collect(),
        sig_alg,
        signature,
    })
}

fn parse_signing_certificate<'a>(value: &Tlv<'a>, v2: bool) -> Result<EssCertId<'a>> {
    let mut r = value.expect(tag::SEQUENCE)?.reader();
    let certs = r.read(tag::SEQUENCE)?;
    if let Some(policies) = r.read_optional(tag::SEQUENCE)? {
        asn1::validate(&policies)?;
    }
    r.finish()?;
    let mut c = certs.reader();
    let first = c.read(tag::SEQUENCE)?;
    while !c.is_empty() {
        asn1::validate(&c.read(tag::SEQUENCE)?)?;
    }
    let mut f = first.reader();
    let alg = if v2 {
        match f.read_optional(tag::SEQUENCE)? {
            Some(id) => pkcs7::parse_digest_alg(&id)?,
            None => Ok(DigestAlgorithm::Sha256),
        }
    } else {
        Ok(DigestAlgorithm::Sha1)
    };
    let hash = f.read(tag::OCTET_STRING)?.content;
    if let Some(issuer_serial) = f.read_optional(tag::SEQUENCE)? {
        asn1::validate(&issuer_serial)?;
    }
    f.finish()?;
    Ok(EssCertId { alg, hash })
}

/// Parses one timestamp attribute value without verifying it; returns the stated time.
#[doc(hidden)]
pub fn parse_timestamp_time(kind: TimestampKind, der: &[u8]) -> Option<i64> {
    let mut warnings = Warnings::default();
    match kind {
        TimestampKind::Rfc3161 => parse_token(der, &mut warnings).ok().map(|t| t.tst.time),
        TimestampKind::CounterSignature => asn1::single(der, 0, tag::SEQUENCE)
            .ok()
            .and_then(|info| parse_ts_signer(&info, &mut warnings).ok())
            .and_then(|s| s.signing_time),
    }
}

#[cfg(test)]
mod tests {
    use super::asn1::tlv;
    use super::*;

    fn accuracy(c: &[u8]) -> Result<u64> {
        let der = tlv(tag::SEQUENCE, c);
        parse_accuracy(&asn1::single(&der, 0, tag::SEQUENCE)?)
    }

    #[test]
    fn accuracy_rounds_up_and_checks_ranges() {
        for (bytes, want) in [
            (&[][..], 0),
            (&[0x02, 0x01, 0x05], 5),
            (&[0x02, 0x01, 0x01, 0x80, 0x02, 0x01, 0xf4], 2),
            (&[0x81, 0x01, 0x64], 1),
        ] {
            assert_eq!(accuracy(bytes).unwrap(), want);
        }
        for bad in [&[0x80, 0x02, 0x03, 0xe8][..], &[0x81, 0x01, 0x00]] {
            assert_eq!(accuracy(bad).unwrap_err(), TimestampError::BadAccuracy);
        }
        assert!(accuracy(&[0x80, 0x00]).is_err());
        assert!(accuracy(&[0x80, 0x01, 0x01, 0x02, 0x01, 0x01]).is_err());
    }

    fn sha256_alg() -> Vec<u8> {
        tlv(tag::SEQUENCE, &tlv(tag::OID, oid::SHA256))
    }

    fn tst(tail: &[u8]) -> Vec<u8> {
        let imprint = tlv(
            tag::SEQUENCE,
            &[sha256_alg(), tlv(tag::OCTET_STRING, &[0; 32])].concat(),
        );
        tlv(
            tag::SEQUENCE,
            &[
                tlv(tag::INTEGER, &[1]),
                tlv(tag::OID, &[0x2a, 0x03]),
                imprint,
                tlv(tag::INTEGER, &[7]),
                tlv(tag::GENERALIZED_TIME, b"20210101000000Z"),
                tail.to_vec(),
            ]
            .concat(),
        )
    }

    fn parse_tst(tail: &[u8]) -> (Result<i64>, Vec<TimestampWarning>) {
        let der = tst(tail);
        let mut w = Warnings::default();
        (parse_tst_info(&der, 0, &mut w).map(|t| t.time), w.0)
    }

    #[test]
    fn tst_info_tsa_names_and_extensions() {
        let (r, w) = parse_tst(&[]);
        assert_eq!(r.unwrap(), 1_609_459_200);
        assert!(w.is_empty());

        let atv = tlv(
            tag::SEQUENCE,
            &[tlv(tag::OID, oid::AT_COMMON_NAME), tlv(0x0c, b"TSA")].concat(),
        );
        let dn = tlv(tag::SEQUENCE, &tlv(tag::SET, &atv));
        let der = tst(&tlv(tag::context_cons(0), &tlv(tag::context_cons(4), &dn)));
        assert_eq!(
            parse_tst_info(&der, 0, &mut Warnings::default())
                .unwrap()
                .tsa_name
                .as_deref(),
            Some("CN=TSA")
        );

        let (r, w) = parse_tst(&tlv(
            tag::context_cons(0),
            &tlv(tag::context_prim(2), b"tsa.test"),
        ));
        assert!(r.is_ok() && w == [TimestampWarning::TsaNameNotDirectory]);
        for bad in [
            tlv(tag::OCTET_STRING, b"x"),
            tlv(tag::context_prim(4), b"x"),
        ] {
            assert!(parse_tst(&tlv(tag::context_cons(0), &bad)).0.is_err());
        }

        let ext = |crit: bool| {
            let mut b = tlv(tag::OID, &[0x2a, 0x04]);
            if crit {
                b.extend(tlv(tag::BOOLEAN, &[0xff]));
            }
            b.extend(tlv(tag::OCTET_STRING, &[0x05, 0x00]));
            tlv(tag::SEQUENCE, &b)
        };
        assert!(parse_tst(&tlv(tag::context_cons(1), &ext(false))).0.is_ok());
        assert!(parse_tst(&tlv(tag::context_cons(1), &[])).0.is_err());
        assert_eq!(
            parse_tst(&tlv(
                tag::context_cons(1),
                &[ext(false), ext(false)].concat()
            ))
            .0
            .unwrap_err(),
            TimestampError::DuplicateExtension(ObjectId::from_der(&[0x2a, 0x04]))
        );
        assert!(matches!(
            parse_tst(&tlv(tag::context_cons(1), &ext(true)))
                .0
                .unwrap_err(),
            TimestampError::CriticalExtension(_)
        ));
    }

    fn ess_attr(id: &[u8], hash: &[u8]) -> Vec<u8> {
        let v = tlv(
            tag::SEQUENCE,
            &tlv(
                tag::SEQUENCE,
                &tlv(tag::SEQUENCE, &tlv(tag::OCTET_STRING, hash)),
            ),
        );
        tlv(
            tag::SEQUENCE,
            &[tlv(tag::OID, id), tlv(tag::SET, &v)].concat(),
        )
    }

    fn signer(attrs: &[Vec<u8>]) -> Result<usize> {
        let rsa = tlv(
            tag::SEQUENCE,
            &[tlv(tag::OID, oid::RSA_ENCRYPTION), vec![0x05, 0x00]].concat(),
        );
        let der = tlv(
            tag::SEQUENCE,
            &[
                tlv(tag::INTEGER, &[3]),
                tlv(tag::context_prim(0), &[1, 2, 3]),
                sha256_alg(),
                tlv(tag::context_cons(0), &attrs.concat()),
                rsa,
                tlv(tag::OCTET_STRING, &[0; 4]),
            ]
            .concat(),
        );
        let info = asn1::single(&der, 0, tag::SEQUENCE)?;
        parse_ts_signer(&info, &mut Warnings::default()).map(|s| s.signing_certs.len())
    }

    #[test]
    fn both_ess_attributes_are_kept_and_duplicates_rejected() {
        let v1 = ess_attr(oid::SIGNING_CERTIFICATE, &[1; 20]);
        let v2 = ess_attr(oid::SIGNING_CERTIFICATE_V2, &[2; 32]);
        assert_eq!(signer(std::slice::from_ref(&v1)).unwrap(), 1);
        assert_eq!(signer(&[v1.clone(), v2.clone()]).unwrap(), 2);
        assert_eq!(
            signer(&[v1.clone(), v1]).unwrap_err(),
            TimestampError::DuplicateAttribute(ObjectId::from_der(oid::SIGNING_CERTIFICATE))
        );
        assert!(signer(&[v2.clone(), v2]).is_err());
    }

    #[test]
    fn a_tsa_chain_that_needs_a_relaxed_issuer_is_never_trusted() {
        use super::super::chain::{CertificatePin, TrustConfig, build_chain};
        let fix = |n: &str| {
            std::fs::read(format!(
                "{}/tests/fixtures/chain/{n}.der",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        let certs = vec![fix("leaf-under-not-ca"), fix("inter-not-ca"), fix("root")];
        let mut config = TrustConfig::new();
        config.add_anchor("root", &fix("root")).unwrap();
        let inter = CertSummary::from_der(&certs[1]).unwrap();
        config.ignore_basic_constraints(CertificatePin::Sha256Thumbprint(inter.sha256_thumbprint));
        let chain = build_chain(&certs, 0, &config).unwrap();
        assert!(chain.full_chain.anchored && chain.basic_constraints_ignored == [1]);
        let mut info = blank(0, TimestampKind::Rfc3161);
        info.time = Some(1_900_000_000);
        assert_eq!(
            judge_tsa(&info, &chain, &mut Warnings::default()),
            TimestampStatus::TsaBasicConstraintsRelaxed
        );
    }

    #[test]
    fn earliest_and_latest_saturate() {
        let mut info = blank(0, TimestampKind::Rfc3161);
        assert_eq!((info.earliest(), info.latest()), (None, None));
        info.time = Some(100);
        info.accuracy_secs = 5;
        assert_eq!((info.earliest(), info.latest()), (Some(95), Some(105)));
        info.time = Some(i64::MAX);
        info.accuracy_secs = u64::MAX;
        assert_eq!((info.latest(), info.earliest()), (Some(i64::MAX), Some(0)));
    }

    #[test]
    fn digest_checks_fail_closed() {
        let unknown = ObjectId::from_der(&[0x2a, 0x03]);
        for (alg, digest, want) in [
            (
                Ok(DigestAlgorithm::Md5),
                &[0; 16][..],
                TimestampStatus::WeakAlgorithm(DigestAlgorithm::Md5),
            ),
            (
                Ok(DigestAlgorithm::Md2),
                &[0; 16][..],
                TimestampStatus::WeakAlgorithm(DigestAlgorithm::Md2),
            ),
            (
                Ok(DigestAlgorithm::Sha256),
                &[0; 32][..],
                TimestampStatus::ImprintMismatch,
            ),
            (
                Err(unknown.clone()),
                &[0; 32][..],
                TimestampStatus::Unsupported(Unsupported::UnknownDigest(unknown)),
            ),
        ] {
            assert_eq!(check_digest(&alg, digest, b"x"), Err(want));
        }
    }

    #[test]
    fn budget_counts_tokens() {
        let mut budget = TimestampBudget::for_file();
        for _ in 0..MAX_FILE_TIMESTAMPS {
            assert!(budget.take_token());
        }
        assert!(!budget.take_token());
    }
}
