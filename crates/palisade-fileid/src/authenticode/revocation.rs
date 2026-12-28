//! Offline, CRL, and OCSP revocation data and verification (#50).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use super::asn1::{self, Asn1Error, Asn1ErrorKind, ObjectId, oid, tag};
use super::crypto::Verified;
use super::ocsp::{OcspCertStatus, OcspResponse, Signer};
use super::signature::SignatureAlgorithm;
use super::x509::{self, CertSummary, DistinguishedName, KeyUsage};
use crate::hash::Digest;

/// Maximum CRL size read by [`Crl::from_der`]: 8 MiB.
pub const MAX_CRL_SIZE: usize = 8 * 1024 * 1024;
/// Maximum revoked-certificate entries accepted in one CRL.
pub const MAX_CRL_ENTRIES: usize = 100_000;
/// Maximum CRLs held by a [`RevocationSet`].
pub const MAX_CRLS: usize = 256;
/// Maximum CRL and OCSP signature checks performed per file.
pub const MAX_CRL_CHECKS: usize = 32;
/// Maximum OCSP responses held by a [`RevocationSet`].
pub const MAX_OCSP_RESPONSES: usize = 256;

/// Why a CRL was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CrlError {
    /// Invalid DER encoding.
    Asn1(Asn1Error),
    /// CRL exceeds [`MAX_CRL_SIZE`].
    TooLarge(usize),
    /// CRL has more than [`MAX_CRL_ENTRIES`] entries.
    TooManyEntries,
    /// Unsupported CRL version (must be v1 or v2).
    UnsupportedVersion(u32),
    /// Outer `signatureAlgorithm` differs from `tbsCertList.signature`.
    SignatureAlgorithmMismatch,
    /// Invalid algorithm parameters.
    AlgorithmParameters,
    /// Extensions present in a v1 CRL.
    FieldNotAllowed,
    /// Issuer name failed to parse.
    BadName,
    /// Undefined `reasonCode` value.
    BadReason(u32),
    /// Duplicate CRL or entry extension.
    DuplicateExtension(ObjectId),
    /// Unprocessed critical CRL or entry extension.
    UnhandledCriticalExtension(ObjectId),
}

crate::impl_display_error!(CrlError => {
    Self::Asn1(e) => "invalid DER: {e}";
    Self::TooLarge(n) => "CRL of {n} bytes is larger than {MAX_CRL_SIZE}";
    Self::TooManyEntries => "more than {MAX_CRL_ENTRIES} CRL entries";
    Self::UnsupportedVersion(v) => "unsupported CRL version {v}";
    Self::SignatureAlgorithmMismatch => "signatureAlgorithm differs from the tbsCertList signature field";
    Self::AlgorithmParameters => "invalid algorithm parameters";
    Self::FieldNotAllowed => "extensions in a v1 CRL";
    Self::BadName => "invalid issuer name";
    Self::BadReason(r) => "undefined revocation reason {r}";
    Self::DuplicateExtension(o) => "extension {o} appears twice";
    Self::UnhandledCriticalExtension(o) => "unprocessed critical CRL extension {o}";
});

asn1::impl_from_asn1!(CrlError);

/// Revocation reason code (RFC 5280 §5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    /// 0 (`unspecified`), or absent.
    Unspecified,
    /// 1 (`keyCompromise`).
    KeyCompromise,
    /// 2 (`cACompromise`).
    CaCompromise,
    /// 3 (`affiliationChanged`).
    AffiliationChanged,
    /// 4 (`superseded`).
    Superseded,
    /// 5 (`cessationOfOperation`).
    CessationOfOperation,
    /// 6 (`certificateHold`).
    CertificateHold,
    /// 8 (`removeFromCRL`).
    RemoveFromCrl,
    /// 9 (`privilegeWithdrawn`).
    PrivilegeWithdrawn,
    /// 10 (`aACompromise`).
    AaCompromise,
}

impl RevocationReason {
    /// Converts an RFC 5280 reason code (`7` is unused).
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::Unspecified,
            1 => Self::KeyCompromise,
            2 => Self::CaCompromise,
            3 => Self::AffiliationChanged,
            4 => Self::Superseded,
            5 => Self::CessationOfOperation,
            6 => Self::CertificateHold,
            8 => Self::RemoveFromCrl,
            9 => Self::PrivilegeWithdrawn,
            10 => Self::AaCompromise,
            _ => return None,
        })
    }

    /// Whether the reason indicates key, CA, or AA compromise.
    #[must_use]
    pub const fn is_compromise(self) -> bool {
        matches!(
            self,
            Self::KeyCompromise | Self::CaCompromise | Self::AaCompromise
        )
    }
}

/// How an offline revocation entry identifies a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateMatch {
    /// Lowercase hex SHA-256 thumbprint of the full certificate.
    Sha256Thumbprint(String),
    /// Lowercase hex TBS hash (under own digest or SHA-256).
    TbsHash(String),
    /// DER-encoded issuer `Name` and lowercase hex serial number.
    IssuerSerial {
        /// DER-encoded issuer `Name`.
        #[serde(serialize_with = "super::x509::serialize_hex")]
        issuer: Vec<u8>,
        /// Serial number in lowercase hex.
        serial: String,
    },
}

impl CertificateMatch {
    /// Whether this matcher identifies `cert` (case-insensitive hex).
    #[must_use]
    pub fn matches(&self, cert: &CertSummary) -> bool {
        match self {
            Self::Sha256Thumbprint(t) => cert.sha256_thumbprint.eq_ignore_ascii_case(t),
            Self::TbsHash(h) => tbs_matches(cert, h),
            Self::IssuerSerial { issuer, serial } => {
                cert.issuer.der == *issuer
                    && x509::canonicalize_serial_str(&cert.serial)
                        == x509::canonicalize_serial_str(serial)
            }
        }
    }
}

pub(crate) fn tbs_matches(cert: &CertSummary, hash: &str) -> bool {
    cert.tbs_hash
        .as_deref()
        .is_some_and(|own| own.eq_ignore_ascii_case(hash))
        || cert.tbs_hash_sha256.eq_ignore_ascii_case(hash)
}

/// Origin of a revocation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RevocationSource {
    /// Offline entry shipped in policy content.
    Policy,
    /// Imported OS disallowed-certificate list.
    OsDisallowedList,
    /// CRL at the given index in [`RevocationSet::crls`].
    Crl(usize),
    /// OCSP response at the given index in [`RevocationSet::ocsp_responses`].
    Ocsp(usize),
}

/// Offline or resolved certificate revocation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevokedCertificate {
    /// Certificate matcher.
    pub cert: CertificateMatch,
    /// Revocation timestamp in Unix seconds, or `None` for unconditional revocation.
    pub revoked_at: Option<i64>,
    /// Revocation reason.
    pub reason: RevocationReason,
    /// Source of the entry.
    pub source: RevocationSource,
}

/// Revocation retrieval mode the caller ran under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    /// Offline policy entries only (default).
    #[default]
    Off,
    /// Cached CRLs and OCSP responses without network fetches.
    CacheOnly,
    /// Online CRL/OCSP fetches where available.
    Online,
    /// Online fetches required for certificates advertising CRL/OCSP URLs.
    OnlineRequired,
}

/// Policy when a sought revocation answer is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationFailure {
    /// Continue with a warning (default).
    #[default]
    FailOpen,
    /// Fail with [`palisade_core::VerificationError::RevocationUnavailable`].
    FailClosed,
}

/// Caller-supplied revocation data: offline entries, file hashes, CRLs, and OCSP responses.
#[derive(Debug, Clone, Default)]
pub struct RevocationSet {
    certificates: Vec<RevokedCertificate>,
    file_hashes: Vec<Digest>,
    crls: Vec<Crl>,
    ocsp: Vec<OcspResponse>,
    /// Fetch mode the caller ran under.
    pub mode: RevocationMode,
    /// Behavior when revocation status is unknown.
    pub failure: RevocationFailure,
    /// CRL/OCSP URLs that failed to fetch.
    pub unavailable_urls: Vec<String>,
}

/// Revocation coverage status independent of matching revocation entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// Covered by current revocation data or no online answer required.
    Good,
    /// Required or attempted online answer is missing.
    Unknown,
    /// Signature-check budget ([`MAX_CRL_CHECKS`]) ran out before checking.
    NotChecked,
}

impl CertRevocation {
    /// Matching revocation entries and underlying coverage.
    #[must_use]
    pub fn parts(&self) -> (&[RevokedCertificate], Coverage) {
        match self {
            Self::Good => (&[], Coverage::Good),
            Self::Unknown => (&[], Coverage::Unknown),
            Self::NotChecked => (&[], Coverage::NotChecked),
            Self::Revoked { entries, coverage } => (entries, *coverage),
        }
    }
}

/// Revocation state of one certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertRevocation {
    /// Not revoked and adequately covered.
    Good,
    /// One or more revocation entries match this certificate.
    Revoked {
        /// All matching offline, CRL, and OCSP entries.
        entries: Vec<RevokedCertificate>,
        /// Underlying coverage if every entry were excused.
        coverage: Coverage,
    },
    /// Required or attempted revocation answer is missing.
    Unknown,
    /// Check budget ([`MAX_CRL_CHECKS`]) exhausted (always fails closed).
    NotChecked,
}

impl RevocationSet {
    /// Creates an empty revocation set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an offline certificate revocation entry.
    pub fn add_certificate(&mut self, entry: RevokedCertificate) {
        self.certificates.push(entry);
    }

    /// Adds a revoked file digest.
    pub fn add_file_hash(&mut self, digest: Digest) {
        self.file_hashes.push(digest);
    }

    /// Adds a parsed CRL, returning its index or `None` if [`MAX_CRLS`] is reached.
    pub fn add_crl(&mut self, crl: Crl) -> Option<usize> {
        if self.crls.len() >= MAX_CRLS {
            return None;
        }
        self.crls.push(crl);
        Some(self.crls.len() - 1)
    }

    /// Offline certificate entries.
    #[must_use]
    pub fn certificates(&self) -> &[RevokedCertificate] {
        &self.certificates
    }

    /// Revoked file digests.
    #[must_use]
    pub fn file_hashes(&self) -> &[Digest] {
        &self.file_hashes
    }

    /// Added CRLs.
    #[must_use]
    pub fn crls(&self) -> &[Crl] {
        &self.crls
    }

    /// Adds a parsed OCSP response, returning its index or `None` if [`MAX_OCSP_RESPONSES`] is reached.
    pub fn add_ocsp(&mut self, response: OcspResponse) -> Option<usize> {
        if self.ocsp.len() >= MAX_OCSP_RESPONSES {
            return None;
        }
        self.ocsp.push(response);
        Some(self.ocsp.len() - 1)
    }

    /// Added OCSP responses.
    #[must_use]
    pub fn ocsp_responses(&self) -> &[OcspResponse] {
        &self.ocsp
    }

    /// Returns the first revoked file hash matching any digest in `digests`.
    #[must_use]
    pub fn file_revoked(&self, digests: &[Digest]) -> Option<&Digest> {
        self.file_hashes.iter().find(|revoked| {
            digests
                .iter()
                .any(|d| d.algorithm() == revoked.algorithm() && d.as_bytes() == revoked.as_bytes())
        })
    }

    /// Evaluates revocation state of `chain[index]` at `now` (leaf-first chain).
    #[must_use]
    pub fn state_of(&self, chain: &[&CertSummary], index: usize, now: i64) -> CertRevocation {
        self.check(chain, index, now, &mut CrlCache::new())
    }

    fn responder_revoked(
        &self,
        responder: &CertSummary,
        issuer: &CertSummary,
        crl_cache: &mut CrlCache,
    ) -> Issued {
        if self.certificates.iter().any(|e| e.cert.matches(responder)) {
            return Issued::Yes;
        }
        let mut not_checked = false;
        for (index, crl) in self.crls.iter().enumerate() {
            if crl.entries_for(&responder.serial).next().is_none() {
                continue;
            }
            match crl_cache.issued_by(index, crl, issuer) {
                Issued::Yes => return Issued::Yes,
                Issued::NotChecked => not_checked = true,
                Issued::No => {}
            }
        }
        for (index, response) in self.ocsp.iter().enumerate() {
            let revokes = response
                .responses_for(responder, issuer)
                .any(|a| matches!(a.status, OcspCertStatus::Revoked { .. }));
            if !revokes {
                continue;
            }
            match crl_cache.ocsp_signed_by_issuer(index, response, issuer) {
                Issued::Yes => return Issued::Yes,
                Issued::NotChecked => not_checked = true,
                Issued::No => {}
            }
        }
        if not_checked {
            Issued::NotChecked
        } else {
            Issued::No
        }
    }

    /// Creates a [`RevocationChecker`] sharing one [`MAX_CRL_CHECKS`] budget across calls.
    #[must_use]
    pub fn checker(&self) -> RevocationChecker<'_> {
        RevocationChecker {
            set: self,
            cache: CrlCache::new(),
        }
    }

    pub(crate) fn check(
        &self,
        chain: &[&CertSummary],
        index: usize,
        now: i64,
        crl_cache: &mut CrlCache,
    ) -> CertRevocation {
        let Some(cert) = chain.get(index) else {
            return CertRevocation::Good;
        };
        let mut found: Vec<RevokedCertificate> = self
            .certificates
            .iter()
            .filter(|e| e.cert.matches(cert))
            .cloned()
            .collect();
        let (mut covered, mut not_checked) = (false, false);
        if let Some(issuer) = chain.get(index + 1).copied() {
            for (crl_index, crl) in self.crls.iter().enumerate() {
                match crl_cache.issued_by(crl_index, crl, issuer) {
                    Issued::No => continue,
                    Issued::NotChecked => {
                        not_checked = true;
                        continue;
                    }
                    Issued::Yes => {}
                }
                covered |= crl.is_current(now);
                for entry in crl.entries_for(&cert.serial) {
                    found.push(revoked_entry(
                        cert,
                        entry.effective_date(),
                        entry.reason,
                        RevocationSource::Crl(crl_index),
                    ));
                }
            }
            for (ocsp_index, response) in self.ocsp.iter().enumerate() {
                let mut singles = response.responses_for(cert, issuer).peekable();
                if singles.peek().is_none() {
                    continue;
                }
                let signer = match crl_cache.ocsp_by(ocsp_index, response, issuer) {
                    Signer::None => continue,
                    Signer::NotChecked => {
                        not_checked = true;
                        continue;
                    }
                    signer => signer,
                };
                if let Signer::Delegated { responder, .. } = signer {
                    let Some(r) = response.certificates.get(responder) else {
                        continue;
                    };
                    match self.responder_revoked(r, issuer, crl_cache) {
                        Issued::Yes => continue,
                        Issued::NotChecked => {
                            not_checked = true;
                            continue;
                        }
                        Issued::No => {}
                    }
                }
                for single in singles.filter(|a| signer.vouches(a, now)) {
                    if single.status != OcspCertStatus::Unknown && signer.valid_at(now) {
                        covered |= single.is_current(now);
                    }
                    if let OcspCertStatus::Revoked { at, reason } = single.status {
                        found.push(revoked_entry(
                            cert,
                            at,
                            reason,
                            RevocationSource::Ocsp(ocsp_index),
                        ));
                    }
                }
            }
        }
        let names_unavailable = cert
            .crl_distribution_points
            .iter()
            .chain(cert.ocsp_urls.iter())
            .any(|url| self.unavailable_urls.iter().any(|u| u == url));
        let needs_answer = self.mode == RevocationMode::OnlineRequired
            && (!cert.crl_distribution_points.is_empty() || !cert.ocsp_urls.is_empty());
        let coverage = if not_checked {
            Coverage::NotChecked
        } else if covered || !(names_unavailable || needs_answer) {
            Coverage::Good
        } else {
            Coverage::Unknown
        };
        match (found.is_empty(), coverage) {
            (false, coverage) => CertRevocation::Revoked {
                entries: found,
                coverage,
            },
            (true, Coverage::Good) => CertRevocation::Good,
            (true, Coverage::Unknown) => CertRevocation::Unknown,
            (true, Coverage::NotChecked) => CertRevocation::NotChecked,
        }
    }
}

fn revoked_entry(
    cert: &CertSummary,
    at: i64,
    reason: RevocationReason,
    source: RevocationSource,
) -> RevokedCertificate {
    RevokedCertificate {
        cert: CertificateMatch::IssuerSerial {
            issuer: cert.issuer.der.clone(),
            serial: cert.serial.clone(),
        },
        revoked_at: Some(at),
        reason,
        source,
    }
}

enum Issued {
    Yes,
    No,
    NotChecked,
}

/// Stateful revocation checker sharing a [`MAX_CRL_CHECKS`] budget across calls.
#[derive(Debug)]
pub struct RevocationChecker<'a> {
    set: &'a RevocationSet,
    cache: CrlCache,
}

impl RevocationChecker<'_> {
    /// Evaluates revocation state of `chain[index]` at `now` using the shared budget.
    pub fn state_of(&mut self, chain: &[&CertSummary], index: usize, now: i64) -> CertRevocation {
        self.set.check(chain, index, now, &mut self.cache)
    }
}

#[derive(Debug)]
pub(crate) struct CrlCache {
    verified: HashMap<(usize, String), bool>,
    ocsp_verified: HashMap<(usize, String), Signer>,
    ocsp_issuer_signed: HashMap<(usize, String), bool>,
    checks_left: usize,
}

impl CrlCache {
    pub(crate) fn new() -> Self {
        Self {
            verified: HashMap::new(),
            ocsp_verified: HashMap::new(),
            ocsp_issuer_signed: HashMap::new(),
            checks_left: MAX_CRL_CHECKS,
        }
    }

    fn issued_by(&mut self, index: usize, crl: &Crl, issuer: &CertSummary) -> Issued {
        if crl.issuer.der != issuer.subject.der
            || issuer
                .key_usage
                .is_some_and(|ku| !ku.contains(KeyUsage::CRL_SIGN))
        {
            return Issued::No;
        }
        if let (Some(aki), Some(ski)) = (&crl.authority_key_id, &issuer.subject_key_id)
            && aki != ski
        {
            return Issued::No;
        }
        let key = (index, issuer.spki_sha256.clone());
        let verified = match self.verified.get(&key) {
            Some(v) => *v,
            None if self.checks_left == 0 => return Issued::NotChecked,
            None => {
                self.checks_left -= 1;
                let v = crl.verify_with(issuer) == Verified::Valid;
                self.verified.insert(key, v);
                v
            }
        };
        if verified { Issued::Yes } else { Issued::No }
    }

    fn ocsp_by(&mut self, index: usize, response: &OcspResponse, issuer: &CertSummary) -> Signer {
        let key = (index, issuer.sha256_thumbprint.clone());
        if let Some(signer) = self.ocsp_verified.get(&key) {
            return *signer;
        }
        let signer = match self.ocsp_issuer_signed.get(&key) {
            Some(true) => Signer::Issuer,
            Some(false) => response.signer_for_delegates(issuer, &mut self.checks_left),
            None => response.signer_for(issuer, &mut self.checks_left),
        };
        if signer != Signer::NotChecked {
            self.ocsp_verified.insert(key, signer);
        }
        signer
    }

    fn ocsp_signed_by_issuer(
        &mut self,
        index: usize,
        response: &OcspResponse,
        issuer: &CertSummary,
    ) -> Issued {
        if !response.names_responder(issuer) {
            return Issued::No;
        }
        let key = (index, issuer.sha256_thumbprint.clone());
        if let Some(signer) = self.ocsp_verified.get(&key) {
            return if *signer == Signer::Issuer {
                Issued::Yes
            } else {
                Issued::No
            };
        }
        if let Some(signed) = self.ocsp_issuer_signed.get(&key) {
            return if *signed { Issued::Yes } else { Issued::No };
        }
        if self.checks_left == 0 {
            return Issued::NotChecked;
        }
        self.checks_left -= 1;
        let signed = response.signed_by(issuer);
        self.ocsp_issuer_signed.insert(key, signed);
        if signed { Issued::Yes } else { Issued::No }
    }
}

/// One revoked certificate entry in a CRL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrlEntry {
    /// Serial number in lowercase hex.
    pub serial: String,
    /// `revocationDate` in Unix seconds.
    pub revocation_date: i64,
    /// `reasonCode` (defaults to `Unspecified`).
    pub reason: RevocationReason,
    /// Optional `invalidityDate` in Unix seconds.
    pub invalidity_date: Option<i64>,
}

impl CrlEntry {
    /// Earlier of `invalidity_date` and `revocation_date`.
    #[must_use]
    pub fn effective_date(&self) -> i64 {
        self.invalidity_date
            .map_or(self.revocation_date, |d| d.min(self.revocation_date))
    }
}

/// Parsed X.509 CRL (RFC 5280 §5); signature verified lazily against an issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Crl {
    /// CRL version (1 or 2).
    pub version: u8,
    /// Issuer distinguished name.
    pub issuer: DistinguishedName,
    /// `thisUpdate` in Unix seconds.
    pub this_update: i64,
    /// Optional `nextUpdate` in Unix seconds.
    pub next_update: Option<i64>,
    /// CRL signature algorithm.
    pub sig_alg: SignatureAlgorithm,
    /// Optional `authorityKeyIdentifier` key ID in lowercase hex.
    pub authority_key_id: Option<String>,
    /// Optional `cRLNumber` in lowercase hex.
    pub crl_number: Option<String>,
    entries: Vec<CrlEntry>,
    #[serde(skip)]
    by_serial: HashMap<String, Vec<usize>>,
    #[serde(skip)]
    tbs: Vec<u8>,
    #[serde(skip)]
    signature: Vec<u8>,
}

impl Crl {
    /// Parses a DER-encoded CRL.
    pub fn from_der(der: &[u8]) -> Result<Self, CrlError> {
        if der.len() > MAX_CRL_SIZE {
            return Err(CrlError::TooLarge(der.len()));
        }
        let mut c = asn1::single(der, 0, tag::SEQUENCE)?.reader();
        let tbs = c.read(tag::SEQUENCE)?;
        let outer_alg = c.read(tag::SEQUENCE)?;
        let signature = asn1::bit_string_octets(&c.read(tag::BIT_STRING)?)?;
        c.finish()?;

        let mut t = tbs.reader();
        let version = if t.peek_tag() == Some(tag::INTEGER) {
            let v = asn1::read_small_uint(&mut t)?;
            if v != 1 {
                return Err(CrlError::UnsupportedVersion(v.saturating_add(1)));
            }
            2
        } else {
            1
        };
        let inner_alg = t.read(tag::SEQUENCE)?;
        if inner_alg.raw != outer_alg.raw {
            return Err(CrlError::SignatureAlgorithmMismatch);
        }
        let sig_alg =
            x509::signature_algorithm(&inner_alg).map_err(|_| CrlError::AlgorithmParameters)?;
        let issuer = x509::parse_name(&t.read(tag::SEQUENCE)?).map_err(|_| CrlError::BadName)?;
        let this_update = asn1::time(&t.read_any()?)?;
        let next_update = match t.peek_tag() {
            Some(tag::UTC_TIME | tag::GENERALIZED_TIME) => Some(asn1::time(&t.read_any()?)?),
            _ => None,
        };
        let mut entries = Vec::new();
        if let Some(revoked) = t.read_optional(tag::SEQUENCE)? {
            let mut r = revoked.reader();
            while !r.is_empty() {
                if entries.len() >= MAX_CRL_ENTRIES {
                    return Err(CrlError::TooManyEntries);
                }
                entries.push(parse_entry(&r.read(tag::SEQUENCE)?, version)?);
            }
        }
        let (mut authority_key_id, mut crl_number) = (None, None);
        if let Some(explicit) = t.read_optional(tag::context_cons(0))? {
            if version != 2 {
                return Err(CrlError::FieldNotAllowed);
            }
            for (id, critical, value) in extensions(&explicit.inner(tag::SEQUENCE)?)? {
                match id {
                    oid::AUTHORITY_KEY_IDENTIFIER => {
                        let mut a = value.inner(tag::SEQUENCE)?.reader();
                        if let Some(key_id) = a.read_optional(tag::context_prim(0))? {
                            authority_key_id = Some(x509::hex(key_id.content));
                        }
                        while !a.is_empty() {
                            asn1::validate(&a.read_any()?)?;
                        }
                    }
                    oid::CRL_NUMBER => {
                        crl_number = Some(x509::canonical_serial_hex(asn1::integer_bytes(
                            &value.inner(tag::INTEGER)?,
                        )?));
                    }
                    other if critical => {
                        return Err(CrlError::UnhandledCriticalExtension(ObjectId::from_der(
                            other,
                        )));
                    }
                    _ => {}
                }
            }
        }
        t.finish()?;
        let mut by_serial: HashMap<String, Vec<usize>> = HashMap::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            by_serial.entry(entry.serial.clone()).or_default().push(i);
        }
        Ok(Self {
            by_serial,
            version,
            issuer,
            this_update,
            next_update,
            sig_alg,
            authority_key_id,
            crl_number,
            entries,
            tbs: tbs.raw.to_vec(),
            signature: signature.to_vec(),
        })
    }

    /// Revoked certificate entries in CRL order.
    #[must_use]
    pub fn entries(&self) -> &[CrlEntry] {
        &self.entries
    }

    /// Iterator of CRL entries matching `serial` (canonicalized hex, case-insensitive).
    pub fn entries_for(&self, serial: &str) -> impl Iterator<Item = &CrlEntry> {
        self.by_serial
            .get(&x509::canonicalize_serial_str(serial))
            .into_iter()
            .flatten()
            .filter_map(|i| self.entries.get(*i))
    }

    /// Whether `thisUpdate <= now <= nextUpdate` (`false` when `nextUpdate` is absent).
    #[must_use]
    pub fn is_current(&self, now: i64) -> bool {
        self.this_update <= now && self.next_update.is_some_and(|next| now <= next)
    }

    pub(crate) fn verify_with(&self, issuer: &CertSummary) -> Verified {
        x509::verify_tbs(&self.tbs, &self.signature, &self.sig_alg, issuer)
    }
}

fn parse_entry(entry: &asn1::Tlv<'_>, version: u8) -> Result<CrlEntry, CrlError> {
    let mut e = entry.reader();
    let serial = x509::canonical_serial_hex(asn1::integer_bytes(&e.read(tag::INTEGER)?)?);
    let revocation_date = asn1::time(&e.read_any()?)?;
    let (mut reason, mut invalidity_date) = (RevocationReason::Unspecified, None);
    if let Some(list) = e.read_optional(tag::SEQUENCE)? {
        if version != 2 {
            return Err(CrlError::FieldNotAllowed);
        }
        for (id, critical, value) in extensions(&list)? {
            match id {
                oid::REASON_CODE => {
                    let n = asn1::small_uint(&value.inner(tag::ENUMERATED)?)?;
                    reason = RevocationReason::from_code(n).ok_or(CrlError::BadReason(n))?;
                }
                oid::INVALIDITY_DATE => {
                    invalidity_date = Some(asn1::time(&value.inner(tag::GENERALIZED_TIME)?)?)
                }
                other if critical => {
                    return Err(CrlError::UnhandledCriticalExtension(ObjectId::from_der(
                        other,
                    )));
                }
                _ => {}
            }
        }
    }
    e.finish()?;
    Ok(CrlEntry {
        serial,
        revocation_date,
        reason,
        invalidity_date,
    })
}

type Extension<'a> = (&'a [u8], bool, asn1::Tlv<'a>);

fn extensions<'a>(list: &asn1::Tlv<'a>) -> Result<Vec<Extension<'a>>, CrlError> {
    let mut l = list.reader();
    if l.is_empty() {
        return Err(list.error(Asn1ErrorKind::InvalidValue).into());
    }
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    while !l.is_empty() {
        let (id, critical, value) = asn1::read_extension(&mut l)?;
        if !seen.insert(id) {
            return Err(CrlError::DuplicateExtension(ObjectId::from_der(id)));
        }
        out.push((id, critical, value));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::asn1::tlv;
    use super::*;

    fn ext(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut body = tlv(tag::OID, id);
        if critical {
            body.extend(tlv(tag::BOOLEAN, &[0xff]));
        }
        body.extend(tlv(tag::OCTET_STRING, value));
        tlv(tag::SEQUENCE, &body)
    }

    fn crl_with(extensions: &[Vec<u8>], in_entry: bool) -> Vec<u8> {
        let alg = tlv(
            tag::SEQUENCE,
            &[tlv(tag::OID, oid::SHA256_WITH_RSA), vec![0x05, 0x00]].concat(),
        );
        let name = tlv(
            tag::SEQUENCE,
            &tlv(
                tag::SET,
                &tlv(
                    tag::SEQUENCE,
                    &[tlv(tag::OID, oid::AT_COMMON_NAME), tlv(0x0c, b"x")].concat(),
                ),
            ),
        );
        let time = tlv(tag::UTC_TIME, b"240101000000Z");
        let list = tlv(tag::SEQUENCE, &extensions.concat());
        let mut tbs = [
            tlv(tag::INTEGER, &[1]),
            alg.clone(),
            name,
            time.clone(),
            time.clone(),
        ]
        .concat();
        if in_entry {
            tbs.extend(tlv(
                tag::SEQUENCE,
                &tlv(
                    tag::SEQUENCE,
                    &[tlv(tag::INTEGER, &[0x10]), time, list].concat(),
                ),
            ));
        } else {
            tbs.extend(tlv(tag::context_cons(0), &list));
        }
        tlv(
            tag::SEQUENCE,
            &[
                tlv(tag::SEQUENCE, &tbs),
                alg,
                tlv(tag::BIT_STRING, &[0, 1, 2]),
            ]
            .concat(),
        )
    }

    #[test]
    fn oversized_crls_are_rejected_before_parsing() {
        assert_eq!(
            Crl::from_der(&vec![0_u8; MAX_CRL_SIZE + 1]).unwrap_err(),
            CrlError::TooLarge(MAX_CRL_SIZE + 1)
        );
    }

    #[test]
    fn reasons_bounds_garbage_and_current() {
        for code in 0..=10 {
            assert_eq!(RevocationReason::from_code(code).is_some(), code != 7);
        }
        assert!(RevocationReason::from_code(11).is_none());
        assert!(
            RevocationReason::KeyCompromise.is_compromise()
                && !RevocationReason::Superseded.is_compromise()
        );
        for data in [
            &[][..],
            &[0x30],
            &[0x30, 0x80],
            &[0x30, 0x00],
            &[0x04, 0x01, 0x00],
        ] {
            assert!(Crl::from_der(data).is_err());
        }
        let number = ext(oid::CRL_NUMBER, false, &tlv(tag::INTEGER, &[1]));
        let mut c = Crl::from_der(&crl_with(&[number], false)).unwrap();
        assert!(c.is_current(c.this_update));
        c.next_update = None;
        assert!(!c.is_current(c.this_update));
    }

    #[test]
    fn crl_extension_rules_and_linear_scaling() {
        let number = ext(oid::CRL_NUMBER, false, &tlv(tag::INTEGER, &[1]));
        assert!(Crl::from_der(&crl_with(std::slice::from_ref(&number), false)).is_ok());
        assert_eq!(
            Crl::from_der(&crl_with(&[number.clone(), number], false)).unwrap_err(),
            CrlError::DuplicateExtension(ObjectId::from_der(oid::CRL_NUMBER))
        );
        let idp = ext(&[0x55, 0x1d, 0x1c], true, &tlv(tag::SEQUENCE, &[]));
        assert_eq!(
            Crl::from_der(&crl_with(&[idp], false)).unwrap_err(),
            CrlError::UnhandledCriticalExtension(ObjectId::from_der(&[0x55, 0x1d, 0x1c]))
        );
        assert!(
            Crl::from_der(&crl_with(
                &[ext(&[0x55, 0x1d, 0x1c], false, &tlv(tag::SEQUENCE, &[]))],
                false
            ))
            .is_ok()
        );

        let reason = |r: u8| ext(oid::REASON_CODE, false, &tlv(tag::ENUMERATED, &[r]));
        assert_eq!(
            Crl::from_der(&crl_with(&[reason(1)], true))
                .unwrap()
                .entries[0]
                .reason,
            RevocationReason::KeyCompromise
        );
        assert_eq!(
            Crl::from_der(&crl_with(&[reason(7)], true)).unwrap_err(),
            CrlError::BadReason(7)
        );
        let cert_issuer = ext(&[0x55, 0x1d, 0x1d], true, &tlv(tag::SEQUENCE, &[]));
        assert!(matches!(
            Crl::from_der(&crl_with(&[cert_issuer], true)).unwrap_err(),
            CrlError::UnhandledCriticalExtension(_)
        ));
        let explicit_false = tlv(
            tag::SEQUENCE,
            &[
                tlv(tag::OID, oid::CRL_NUMBER),
                tlv(tag::BOOLEAN, &[0x00]),
                tlv(tag::OCTET_STRING, &tlv(tag::INTEGER, &[1])),
            ]
            .concat(),
        );
        assert!(Crl::from_der(&crl_with(&[explicit_false], false)).is_err());

        let many: Vec<Vec<u8>> = (0_u32..50_000)
            .map(|i| {
                let id = [
                    0x2a,
                    0x83,
                    0x80 | ((i >> 14) & 0x7f).to_le_bytes()[0],
                    0x80 | ((i >> 7) & 0x7f).to_le_bytes()[0],
                    (i & 0x7f).to_le_bytes()[0],
                ];
                ext(&id, false, &[0x05, 0x00])
            })
            .collect();
        let start = std::time::Instant::now();
        assert!(Crl::from_der(&crl_with(&many, false)).is_ok());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn serial_canonicalization_matches_across_crl_and_issuer_serial() {
        let alg = tlv(
            tag::SEQUENCE,
            &[tlv(tag::OID, oid::SHA256_WITH_RSA), vec![0x05, 0x00]].concat(),
        );
        let name = tlv(
            tag::SEQUENCE,
            &tlv(
                tag::SET,
                &tlv(
                    tag::SEQUENCE,
                    &[tlv(tag::OID, oid::AT_COMMON_NAME), tlv(0x0c, b"ca")].concat(),
                ),
            ),
        );
        let time = tlv(tag::UTC_TIME, b"240101000000Z");
        let make_crl = |serial_bytes: &[u8]| {
            let tbs = [
                tlv(tag::INTEGER, &[1]),
                alg.clone(),
                name.clone(),
                time.clone(),
                time.clone(),
                tlv(
                    tag::SEQUENCE,
                    &tlv(
                        tag::SEQUENCE,
                        &[tlv(tag::INTEGER, serial_bytes), time.clone()].concat(),
                    ),
                ),
            ]
            .concat();
            tlv(
                tag::SEQUENCE,
                &[
                    tlv(tag::SEQUENCE, &tbs),
                    alg.clone(),
                    tlv(tag::BIT_STRING, &[0, 1, 2]),
                ]
                .concat(),
            )
        };
        for encoded in [&[0x00, 0x80, 0xab][..], &[0x00, 0x00, 0x80, 0xab]] {
            let c = Crl::from_der(&make_crl(encoded)).unwrap();
            assert_eq!(c.entries()[0].serial, "80ab");
            for query in ["80ab", "80AB", "0080ab", "000080AB"] {
                assert_eq!(c.entries_for(query).count(), 1, "{query}");
            }
        }
        let zero_crl = Crl::from_der(&make_crl(&[0x00, 0x00])).unwrap();
        assert_eq!(zero_crl.entries()[0].serial, "00");
        assert_eq!(zero_crl.entries_for("00").count(), 1);
        assert_eq!(zero_crl.entries_for("0000").count(), 1);

        // IssuerSerial matches canonical unsigned hex even when input carries DER 0x00 padding.
        let leaf =
            CertSummary::from_der(include_bytes!("../../tests/fixtures/ocsp/leaf.der")).unwrap();
        let mut padded_leaf = leaf.clone();
        padded_leaf.serial = "0080ab".to_owned();
        for rule_serial in ["80ab", "80AB", "0080ab", "000080ab"] {
            let matcher = CertificateMatch::IssuerSerial {
                issuer: padded_leaf.issuer.der.clone(),
                serial: rule_serial.to_owned(),
            };
            assert!(matcher.matches(&padded_leaf), "{rule_serial}");
        }
    }
}
