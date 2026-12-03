//! X.509 issuance for the internal CA hierarchy (#224).

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::cell::Cell;
use std::fmt;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyUsagePurpose, PublicKeyData, SanType,
    SerialNumber, SigningKey,
};
use time::OffsetDateTime;

use crate::events::{DnsName, HostId, TenantId, Timestamp};

use super::crypto::{self, Rng};
use super::key::{KeyPurpose, KeyType, Kid, PublicKey};
use super::signer::{Signer, SignerError};
use super::time::Validity;

/// The longest lifetime of a device certificate, in days (#223: 1 to 90).
pub const MAX_DEVICE_LIFETIME_DAYS: i64 = 90;
/// The most DNS names one server or relay certificate may carry.
pub const MAX_DNS_NAMES: usize = 16;
/// The longest CA common name, in characters (RFC 5280 `ub-common-name`).
pub const MAX_NAME_LEN: usize = 64;

const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;

/// A CA certificate: a root, a cross-signed root or an issuing CA.
#[derive(Clone, PartialEq, Eq)]
pub struct CaCertificate {
    der: Vec<u8>,
    name: String,
    public_key: PublicKey,
    purpose: KeyPurpose,
    validity: Validity,
    serial: Vec<u8>,
}

/// An end-entity certificate: a device, relay or server certificate.
#[derive(Clone, PartialEq, Eq)]
pub struct LeafCertificate {
    der: Vec<u8>,
    profile: LeafProfile,
    validity: Validity,
    serial: Vec<u8>,
}

/// What an end-entity certificate is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeafProfile {
    /// An enrolled device: `clientAuth` only.
    Device,
    /// A relay: `serverAuth` towards endpoints, `clientAuth` upstream.
    Relay,
    /// The management server: `serverAuth` only.
    Server,
}

/// One revoked certificate in a revocation list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoked {
    /// The certificate's serial: the DER INTEGER content octets, 1 to 20 bytes.
    pub serial: Vec<u8>,
    /// When the CA processed the revocation.
    pub revoked_at: Timestamp,
    /// Why, if known.
    pub reason: Option<RevocationReason>,
}

/// Why a certificate was revoked (RFC 5280, 5.3.1): the reasons Palisade uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RevocationReason {
    /// The certificate's private key is known or suspected to be compromised.
    KeyCompromise,
    /// The issuing CA's key is known or suspected to be compromised.
    CaCompromise,
    /// A newer certificate replaces it.
    Superseded,
    /// The device or service is retired.
    CessationOfOperation,
}

impl CaCertificate {
    /// A self-signed root certificate for the `root-ca` key `kid`, with `pathLenConstraint` 1.
    pub fn self_signed_root<S: Signer + ?Sized>(
        signer: &S,
        kid: &Kid,
        name: &str,
        validity: Validity,
    ) -> Result<Self, IssueError> {
        let public_key = held_key(signer, kid, KeyPurpose::RootCa)?;
        let mut params = ca_params(name, &public_key, 1)?;
        let validity = set_validity(&mut params, validity)?;
        let serial = set_serial(&mut params)?;
        let key = CaKey::new(signer, *kid, &public_key);
        let der = params
            .self_signed(&key)
            .map_err(|e| key.error(&e))?
            .der()
            .to_vec();
        Ok(Self {
            der,
            name: name.to_owned(),
            public_key,
            purpose: KeyPurpose::RootCa,
            validity,
            serial,
        })
    }

    /// An issuing CA certificate for `subject_key`, signed by `root`, with `pathLenConstraint` 0.
    pub fn issuing_ca<S: Signer + ?Sized>(
        signer: &S,
        root: &Self,
        subject_key: &PublicKey,
        name: &str,
        validity: Validity,
    ) -> Result<Self, IssueError> {
        root.expect(KeyPurpose::RootCa)?;
        if *subject_key == root.public_key {
            return Err(IssueError::SameKey);
        }
        let params = ca_params(name, subject_key, 0)?;
        let (der, validity, serial) = root.sign(signer, params, subject_key, validity)?;
        Ok(Self {
            der,
            name: name.to_owned(),
            public_key: subject_key.clone(),
            purpose: KeyPurpose::IssuingCa,
            validity,
            serial,
        })
    }

    /// A cross-certificate: `old_root` certifies `new_root`'s name and key, with `pathLenConstraint` 1.
    pub fn cross_signed<S: Signer + ?Sized>(
        signer: &S,
        old_root: &Self,
        new_root: &Self,
        validity: Validity,
    ) -> Result<Self, IssueError> {
        old_root.expect(KeyPurpose::RootCa)?;
        new_root.expect(KeyPurpose::RootCa)?;
        if new_root.public_key == old_root.public_key {
            return Err(IssueError::SameKey);
        }
        let params = ca_params(&new_root.name, &new_root.public_key, 1)?;
        let (der, validity, serial) =
            old_root.sign(signer, params, &new_root.public_key, validity)?;
        Ok(Self {
            der,
            name: new_root.name.clone(),
            public_key: new_root.public_key.clone(),
            purpose: KeyPurpose::RootCa,
            validity,
            serial,
        })
    }

    /// Loads a stored DER CA certificate (`root-ca` or `issuing-ca`) for offline ceremonies and server start-up (#224).
    pub fn from_der(der: impl AsRef<[u8]>, purpose: KeyPurpose) -> Result<Self, IssueError> {
        use IssueError::InvalidCertificate as Inv;
        let der = der.as_ref();
        if !matches!(purpose, KeyPurpose::RootCa | KeyPurpose::IssuingCa) {
            return Err(Inv("purpose must be root-ca or issuing-ca"));
        }
        let summary = palisade_fileid::authenticode::CertSummary::from_der(der)
            .map_err(|_| Inv("not a valid DER X.509 certificate"))?;
        if !summary.basic_constraints.as_ref().is_some_and(|bc| bc.ca) {
            return Err(Inv("certificate basicConstraints is not CA:TRUE"));
        }
        if !summary.unhandled_critical_extensions.is_empty() {
            return Err(Inv("certificate has unhandled critical extensions"));
        }
        let common_name = summary
            .subject
            .common_name()
            .ok_or(Inv("certificate has no common name"))?;
        let _ = name(common_name)?;
        let spki = extract_cert_spki(der).ok_or(Inv("could not locate SPKI"))?;
        let public_key =
            PublicKey::from_spki_der(spki).map_err(|_| IssueError::UnsupportedSubjectKey)?;
        p384(&public_key)?;
        if public_key.spki_sha256().to_string() != summary.spki_sha256 {
            return Err(Inv("SPKI digest disagrees with parsed certificate"));
        }
        let serial = decode_hex(&summary.serial)
            .filter(|s| !s.is_empty() && s.len() <= 20)
            .ok_or(IssueError::BadSerial)?;
        let ts = |secs: i64| {
            secs.checked_mul(MICROS_PER_SECOND)
                .and_then(Timestamp::from_unix_micros)
                .ok_or(IssueError::TimeOutOfRange)
        };
        let validity = Validity::new(ts(summary.not_before)?, ts(summary.not_after)?)
            .map_err(|_| Inv("invalid certificate validity window"))?;
        Ok(Self {
            der: der.to_vec(),
            name: common_name.to_owned(),
            public_key,
            purpose,
            validity,
            serial,
        })
    }

    /// The certificate, DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }
    /// The common name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The certified public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
    /// The certified key's ID.
    #[must_use]
    pub fn kid(&self) -> Kid {
        self.public_key.kid()
    }
    /// `root-ca` or `issuing-ca`.
    #[must_use]
    pub const fn purpose(&self) -> KeyPurpose {
        self.purpose
    }
    /// The validity written in the certificate.
    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.validity
    }
    /// The serial: the DER INTEGER content octets.
    #[must_use]
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    fn expect(&self, purpose: KeyPurpose) -> Result<(), IssueError> {
        (self.purpose == purpose)
            .then_some(())
            .ok_or(IssueError::WrongIssuer {
                expected: purpose,
                actual: self.purpose,
            })
    }

    fn issuer_params(&self) -> Result<CertificateParams, IssueError> {
        let mut params = CertificateParams::default();
        params.distinguished_name = name(&self.name)?;
        params.key_identifier_method = KeyIdMethod::PreSpecified(key_id(&self.public_key));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Ok(params)
    }

    fn sign<S: Signer + ?Sized>(
        &self,
        signer: &S,
        mut params: CertificateParams,
        subject_key: &PublicKey,
        validity: Validity,
    ) -> Result<(Vec<u8>, Validity, Vec<u8>), IssueError> {
        held_key(signer, &self.kid(), self.purpose)?;
        let validity = set_validity(&mut params, validity)?;
        if validity.not_before() < self.validity.not_before()
            || validity.not_after() > self.validity.not_after()
        {
            return Err(IssueError::OutlivesIssuer);
        }
        let serial = set_serial(&mut params)?;
        params.use_authority_key_identifier_extension = true;
        let key = CaKey::new(signer, self.kid(), &self.public_key);
        let issuer = rcgen::Issuer::new(self.issuer_params()?, &key);
        let der = params
            .signed_by(&SubjectKey(subject_key), &issuer)
            .map_err(|e| key.error(&e))?
            .der()
            .to_vec();
        Ok((der, validity, serial))
    }
}

impl fmt::Debug for CaCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CaCertificate({}, {:?}, kid {})",
            self.purpose,
            self.name,
            self.kid()
        )
    }
}

impl LeafCertificate {
    /// A device certificate for `subject_key`, signed by `issuing` (#223), with `clientAuth` only.
    pub fn device<S: Signer + ?Sized>(
        signer: &S,
        issuing: &CaCertificate,
        subject_key: &PublicKey,
        device: HostId,
        tenant: TenantId,
        validity: Validity,
    ) -> Result<Self, IssueError> {
        let lifetime = validity
            .not_after()
            .unix_micros()
            .saturating_sub(validity.not_before().unix_micros());
        if lifetime > MAX_DEVICE_LIFETIME_DAYS * SECONDS_PER_DAY * MICROS_PER_SECOND {
            return Err(IssueError::LifetimeTooLong);
        }
        let mut params = leaf_params(subject_key)?;
        params
            .distinguished_name
            .push(DnType::CommonName, device.0.to_string());
        params.subject_alt_names = vec![
            urn("device", &device.0.to_string())?,
            urn("tenant", &tenant.0.to_string())?,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        Self::issue(
            signer,
            issuing,
            params,
            subject_key,
            LeafProfile::Device,
            validity,
        )
    }

    /// A relay certificate with `serverAuth` and `clientAuth` (#223).
    pub fn relay<S: Signer + ?Sized>(
        signer: &S,
        issuing: &CaCertificate,
        subject_key: &PublicKey,
        relay: HostId,
        tenant: TenantId,
        dns_names: &[DnsName],
        validity: Validity,
    ) -> Result<Self, IssueError> {
        let mut params = leaf_params(subject_key)?;
        params
            .distinguished_name
            .push(DnType::CommonName, relay.0.to_string());
        let mut sans = dns_sans(dns_names)?;
        sans.push(urn("relay", &relay.0.to_string())?);
        sans.push(urn("tenant", &tenant.0.to_string())?);
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        Self::issue(
            signer,
            issuing,
            params,
            subject_key,
            LeafProfile::Relay,
            validity,
        )
    }

    /// A server TLS certificate for the DNS names agents connect to, with `serverAuth` only.
    pub fn server<S: Signer + ?Sized>(
        signer: &S,
        issuing: &CaCertificate,
        subject_key: &PublicKey,
        dns_names: &[DnsName],
        validity: Validity,
    ) -> Result<Self, IssueError> {
        let mut params = leaf_params(subject_key)?;
        let sans = dns_sans(dns_names)?;
        if let Some(first) = dns_names.first() {
            params
                .distinguished_name
                .push(DnType::CommonName, first.as_str());
        }
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        Self::issue(
            signer,
            issuing,
            params,
            subject_key,
            LeafProfile::Server,
            validity,
        )
    }

    fn issue<S: Signer + ?Sized>(
        signer: &S,
        issuing: &CaCertificate,
        params: CertificateParams,
        subject_key: &PublicKey,
        profile: LeafProfile,
        validity: Validity,
    ) -> Result<Self, IssueError> {
        issuing.expect(KeyPurpose::IssuingCa)?;
        if *subject_key == issuing.public_key {
            return Err(IssueError::SameKey);
        }
        let (der, validity, serial) = issuing.sign(signer, params, subject_key, validity)?;
        Ok(Self {
            der,
            profile,
            validity,
            serial,
        })
    }

    /// The certificate, DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }
    /// What the certificate is for.
    #[must_use]
    pub const fn profile(&self) -> LeafProfile {
        self.profile
    }
    /// The validity written in the certificate.
    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.validity
    }
    /// The serial: the DER INTEGER content octets.
    #[must_use]
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }
}

impl fmt::Debug for LeafCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LeafCertificate({:?}, {} bytes)",
            self.profile,
            self.der.len()
        )
    }
}

/// A revocation list (CRL, RFC 5280 section 5) signed by `issuer`, listing `revoked`.
pub fn revocation_list<S: Signer + ?Sized>(
    signer: &S,
    issuer: &CaCertificate,
    crl_number: u64,
    this_update: Timestamp,
    next_update: Timestamp,
    revoked: &[Revoked],
) -> Result<Vec<u8>, IssueError> {
    held_key(signer, &issuer.kid(), issuer.purpose)?;
    let (this_dt, this_ts) = x509_time(this_update)?;
    let (next_dt, next_ts) = x509_time(next_update)?;
    if next_ts <= this_ts
        || this_ts < issuer.validity.not_before()
        || next_ts > issuer.validity.not_after()
    {
        return Err(IssueError::BadCrlWindow);
    }
    let mut revoked_certs = Vec::with_capacity(revoked.len());
    for r in revoked {
        if r.serial.is_empty() || r.serial.len() > 20 {
            return Err(IssueError::BadSerial);
        }
        revoked_certs.push(rcgen::RevokedCertParams {
            serial_number: SerialNumber::from_slice(&r.serial),
            revocation_time: x509_time(r.revoked_at)?.0,
            reason_code: r.reason.map(|reason| match reason {
                RevocationReason::KeyCompromise => rcgen::RevocationReason::KeyCompromise,
                RevocationReason::CaCompromise => rcgen::RevocationReason::CaCompromise,
                RevocationReason::Superseded => rcgen::RevocationReason::Superseded,
                RevocationReason::CessationOfOperation => {
                    rcgen::RevocationReason::CessationOfOperation
                }
            }),
            invalidity_date: None,
        });
    }
    let params = CertificateRevocationListParams {
        this_update: this_dt,
        next_update: next_dt,
        crl_number: SerialNumber::from(crl_number),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::PreSpecified(key_id(&issuer.public_key)),
    };
    let key = CaKey::new(signer, issuer.kid(), &issuer.public_key);
    let rc_issuer = rcgen::Issuer::new(issuer.issuer_params()?, &key);
    Ok(params
        .signed_by(&rc_issuer)
        .map_err(|e| key.error(&e))?
        .der()
        .to_vec())
}

/// Issuance failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueError {
    /// The signer does not hold the CA's key with the expected purpose.
    WrongPurpose {
        /// The purpose the operation needs.
        expected: KeyPurpose,
        /// The purpose the signer holds the key for, if it holds it.
        actual: Option<KeyPurpose>,
    },
    /// The issuing certificate is the wrong kind of CA for this operation.
    WrongIssuer {
        /// The kind needed.
        expected: KeyPurpose,
        /// The kind given.
        actual: KeyPurpose,
    },
    /// The subject key is the issuer's own key.
    SameKey,
    /// The subject key is not a P-384 key.
    UnsupportedSubjectKey,
    /// A CA name is empty, longer than [`MAX_NAME_LEN`], blank or has a control character.
    BadName,
    /// A server or relay certificate needs at least one DNS name.
    NoNames,
    /// More than [`MAX_DNS_NAMES`] DNS names.
    TooManyNames,
    /// The validity is not inside the issuer's validity.
    OutlivesIssuer,
    /// A device certificate longer than [`MAX_DEVICE_LIFETIME_DAYS`].
    LifetimeTooLong,
    /// A revocation list's window is empty or outside the issuer's validity.
    BadCrlWindow,
    /// A serial is empty or longer than 20 bytes.
    BadSerial,
    /// A time cannot be written in a certificate.
    TimeOutOfRange,
    /// The signer refused or failed.
    Signer(SignerError),
    /// The certificate could not be encoded.
    Encoding,
    /// A stored certificate could not be parsed or did not match the expected CA profile.
    InvalidCertificate(&'static str),
}

crate::impl_display_error!(IssueError {
    Self::WrongPurpose { expected, actual: Some(actual) } => "the signer holds this key as {actual}, not {expected}",
    Self::WrongPurpose { expected, actual: None } => "the signer does not hold the {expected} key",
    Self::WrongIssuer { expected, actual } => "this needs a {expected} certificate, not {actual}",
    Self::SameKey => "the subject key is the issuer's own key",
    Self::UnsupportedSubjectKey => "certificate keys must be P-384",
    Self::BadName => "a CA name is 1 to {MAX_NAME_LEN} characters, not blank, without control characters",
    Self::NoNames => "at least one DNS name is needed",
    Self::TooManyNames => "at most {MAX_DNS_NAMES} DNS names",
    Self::OutlivesIssuer => "the validity is not inside the issuer's",
    Self::LifetimeTooLong => "a device certificate lives at most {MAX_DEVICE_LIFETIME_DAYS} days",
    Self::BadCrlWindow => "the revocation list window is empty or outside the issuer's validity",
    Self::BadSerial => "a serial is 1 to 20 bytes",
    Self::TimeOutOfRange => "the time cannot be written in a certificate",
    Self::Signer(e) => "signing failed: {e}",
    Self::Encoding => "the certificate could not be encoded",
    Self::InvalidCertificate(reason) => "invalid CA certificate: {reason}",
});

struct SubjectKey<'a>(&'a PublicKey);

impl PublicKeyData for SubjectKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.raw()
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P384_SHA384
    }
}

struct CaKey<'a, S: ?Sized> {
    signer: &'a S,
    kid: Kid,
    public_key: &'a PublicKey,
    failure: Cell<Option<SignerError>>,
}

impl<'a, S: Signer + ?Sized> CaKey<'a, S> {
    const fn new(signer: &'a S, kid: Kid, public_key: &'a PublicKey) -> Self {
        Self {
            signer,
            kid,
            public_key,
            failure: Cell::new(None),
        }
    }

    fn error(&self, _e: &rcgen::Error) -> IssueError {
        self.failure
            .take()
            .map_or(IssueError::Encoding, IssueError::Signer)
    }
}

impl<S: Signer + ?Sized> PublicKeyData for CaKey<'_, S> {
    fn der_bytes(&self) -> &[u8] {
        self.public_key.raw()
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P384_SHA384
    }
}

impl<S: Signer + ?Sized> SigningKey for CaKey<'_, S> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.signer.sign_x509(&self.kid, msg).map_err(|e| {
            self.failure.set(Some(e));
            rcgen::Error::RemoteKeyError
        })
    }
}

fn held_key<S: Signer + ?Sized>(
    signer: &S,
    kid: &Kid,
    purpose: KeyPurpose,
) -> Result<PublicKey, IssueError> {
    match (signer.purpose(kid), signer.public_key(kid)) {
        (Some(p), Some(key)) if p == purpose => {
            p384(&key)?;
            Ok(key)
        }
        (actual, _) => Err(IssueError::WrongPurpose {
            expected: purpose,
            actual,
        }),
    }
}

fn p384(key: &PublicKey) -> Result<(), IssueError> {
    (key.key_type() == KeyType::P384)
        .then_some(())
        .ok_or(IssueError::UnsupportedSubjectKey)
}

fn key_id(key: &PublicKey) -> Vec<u8> {
    crypto::sha256(key.spki_der())
        .get(..20)
        .unwrap_or_default()
        .to_vec()
}

fn name(common_name: &str) -> Result<DistinguishedName, IssueError> {
    let chars = common_name.chars().count();
    if chars == 0
        || chars > MAX_NAME_LEN
        || common_name.trim().is_empty()
        || common_name.chars().any(char::is_control)
    {
        return Err(IssueError::BadName);
    }
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    Ok(dn)
}

fn ca_params(
    common_name: &str,
    subject_key: &PublicKey,
    path_len: u8,
) -> Result<CertificateParams, IssueError> {
    p384(subject_key)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = name(common_name)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = KeyIdMethod::PreSpecified(key_id(subject_key));
    Ok(params)
}

fn leaf_params(subject_key: &PublicKey) -> Result<CertificateParams, IssueError> {
    p384(subject_key)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.key_identifier_method = KeyIdMethod::PreSpecified(key_id(subject_key));
    Ok(params)
}

fn dns_sans(names: &[DnsName]) -> Result<Vec<SanType>, IssueError> {
    if names.is_empty() {
        return Err(IssueError::NoNames);
    }
    if names.len() > MAX_DNS_NAMES {
        return Err(IssueError::TooManyNames);
    }
    names
        .iter()
        .map(|n| {
            n.as_str()
                .try_into()
                .map(SanType::DnsName)
                .map_err(|_| IssueError::Encoding)
        })
        .collect()
}

fn urn(kind: &str, id: &str) -> Result<SanType, IssueError> {
    format!("urn:palisade:{kind}:{id}")
        .try_into()
        .map(SanType::URI)
        .map_err(|_| IssueError::Encoding)
}

fn x509_time(t: Timestamp) -> Result<(OffsetDateTime, Timestamp), IssueError> {
    let seconds = t.unix_micros().div_euclid(MICROS_PER_SECOND);
    let dt =
        OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| IssueError::TimeOutOfRange)?;
    let rounded = seconds
        .checked_mul(MICROS_PER_SECOND)
        .and_then(Timestamp::from_unix_micros)
        .ok_or(IssueError::TimeOutOfRange)?;
    Ok((dt, rounded))
}

fn set_validity(
    params: &mut CertificateParams,
    validity: Validity,
) -> Result<Validity, IssueError> {
    let (not_before, nb) = x509_time(validity.not_before())?;
    let (not_after, na) = x509_time(validity.not_after())?;
    params.not_before = not_before;
    params.not_after = not_after;
    Validity::new(nb, na).map_err(|_| IssueError::TimeOutOfRange)
}

fn set_serial(params: &mut CertificateParams) -> Result<Vec<u8>, IssueError> {
    let mut serial = [0u8; 16];
    Rng::new()
        .fill(&mut serial)
        .map_err(|e| IssueError::Signer(SignerError::Failed(e.0)))?;
    if let Some(first) = serial.first_mut() {
        *first = (*first & 0x7f) | 0x40;
    }
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    Ok(serial.to_vec())
}

struct DerTlv<'a> {
    tag: u8,
    tlv: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, rest) = rest.split_first()?;
    let (header_len, value_len) = if len_byte & 0x80 == 0 {
        (2usize, usize::from(len_byte))
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let mut val = 0usize;
        for &b in rest.get(..count)? {
            val = val.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (2usize.checked_add(count)?, val)
    };
    let total = header_len.checked_add(value_len)?;
    let tlv = input.get(..total)?;
    Some(DerTlv {
        tag,
        tlv,
        value: tlv.get(header_len..)?,
        rest: input.get(total..)?,
    })
}

fn extract_cert_spki(cert_der: &[u8]) -> Option<&[u8]> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return None;
    }
    let tbs = read_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cur = tbs.value;
    if cur.first() == Some(&0xA0) {
        cur = read_der_tlv(cur)?.rest;
    }
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let field = read_der_tlv(cur)?;
        if field.tag != expected_tag {
            return None;
        }
        cur = field.rest;
    }
    let spki = read_der_tlv(cur)?;
    (spki.tag == 0x30).then_some(spki.tlv)
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let nib = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    pairs
        .iter()
        .map(|&[h, l]| Some((nib(h)? << 4) | nib(l)?))
        .collect()
}
