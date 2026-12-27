//! Strict DER X.509 certificate parser extracting plain-data attributes for signer rules.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use serde::{Serialize, Serializer};

use super::asn1::{self, Asn1Error, Asn1ErrorKind, ObjectId, Tlv, oid, read_oid, tag};
use super::crypto::{self, Verified};
use super::eku::Eku;
use super::pkcs7::{self, CertKey};
use super::signature::{
    DigestAlgorithm, KeyAlgorithm, SignatureAlgorithm, SignatureError, Unsupported,
};
use super::verify;
use crate::hash::{AlgorithmSet, HashAlgorithm, hash_bytes};

/// Why a certificate could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CertificateError {
    /// Invalid DER encoding or structure.
    Asn1(Asn1Error),
    /// Certificate version is not v1, v2, or v3.
    UnsupportedVersion(u32),
    /// Field disallowed by the certificate's version (extensions before v3, unique IDs in v1).
    FieldNotAllowed,
    /// An extension appears more than once (RFC 5280, 4.2).
    DuplicateExtension(ObjectId),
    /// Outer `signatureAlgorithm` differs from the TBS `signature` field.
    SignatureAlgorithmMismatch,
    /// Invalid or disallowed algorithm parameters.
    AlgorithmParameters,
}

crate::impl_display_error!(CertificateError => {
    Self::Asn1(e) => "invalid DER: {e}";
    Self::UnsupportedVersion(v) => "unsupported certificate version {v}";
    Self::FieldNotAllowed => "a field the certificate version does not allow";
    Self::DuplicateExtension(o) => "extension {o} appears twice";
    Self::SignatureAlgorithmMismatch => "signatureAlgorithm differs from the TBS signature field";
    Self::AlgorithmParameters => "invalid algorithm parameters";
});

asn1::impl_from_asn1!(CertificateError);

impl From<SignatureError> for CertificateError {
    fn from(e: SignatureError) -> Self {
        match e {
            SignatureError::Asn1(e) => Self::Asn1(e),
            _ => Self::AlgorithmParameters,
        }
    }
}

type Result<T> = std::result::Result<T, CertificateError>;

/// Typed distinguished name attribute components matched by signer rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AttributeKind {
    /// `CN`, 2.5.4.3.
    CommonName,
    /// `SN`, 2.5.4.4 (surname).
    Surname,
    /// `serialNumber`, 2.5.4.5.
    SerialNumber,
    /// `C`, 2.5.4.6.
    Country,
    /// `L`, 2.5.4.7.
    Locality,
    /// `S` or `ST`, 2.5.4.8.
    State,
    /// `STREET`, 2.5.4.9.
    Street,
    /// `O`, 2.5.4.10.
    Organization,
    /// `OU`, 2.5.4.11.
    OrganizationalUnit,
    /// `T`, 2.5.4.12.
    Title,
    /// `businessCategory`, 2.5.4.15.
    BusinessCategory,
    /// `PostalCode`, 2.5.4.17.
    PostalCode,
    /// `G`, 2.5.4.42.
    GivenName,
    /// `I`, 2.5.4.43.
    Initials,
    /// `E`, 1.2.840.113549.1.9.1.
    Email,
    /// `DC`, 0.9.2342.19200300.100.1.25.
    DomainComponent,
    /// `jurisdictionL`, 1.3.6.1.4.1.311.60.2.1.1 (EV).
    JurisdictionLocality,
    /// `jurisdictionST`, 1.3.6.1.4.1.311.60.2.1.2 (EV).
    JurisdictionState,
    /// `jurisdictionC`, 1.3.6.1.4.1.311.60.2.1.3 (EV).
    JurisdictionCountry,
}

type AttrRow = (
    AttributeKind,
    &'static [u8],
    Option<&'static str>,
    Option<&'static str>,
);

impl AttributeKind {
    const TABLE: [AttrRow; 19] = [
        (
            Self::CommonName,
            oid::AT_COMMON_NAME,
            Some("CN"),
            Some("CN"),
        ),
        (Self::Surname, oid::AT_SURNAME, Some("SN"), None),
        (
            Self::SerialNumber,
            oid::AT_SERIAL_NUMBER,
            Some("SERIALNUMBER"),
            None,
        ),
        (Self::Country, oid::AT_COUNTRY, Some("C"), Some("C")),
        (Self::Locality, oid::AT_LOCALITY, Some("L"), Some("L")),
        (Self::State, oid::AT_STATE, Some("S"), Some("ST")),
        (Self::Street, oid::AT_STREET, Some("STREET"), Some("STREET")),
        (
            Self::Organization,
            oid::AT_ORGANIZATION,
            Some("O"),
            Some("O"),
        ),
        (
            Self::OrganizationalUnit,
            oid::AT_ORGANIZATIONAL_UNIT,
            Some("OU"),
            Some("OU"),
        ),
        (Self::Title, oid::AT_TITLE, Some("T"), None),
        (
            Self::BusinessCategory,
            oid::AT_BUSINESS_CATEGORY,
            None,
            None,
        ),
        (
            Self::PostalCode,
            oid::AT_POSTAL_CODE,
            Some("PostalCode"),
            None,
        ),
        (Self::GivenName, oid::AT_GIVEN_NAME, Some("G"), None),
        (Self::Initials, oid::AT_INITIALS, Some("I"), None),
        (Self::Email, oid::AT_EMAIL, Some("E"), None),
        (
            Self::DomainComponent,
            oid::AT_DOMAIN_COMPONENT,
            Some("DC"),
            Some("DC"),
        ),
        (
            Self::JurisdictionLocality,
            oid::AT_JURISDICTION_LOCALITY,
            None,
            None,
        ),
        (
            Self::JurisdictionState,
            oid::AT_JURISDICTION_STATE,
            None,
            None,
        ),
        (
            Self::JurisdictionCountry,
            oid::AT_JURISDICTION_COUNTRY,
            None,
            None,
        ),
    ];

    fn from_oid(id: &[u8]) -> Option<Self> {
        Self::TABLE
            .iter()
            .find(|(_, o, _, _)| *o == id)
            .map(|(k, _, _, _)| *k)
    }

    /// Label OS tooling uses in a rendered DN (`None` when rendered as `OID.<dotted>`).
    #[must_use]
    pub fn os_label(self) -> Option<&'static str> {
        Self::TABLE
            .iter()
            .find(|(k, _, _, _)| *k == self)
            .and_then(|(_, _, l, _)| *l)
    }

    fn rfc4514_label(self) -> Option<&'static str> {
        Self::TABLE
            .iter()
            .find(|(k, _, _, _)| *k == self)
            .and_then(|(_, _, _, l)| *l)
    }
}

/// One attribute of a distinguished name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NameAttribute {
    /// Attribute type OID.
    pub oid: ObjectId,
    /// Typed component if recognized.
    pub kind: Option<AttributeKind>,
    /// Decoded value (control chars preserved; non-string DER shown as `#<hex>`).
    pub value: String,
    /// `true` when decoding was lossy or non-string; unsafe for identity matching.
    pub lossy: bool,
}

impl NameAttribute {
    /// Whether the value is an exact, non-blank, control-free decoding safe for identity matching.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.lossy && !self.value.trim().is_empty() && !self.value.chars().any(char::is_control)
    }
}

/// A distinguished name (`subject` or `issuer`) as ordered RDNs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DistinguishedName {
    /// Raw DER `Name` bytes (tag and length included), used for exact comparison.
    #[serde(serialize_with = "serialize_hex")]
    pub der: Vec<u8>,
    /// RDNs in encoded order; multi-valued RDNs hold multiple attributes.
    pub rdns: Vec<Vec<NameAttribute>>,
    /// OS-rendered canonical DN string (RDNs in reverse encoded order).
    pub canonical: String,
}

crate::impl_display!(DistinguishedName => { Self { canonical, .. } => "{canonical}" });

impl DistinguishedName {
    /// Every attribute, in encoded order.
    pub fn attributes(&self) -> impl Iterator<Item = &NameAttribute> {
        self.rdns.iter().flatten()
    }

    /// Every attribute of `kind`, in encoded order.
    pub fn values(&self, kind: AttributeKind) -> impl Iterator<Item = &NameAttribute> {
        self.attributes().filter(move |a| a.kind == Some(kind))
    }

    /// First attribute of `kind`, in encoded order.
    #[must_use]
    pub fn first(&self, kind: AttributeKind) -> Option<&NameAttribute> {
        self.values(kind).next()
    }

    /// First `CN` value.
    #[must_use]
    pub fn common_name(&self) -> Option<&str> {
        self.first(AttributeKind::CommonName)
            .map(|a| a.value.as_str())
    }

    /// First `O` value.
    #[must_use]
    pub fn organization(&self) -> Option<&str> {
        self.first(AttributeKind::Organization)
            .map(|a| a.value.as_str())
    }

    /// Renders RDNs in OS tooling format (reverse encoded order, `, ` / ` + `, quoted specials).
    #[must_use]
    pub fn render(rdns: &[Vec<NameAttribute>]) -> String {
        format_rdns(
            rdns,
            ", ",
            " + ",
            "OID.",
            AttributeKind::os_label,
            push_quoted,
        )
    }

    /// Value of the sole clean attribute of `kind`, or `None` if absent, ambiguous, or unclean.
    #[must_use]
    pub fn single(&self, kind: AttributeKind) -> Option<&str> {
        let mut values = self.values(kind);
        let first = values.next()?;
        (values.next().is_none() && first.is_clean()).then_some(first.value.as_str())
    }

    /// Renders the name per RFC 4514, or `None` if empty or any attribute is lossy/has controls.
    #[must_use]
    pub fn rfc4514(&self) -> Option<String> {
        if self.rdns.is_empty()
            || self
                .attributes()
                .any(|a| a.lossy || a.value.chars().any(char::is_control))
        {
            return None;
        }
        Some(format_rdns(
            &self.rdns,
            ",",
            "+",
            "",
            AttributeKind::rfc4514_label,
            push_rfc4514_escaped,
        ))
    }
}

fn format_rdns(
    rdns: &[Vec<NameAttribute>],
    rdn_sep: &str,
    atv_sep: &str,
    oid_prefix: &str,
    label_fn: fn(AttributeKind) -> Option<&'static str>,
    push_val: fn(&mut String, &str),
) -> String {
    let mut out = String::new();
    for (i, rdn) in rdns.iter().rev().enumerate() {
        if i > 0 {
            out.push_str(rdn_sep);
        }
        for (j, attr) in rdn.iter().enumerate() {
            if j > 0 {
                out.push_str(atv_sep);
            }
            match attr.kind.and_then(label_fn) {
                Some(label) => out.push_str(label),
                None => {
                    out.push_str(oid_prefix);
                    out.push_str(&attr.oid.to_string());
                }
            }
            out.push('=');
            push_val(&mut out, &attr.value);
        }
    }
    out
}

fn push_rfc4514_escaped(out: &mut String, value: &str) {
    let last = value.chars().count().saturating_sub(1);
    for (i, c) in value.chars().enumerate() {
        let special = matches!(c, '"' | '+' | ',' | ';' | '<' | '>' | '\\')
            || (i == 0 && matches!(c, '#' | ' '))
            || (i == last && c == ' ');
        if special {
            out.push('\\');
        }
        out.push(c);
    }
}

fn push_quoted(out: &mut String, value: &str) {
    let needs_quotes = value.is_empty()
        || value.starts_with(' ')
        || value.ends_with(' ')
        || value.chars().any(|c| {
            matches!(
                c,
                ',' | '+' | '=' | '"' | '<' | '>' | '#' | ';' | '\n' | '\r'
            )
        });
    if needs_quotes {
        out.push('"');
        for c in value.chars() {
            if c == '"' {
                out.push('"');
            }
            out.push(c);
        }
        out.push('"');
    } else {
        out.push_str(value);
    }
}

/// The `basicConstraints` extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct BasicConstraints {
    /// `cA`: subject may issue certificates.
    pub ca: bool,
    /// `pathLenConstraint`: maximum non-self-issued intermediate CAs that may follow.
    pub path_len: Option<u32>,
}

/// The `keyUsage` extension bitmask (ASN.1 bit 0 is MSB `0x8000`); serialized as usage names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyUsage(pub u16);

impl KeyUsage {
    /// Usage names in ASN.1 bit order.
    pub const NAMES: [&'static str; 9] = [
        "digital_signature",
        "non_repudiation",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
        "encipher_only",
        "decipher_only",
    ];
    /// `digitalSignature` (bit 0).
    pub const DIGITAL_SIGNATURE: u16 = 0x8000;
    /// `keyCertSign` (bit 5).
    pub const KEY_CERT_SIGN: u16 = 0x0400;
    /// `cRLSign` (bit 6).
    pub const CRL_SIGN: u16 = 0x0200;

    /// Whether every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u16) -> bool {
        self.0 & mask == mask
    }

    /// Names of set usages (bits 0..=8) in bit order.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMES
            .iter()
            .enumerate()
            .filter(move |(i, _)| self.0 & (0x8000_u16 >> i) != 0)
            .map(|(_, name)| *name)
    }
}

impl Serialize for KeyUsage {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_seq(self.names())
    }
}

impl Serialize for ObjectId {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// Plain-data summary of one X.509 certificate for signer rules and reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertSummary {
    /// Certificate version (1, 2, or 3).
    pub version: u8,
    /// Canonical serial number in lowercase hex (leading zero bytes stripped; `"00"` for zero).
    pub serial: String,
    /// Subject distinguished name.
    pub subject: DistinguishedName,
    /// Issuer distinguished name.
    pub issuer: DistinguishedName,
    /// `notBefore` in Unix seconds (UTC).
    pub not_before: i64,
    /// `notAfter` in Unix seconds (UTC).
    pub not_after: i64,
    /// Algorithm used to sign this certificate.
    pub sig_alg: SignatureAlgorithm,
    /// Subject public key algorithm.
    pub public_key_alg: KeyAlgorithm,
    /// Key size in bits (RSA modulus or EC curve size).
    pub key_bits: Option<u32>,
    /// SHA-1 thumbprint of the full DER certificate.
    pub sha1_thumbprint: String,
    /// SHA-256 thumbprint of the full DER certificate.
    pub sha256_thumbprint: String,
    /// SHA-256 of the DER `subjectPublicKeyInfo`.
    pub spki_sha256: String,
    /// Hash of DER `tbsCertificate` under [`Self::sig_alg`]'s SHA digest, if applicable.
    pub tbs_hash: Option<String>,
    /// Digest algorithm used for [`Self::tbs_hash`].
    pub tbs_hash_alg: Option<DigestAlgorithm>,
    /// SHA-256 of DER `tbsCertificate`.
    pub tbs_hash_sha256: String,
    /// `subjectKeyIdentifier` extension (lowercase hex).
    pub subject_key_id: Option<String>,
    /// `authorityKeyIdentifier` keyIdentifier (lowercase hex).
    pub authority_key_id: Option<String>,
    /// `basicConstraints` extension.
    pub basic_constraints: Option<BasicConstraints>,
    /// `keyUsage` extension.
    pub key_usage: Option<KeyUsage>,
    /// `extKeyUsage` OIDs in encoded order (`None` if absent).
    pub extended_key_usage: Option<Vec<Eku>>,
    /// Policy OIDs from `certificatePolicies`.
    pub certificate_policies: Vec<ObjectId>,
    /// Full-name URIs from `cRLDistributionPoints`.
    pub crl_distribution_points: Vec<String>,
    /// OCSP URIs from `authorityInfoAccess`.
    pub ocsp_urls: Vec<String>,
    /// `caIssuers` URIs from `authorityInfoAccess`.
    pub ca_issuers_urls: Vec<String>,
    /// Whether subject equals issuer and the signature verifies with its own key.
    pub is_self_signed: bool,
    /// Critical extensions not processed by this crate (disqualifies cert from chains).
    pub unhandled_critical_extensions: Vec<ObjectId>,
    /// Full DER certificate bytes (serialized as base64).
    #[serde(serialize_with = "serialize_base64")]
    pub der: Vec<u8>,
}

impl CertSummary {
    /// Parses one exact DER certificate.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        parse_within(der, &mut Budget::new(1))
    }

    /// Encodes the certificate in PEM format (64-char base64 lines).
    #[must_use]
    pub fn pem(&self) -> String {
        let body = base64(&self.der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in body.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    /// Whether `extKeyUsage` explicitly lists `eku`.
    #[must_use]
    pub fn has_eku(&self, eku: &ObjectId) -> bool {
        self.extended_key_usage
            .as_ref()
            .is_some_and(|list| list.iter().any(|e| e.oid == *eku))
    }

    /// Whether this certificate permits `eku` (no EKU extension, or lists `eku` / `anyExtendedKeyUsage`).
    #[must_use]
    pub fn permits_eku(&self, eku: &ObjectId) -> bool {
        self.extended_key_usage.as_ref().is_none_or(|list| {
            list.iter()
                .any(|e| e.oid == *eku || e.oid.as_bytes() == super::eku::ANY.oid)
        })
    }
}

pub(crate) fn serialize_hex<S: Serializer>(
    bytes: &[u8],
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&hex(bytes))
}

fn serialize_base64<S: Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&base64(bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for n in [b >> 4, b & 0x0f] {
            out.push(char::from(
                DIGITS.get(usize::from(n)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

/// Formats an ASN.1 `INTEGER` serial's content octets as canonical lowercase hex:
/// leading `0x00` bytes (including DER positive-sign padding and non-minimal zeros)
/// are stripped while retaining `"00"` for zero.
pub(crate) fn canonical_serial_hex(bytes: &[u8]) -> String {
    let mut slice = bytes;
    while slice.len() > 1 && slice.first() == Some(&0) {
        slice = slice.get(1..).unwrap_or_default();
    }
    hex(slice)
}

/// Canonicalizes a hex serial string to lowercase with leading zero bytes stripped,
/// retaining `"00"` for zero (so `"0080ab"`, `"80AB"`, and `"80ab"` all normalize to `"80ab"`).
pub(crate) fn canonicalize_serial_str(serial: &str) -> String {
    let lower = serial.to_ascii_lowercase();
    if lower.is_empty() || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return lower;
    }
    let trimmed = lower.trim_start_matches('0');
    if trimmed.is_empty() {
        "00".to_owned()
    } else if trimmed.len().is_multiple_of(2) {
        trimmed.to_owned()
    } else {
        let mut out = String::with_capacity(trimmed.len() + 1);
        out.push('0');
        out.push_str(trimmed);
        out
    }
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sextet = |v: u32| char::from(TABLE.get((v & 0x3f) as usize).copied().unwrap_or(b'A'));
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let v = (b(0) << 16) | (b(1) << 8) | b(2);
        out.push(sextet(v >> 18));
        out.push(sextet(v >> 12));
        out.push(if chunk.len() > 1 { sextet(v >> 6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(v) } else { '=' });
    }
    out
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Raw<'a> {
    pub tbs: &'a [u8],
    pub signature: &'a [u8],
    pub key: Option<CertKey<'a>>,
}

struct Walked<'a> {
    raw: Raw<'a>,
    version: u32,
    serial: &'a [u8],
    sig_alg: Tlv<'a>,
    issuer: Tlv<'a>,
    not_before: i64,
    not_after: i64,
    subject: Tlv<'a>,
    spki: &'a [u8],
    key_alg: KeyAlgorithm,
    key_bits: Option<u32>,
    extensions: Option<Tlv<'a>>,
}

fn walk(der: &[u8]) -> Result<Walked<'_>> {
    let cert = asn1::single(der, 0, tag::SEQUENCE)?;
    let mut c = cert.reader();
    let tbs = c.read(tag::SEQUENCE)?;
    let outer_alg = c.read(tag::SEQUENCE)?;
    let signature = asn1::bit_string_octets(&c.read(tag::BIT_STRING)?)?;
    c.finish()?;

    let mut t = tbs.reader();
    let version = match t.read_optional(tag::context_cons(0))? {
        Some(explicit) => {
            let mut v = explicit.reader();
            let n = asn1::read_small_uint(&mut v)?;
            v.finish()?;
            if n == 0 {
                return Err(explicit.error(Asn1ErrorKind::InvalidValue).into());
            }
            n
        }
        None => 0,
    };
    if version > 2 {
        return Err(CertificateError::UnsupportedVersion(
            version.saturating_add(1),
        ));
    }
    let serial = asn1::integer_bytes(&t.read(tag::INTEGER)?)?;
    let sig_alg = t.read(tag::SEQUENCE)?;
    if sig_alg.raw != outer_alg.raw {
        return Err(CertificateError::SignatureAlgorithmMismatch);
    }
    let issuer = t.read(tag::SEQUENCE)?;
    let mut v = t.read(tag::SEQUENCE)?.reader();
    let not_before = asn1::time(&v.read_any()?)?;
    let not_after = asn1::time(&v.read_any()?)?;
    v.finish()?;
    let subject = t.read(tag::SEQUENCE)?;
    let spki = t.read(tag::SEQUENCE)?;
    for unique_id in [tag::context_prim(1), tag::context_prim(2)] {
        if let Some(id) = t.read_optional(unique_id)? {
            if version == 0 {
                return Err(CertificateError::FieldNotAllowed);
            }
            implicit_bit_string(&id)?;
        }
    }
    let extensions = match t.read_optional(tag::context_cons(3))? {
        Some(explicit) if version == 2 => Some(explicit.inner(tag::SEQUENCE)?),
        Some(_) => return Err(CertificateError::FieldNotAllowed),
        None => None,
    };
    t.finish()?;
    let (key_alg, key_bits, key) = pkcs7::parse_spki(&spki)?;
    Ok(Walked {
        raw: Raw {
            tbs: tbs.raw,
            signature,
            key,
        },
        version,
        serial,
        sig_alg,
        issuer,
        not_before,
        not_after,
        subject,
        spki: spki.raw,
        key_alg,
        key_bits,
        extensions,
    })
}

fn implicit_bit_string(tlv: &Tlv<'_>) -> Result<()> {
    let invalid = || CertificateError::Asn1(tlv.error(Asn1ErrorKind::InvalidValue));
    let (unused, rest) = tlv.content.split_first().ok_or_else(invalid)?;
    match (unused, rest.last()) {
        (0, _) => Ok(()),
        (1..=7, Some(last)) if last & ((1_u8 << unused) - 1) == 0 => Ok(()),
        _ => Err(invalid()),
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Budget {
    left: usize,
    used: usize,
    pub exhausted: bool,
}

impl Budget {
    pub const fn new(checks: usize) -> Self {
        Self {
            left: checks,
            used: 0,
            exhausted: false,
        }
    }

    pub fn take(&mut self) -> bool {
        if self.left == 0 {
            self.exhausted = true;
            false
        } else {
            self.left -= 1;
            self.used += 1;
            true
        }
    }

    pub const fn used(&self) -> usize {
        self.used
    }

    pub const fn left(&self) -> usize {
        self.left
    }

    pub fn absorb(&mut self, inner: &Self) {
        let n = inner.used.min(self.left);
        self.left -= n;
        self.used += n;
        self.exhausted |= inner.exhausted;
    }
}

pub(crate) fn split(der: &[u8]) -> Result<Raw<'_>> {
    walk(der).map(|w| w.raw)
}

pub(crate) fn check_signed_by(
    child: &Raw<'_>,
    alg: &SignatureAlgorithm,
    issuer: &Raw<'_>,
    issuer_key_alg: &KeyAlgorithm,
) -> Verified {
    let Some(digest) = signature_digest(alg) else {
        return Verified::Unsupported(Unsupported::SignatureAlgorithm(alg.clone()));
    };
    let scheme = match verify::scheme(alg, digest) {
        Ok(scheme) => scheme,
        Err(why) => return Verified::Unsupported(why),
    };
    let Some(key) = issuer.key.map(CertKey::to_public_key) else {
        return Verified::Unsupported(Unsupported::KeyAlgorithm(issuer_key_alg.clone()));
    };
    crypto::verify(scheme, key, child.tbs, child.signature)
}

pub(crate) fn verify_tbs(
    tbs: &[u8],
    signature: &[u8],
    alg: &SignatureAlgorithm,
    issuer: &CertSummary,
) -> Verified {
    if let Some(d) = signature_digest(alg).filter(|d| d.is_broken()) {
        return Verified::Unsupported(Unsupported::WeakAlgorithm(d));
    }
    let Ok(issuer_raw) = split(&issuer.der) else {
        return Verified::Invalid;
    };
    let child = Raw {
        tbs,
        signature,
        key: None,
    };
    check_signed_by(&child, alg, &issuer_raw, &issuer.public_key_alg)
}

pub(crate) fn verify_cert(child: &CertSummary, issuer: &CertSummary) -> Verified {
    if let Some(d) = signature_digest(&child.sig_alg).filter(|d| d.is_broken()) {
        return Verified::Unsupported(Unsupported::WeakAlgorithm(d));
    }
    let (Ok(c), Ok(i)) = (split(&child.der), split(&issuer.der)) else {
        return Verified::Invalid;
    };
    check_signed_by(&c, &child.sig_alg, &i, &issuer.public_key_alg)
}

pub(crate) fn parse_within(der: &[u8], budget: &mut Budget) -> Result<CertSummary> {
    let w = walk(der)?;
    let sig_alg = signature_algorithm(&w.sig_alg)?;
    let issuer = parse_name(&w.issuer)?;
    let subject = parse_name(&w.subject)?;
    let (public_key_alg, key_bits) = (w.key_alg.clone(), w.key_bits);
    let mut ext = Extensions::default();
    if let Some(list) = &w.extensions {
        parse_extensions(list, &mut ext)?;
    }

    let thumbprints = hash_bytes(der, AlgorithmSet::SHA1 | AlgorithmSet::SHA256);
    let hex_of = |hashes: &crate::hash::FlatHashes, alg: HashAlgorithm| {
        hashes.get(alg).map(ToString::to_string).unwrap_or_default()
    };
    let tbs_hash_alg =
        signature_digest(&sig_alg).filter(|d| matches!(d, DigestAlgorithm::Sha1) || d.is_sha2());
    let own = tbs_hash_alg.and_then(DigestAlgorithm::hash_algorithm);
    let mut tbs_set = AlgorithmSet::SHA256;
    if let Some(alg) = own {
        tbs_set.insert(alg);
    }
    let tbs_hashes = hash_bytes(w.raw.tbs, tbs_set);
    let is_self_signed = subject.der == issuer.der
        && budget.take()
        && check_signed_by(&w.raw, &sig_alg, &w.raw, &public_key_alg) == Verified::Valid;

    Ok(CertSummary {
        version: u8::try_from(w.version.saturating_add(1)).unwrap_or(u8::MAX),
        serial: canonical_serial_hex(w.serial),
        subject,
        issuer,
        not_before: w.not_before,
        not_after: w.not_after,
        sig_alg,
        public_key_alg,
        key_bits,
        sha1_thumbprint: hex_of(&thumbprints, HashAlgorithm::Sha1),
        sha256_thumbprint: hex_of(&thumbprints, HashAlgorithm::Sha256),
        spki_sha256: hex_of(
            &hash_bytes(w.spki, AlgorithmSet::SHA256),
            HashAlgorithm::Sha256,
        ),
        tbs_hash: own.map(|alg| hex_of(&tbs_hashes, alg)),
        tbs_hash_alg,
        tbs_hash_sha256: hex_of(&tbs_hashes, HashAlgorithm::Sha256),
        subject_key_id: ext.subject_key_id,
        authority_key_id: ext.authority_key_id,
        basic_constraints: ext.basic_constraints,
        key_usage: ext.key_usage,
        extended_key_usage: ext.extended_key_usage,
        certificate_policies: ext.certificate_policies,
        crl_distribution_points: ext.crl_distribution_points,
        ocsp_urls: ext.ocsp_urls,
        ca_issuers_urls: ext.ca_issuers_urls,
        is_self_signed,
        unhandled_critical_extensions: ext.unhandled_critical,
        der: der.to_vec(),
    })
}

pub(crate) fn signature_digest(alg: &SignatureAlgorithm) -> Option<DigestAlgorithm> {
    match alg {
        SignatureAlgorithm::RsaPkcs1(d) | SignatureAlgorithm::Ecdsa(d) => Some(*d),
        SignatureAlgorithm::RsaPss { digest, .. } => Some(*digest),
        _ => None,
    }
}

pub(crate) fn signature_algorithm(id: &Tlv<'_>) -> Result<SignatureAlgorithm> {
    let mut r = id.reader();
    let alg = read_oid(&mut r)?;
    let params = (!r.is_empty()).then(|| r.read_any()).transpose()?;
    r.finish()?;
    if let Some(p) = &params {
        asn1::validate(p)?;
    }
    let null_or_absent = params
        .as_ref()
        .is_none_or(|p| p.tag == tag::NULL && p.content.is_empty());
    if let Some(sa) = pkcs7::sig_oid_alg(alg) {
        let ok = match sa {
            SignatureAlgorithm::RsaPkcs1(_) => null_or_absent,
            _ => params.is_none(),
        };
        return if ok {
            Ok(sa)
        } else {
            Err(CertificateError::AlgorithmParameters)
        };
    }
    match alg {
        oid::RSASSA_PSS => Ok(pkcs7::parse_pss_params(params.as_ref())?
            .unwrap_or_else(|| SignatureAlgorithm::Other(ObjectId::from_der(alg)))),
        oid::ED25519 | oid::ED448 if params.is_some() => Err(CertificateError::AlgorithmParameters),
        oid::ED25519 => Ok(SignatureAlgorithm::Ed25519),
        oid::ED448 => Ok(SignatureAlgorithm::Ed448),
        other => Ok(SignatureAlgorithm::Other(ObjectId::from_der(other))),
    }
}

pub(crate) fn parse_name(name: &Tlv<'_>) -> Result<DistinguishedName> {
    let mut rdns = Vec::new();
    let mut r = name.reader();
    while !r.is_empty() {
        let set = r.read(tag::SET)?;
        let mut s = set.reader();
        if s.is_empty() {
            return Err(set.error(Asn1ErrorKind::InvalidValue).into());
        }
        let mut rdn = Vec::new();
        while !s.is_empty() {
            let mut a = s.read(tag::SEQUENCE)?.reader();
            let id = read_oid(&mut a)?;
            let value = a.read_any()?;
            a.finish()?;
            asn1::validate(&value)?;
            let (text, lossy) = match asn1::x509_text(&value)? {
                Some(d) => (d.text, d.lossy),
                None => (format!("#{}", hex(value.raw)), true),
            };
            rdn.push(NameAttribute {
                oid: ObjectId::from_der(id),
                kind: AttributeKind::from_oid(id),
                value: text,
                lossy,
            });
        }
        rdns.push(rdn);
    }
    Ok(DistinguishedName {
        der: name.raw.to_vec(),
        canonical: DistinguishedName::render(&rdns),
        rdns,
    })
}

#[derive(Default)]
struct Extensions {
    subject_key_id: Option<String>,
    authority_key_id: Option<String>,
    basic_constraints: Option<BasicConstraints>,
    key_usage: Option<KeyUsage>,
    extended_key_usage: Option<Vec<Eku>>,
    certificate_policies: Vec<ObjectId>,
    crl_distribution_points: Vec<String>,
    ocsp_urls: Vec<String>,
    ca_issuers_urls: Vec<String>,
    unhandled_critical: Vec<ObjectId>,
}

fn parse_extensions(list: &Tlv<'_>, ext: &mut Extensions) -> Result<()> {
    let mut l = list.reader();
    if l.is_empty() {
        return Err(list.error(Asn1ErrorKind::InvalidValue).into());
    }
    let mut seen = HashSet::new();
    let mut critical_app_policies = None;
    while !l.is_empty() {
        let (id, critical, value) = asn1::read_extension(&mut l)?;
        if !seen.insert(id) {
            return Err(CertificateError::DuplicateExtension(ObjectId::from_der(id)));
        }
        if critical && id == oid::MS_APPLICATION_POLICIES {
            critical_app_policies = Some(value);
            continue;
        }
        if !parse_extension(id, &value, ext)? && critical {
            ext.unhandled_critical.push(ObjectId::from_der(id));
        }
    }
    if let Some(policies) = critical_app_policies
        && !application_policies_match_eku(&policies, ext.extended_key_usage.as_deref())?
    {
        ext.unhandled_critical
            .push(ObjectId::from_der(oid::MS_APPLICATION_POLICIES));
    }
    Ok(())
}

fn application_policies_match_eku(value: &Tlv<'_>, eku: Option<&[Eku]>) -> Result<bool> {
    let Some(eku) = eku else { return Ok(false) };
    let mut remaining: HashSet<_> = eku.iter().map(|u| u.oid.as_bytes()).collect();
    if remaining.contains(super::eku::ANY.oid) {
        return Ok(false);
    }
    let mut policies = value.inner(tag::SEQUENCE)?.reader();
    while !policies.is_empty() {
        let mut policy = policies.read(tag::SEQUENCE)?.reader();
        if !remaining.remove(read_oid(&mut policy)?) || !policy.is_empty() {
            return Ok(false);
        }
    }
    Ok(remaining.is_empty())
}

fn parse_extension(id: &[u8], value: &Tlv<'_>, ext: &mut Extensions) -> Result<bool> {
    match id {
        oid::SUBJECT_KEY_IDENTIFIER => {
            ext.subject_key_id = Some(hex(value.inner(tag::OCTET_STRING)?.content));
        }
        oid::AUTHORITY_KEY_IDENTIFIER => {
            let mut r = value.inner(tag::SEQUENCE)?.reader();
            if let Some(key_id) = r.read_optional(tag::context_prim(0))? {
                ext.authority_key_id = Some(hex(key_id.content));
            }
            if let Some(names) = r.read_optional(tag::context_cons(1))? {
                asn1::validate(&names)?;
            }
            if let Some(serial) = r.read_optional(tag::context_prim(2))?
                && serial.content.is_empty()
            {
                return Err(serial.error(Asn1ErrorKind::InvalidValue).into());
            }
            r.finish()?;
        }
        oid::BASIC_CONSTRAINTS => {
            let mut r = value.inner(tag::SEQUENCE)?.reader();
            let ca = match r.read_optional(tag::BOOLEAN)? {
                Some(flag) if asn1::boolean(&flag)? => true,
                Some(flag) => return Err(flag.error(Asn1ErrorKind::InvalidValue).into()),
                None => false,
            };
            let path_len = if r.peek_tag() == Some(tag::INTEGER) {
                Some(asn1::read_small_uint(&mut r)?)
            } else {
                None
            };
            r.finish()?;
            ext.basic_constraints = Some(BasicConstraints { ca, path_len });
        }
        oid::KEY_USAGE => {
            ext.key_usage = Some(KeyUsage(asn1::bit_string_flags16(
                &value.inner(tag::BIT_STRING)?,
            )?));
        }
        oid::EXT_KEY_USAGE => {
            let seq = value.inner(tag::SEQUENCE)?;
            let mut r = seq.reader();
            if r.is_empty() {
                return Err(seq.error(Asn1ErrorKind::InvalidValue).into());
            }
            let mut list = Vec::new();
            while !r.is_empty() {
                list.push(Eku::new(ObjectId::from_der(read_oid(&mut r)?)));
            }
            ext.extended_key_usage = Some(list);
        }
        oid::CERTIFICATE_POLICIES => {
            let seq = value.inner(tag::SEQUENCE)?;
            let mut r = seq.reader();
            if r.is_empty() {
                return Err(seq.error(Asn1ErrorKind::InvalidValue).into());
            }
            let mut known_qualifiers = true;
            while !r.is_empty() {
                let mut i = r.read(tag::SEQUENCE)?.reader();
                let policy = read_oid(&mut i)?;
                if let Some(qualifiers) = i.read_optional(tag::SEQUENCE)? {
                    let mut q = qualifiers.reader();
                    if q.is_empty() {
                        return Err(qualifiers.error(Asn1ErrorKind::InvalidValue).into());
                    }
                    while !q.is_empty() {
                        let mut qi = q.read(tag::SEQUENCE)?.reader();
                        let kind = read_oid(&mut qi)?;
                        asn1::validate(&qi.read_any()?)?;
                        qi.finish()?;
                        known_qualifiers &= matches!(kind, oid::QT_CPS | oid::QT_UNOTICE);
                    }
                }
                i.finish()?;
                ext.certificate_policies.push(ObjectId::from_der(policy));
            }
            return Ok(known_qualifiers);
        }
        oid::CRL_DISTRIBUTION_POINTS => {
            let mut r = value.inner(tag::SEQUENCE)?.reader();
            while !r.is_empty() {
                parse_distribution_point(&r.read(tag::SEQUENCE)?, ext)?;
            }
            return Ok(false);
        }
        oid::AUTHORITY_INFO_ACCESS => {
            let mut r = value.inner(tag::SEQUENCE)?.reader();
            while !r.is_empty() {
                let mut d = r.read(tag::SEQUENCE)?.reader();
                let method = read_oid(&mut d)?;
                let location = d.read_any()?;
                d.finish()?;
                asn1::validate(&location)?;
                if location.tag == tag::context_prim(6) {
                    let uri = uri_text(location.content);
                    match method {
                        oid::AD_OCSP => ext.ocsp_urls.push(uri),
                        oid::AD_CA_ISSUERS => ext.ca_issuers_urls.push(uri),
                        _ => {}
                    }
                }
            }
            return Ok(false);
        }
        oid::SUBJECT_ALT_NAME | oid::ISSUER_ALT_NAME => {
            asn1::validate(&value.inner(tag::SEQUENCE)?)?;
            return Ok(false);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_distribution_point(point: &Tlv<'_>, ext: &mut Extensions) -> Result<()> {
    let mut r = point.reader();
    if let Some(name) = r.read_optional(tag::context_cons(0))? {
        let mut n = name.reader();
        let choice = n.read_any()?;
        n.finish()?;
        if choice.tag == tag::context_cons(0) {
            let mut g = choice.reader();
            while !g.is_empty() {
                let general = g.read_any()?;
                asn1::validate(&general)?;
                if general.tag == tag::context_prim(6) {
                    ext.crl_distribution_points.push(uri_text(general.content));
                }
            }
        } else if choice.tag == tag::context_cons(1) {
            asn1::validate(&choice)?;
        } else {
            return Err(choice
                .error(Asn1ErrorKind::UnexpectedTag {
                    expected: tag::context_cons(0),
                    found: choice.tag,
                })
                .into());
        }
    }
    if let Some(reasons) = r.read_optional(tag::context_prim(1))? {
        implicit_bit_string(&reasons)?;
    }
    if let Some(issuer) = r.read_optional(tag::context_cons(2))? {
        asn1::validate(&issuer)?;
    }
    r.finish()?;
    Ok(())
}

fn uri_text(content: &[u8]) -> String {
    content
        .iter()
        .map(|b| {
            if b.is_ascii() {
                char::from(*b)
            } else {
                char::REPLACEMENT_CHARACTER
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::asn1::tlv;
    use super::*;

    fn attr(kind: AttributeKind, id: &[u8], value: &str, lossy: bool) -> NameAttribute {
        NameAttribute {
            oid: ObjectId::from_der(id),
            kind: Some(kind),
            value: value.into(),
            lossy,
        }
    }

    fn mk_dn(rdns: Vec<Vec<NameAttribute>>) -> DistinguishedName {
        DistinguishedName {
            der: Vec::new(),
            canonical: DistinguishedName::render(&rdns),
            rdns,
        }
    }

    #[test]
    fn hex_and_base64() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
        for (raw, want) in [
            (&[0x00][..], "00"),
            (&[0x00, 0x00], "00"),
            (&[0x00, 0x01], "01"),
            (&[0x00, 0x80, 0xab], "80ab"),
            (&[0x00, 0x00, 0x10, 0x01], "1001"),
            (&[0x10, 0x01], "1001"),
        ] {
            assert_eq!(canonical_serial_hex(raw), want, "{raw:?}");
        }
        for (text, want) in [
            ("0", "00"),
            ("00", "00"),
            ("0000", "00"),
            ("1", "01"),
            ("01", "01"),
            ("0001", "01"),
            ("0080AB", "80ab"),
            ("80ab", "80ab"),
            ("00001001", "1001"),
        ] {
            assert_eq!(canonicalize_serial_str(text), want, "{text}");
        }
        for (input, want) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0xff, 0xfe, 0xfd], "//79"),
        ] {
            assert_eq!(base64(input), want);
        }
    }

    #[test]
    fn rendering_quotes_special_values() {
        let rdns = vec![
            vec![attr(AttributeKind::Country, oid::AT_COUNTRY, "AU", false)],
            vec![attr(
                AttributeKind::Organization,
                oid::AT_ORGANIZATION,
                "Tests, \"Pty\"",
                false,
            )],
            vec![
                attr(AttributeKind::CommonName, oid::AT_COMMON_NAME, "A", false),
                attr(
                    AttributeKind::OrganizationalUnit,
                    oid::AT_ORGANIZATIONAL_UNIT,
                    "",
                    false,
                ),
            ],
            vec![attr(
                AttributeKind::JurisdictionCountry,
                oid::AT_JURISDICTION_COUNTRY,
                " x",
                false,
            )],
        ];
        assert_eq!(
            DistinguishedName::render(&rdns),
            "OID.1.3.6.1.4.1.311.60.2.1.3=\" x\", CN=A + OU=\"\", O=\"Tests, \"\"Pty\"\"\", C=AU"
        );
    }

    #[test]
    fn rfc4514_rendering_and_single_attributes() {
        let dn = mk_dn(vec![
            vec![attr(AttributeKind::Country, oid::AT_COUNTRY, "AU", false)],
            vec![attr(AttributeKind::State, oid::AT_STATE, "NSW", false)],
            vec![attr(
                AttributeKind::Organization,
                oid::AT_ORGANIZATION,
                "Tests, \"Pty\"",
                false,
            )],
            vec![
                attr(AttributeKind::CommonName, oid::AT_COMMON_NAME, "#A ", false),
                attr(AttributeKind::Email, oid::AT_EMAIL, "a+b@x", false),
            ],
        ]);
        assert_eq!(
            dn.rfc4514().as_deref(),
            Some(r#"CN=\#A\ +1.2.840.113549.1.9.1=a\+b@x,O=Tests\, \"Pty\",ST=NSW,C=AU"#)
        );
        assert_eq!(dn.single(AttributeKind::Country), Some("AU"));
        assert_eq!(dn.single(AttributeKind::CommonName), Some("#A "));
        assert_eq!(dn.single(AttributeKind::Surname), None);

        let cn = |v: &str, lossy: bool| {
            vec![attr(
                AttributeKind::CommonName,
                oid::AT_COMMON_NAME,
                v,
                lossy,
            )]
        };
        for (dn, want_single, want_4514) in [
            (
                mk_dn(vec![cn("A", false), cn("B", false)]),
                None,
                Some("CN=B,CN=A"),
            ),
            (mk_dn(vec![cn("A", true)]), None, None),
            (mk_dn(vec![cn("A\u{0}B", false)]), None, None),
            (mk_dn(Vec::new()), None, None),
            (mk_dn(vec![cn(" ", false)]), None, Some(r"CN=\ ")),
        ] {
            assert_eq!(dn.single(AttributeKind::CommonName), want_single);
            assert_eq!(dn.rfc4514().as_deref(), want_4514);
        }
    }

    #[test]
    fn ecdsa_signature_algorithms_take_no_parameters() {
        let parse_alg = |oid_bytes: &[u8], params: &[u8]| {
            let der = tlv(
                tag::SEQUENCE,
                &[tlv(tag::OID, oid_bytes), params.to_vec()].concat(),
            );
            signature_algorithm(&asn1::single(&der, 0, tag::SEQUENCE).unwrap())
        };
        assert_eq!(
            parse_alg(oid::ECDSA_WITH_SHA256, &[]).unwrap(),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256)
        );
        assert_eq!(
            parse_alg(oid::ECDSA_WITH_SHA256, &[0x05, 0x00]).unwrap_err(),
            CertificateError::AlgorithmParameters
        );
        assert!(parse_alg(oid::SHA256_WITH_RSA, &[]).is_ok());
        assert!(parse_alg(oid::SHA256_WITH_RSA, &[0x05, 0x00]).is_ok());
    }

    fn critical_ext(id: &[u8], val: &[u8]) -> Vec<u8> {
        tlv(
            tag::SEQUENCE,
            &[
                tlv(tag::OID, id),
                vec![0x01, 0x01, 0xff],
                tlv(tag::OCTET_STRING, val),
            ]
            .concat(),
        )
    }

    fn parse_exts(bytes: &[u8]) -> Result<Extensions> {
        let der = tlv(tag::SEQUENCE, bytes);
        let list = asn1::single(&der, 0, tag::SEQUENCE).unwrap();
        let mut out = Extensions::default();
        parse_extensions(&list, &mut out).map(|()| out)
    }

    #[test]
    fn critical_application_policies_must_repeat_the_enforced_eku_purposes() {
        let eku = critical_ext(oid::EXT_KEY_USAGE, &[0x30, 8, 6, 2, 42, 3, 6, 2, 42, 4]);
        let pol = |b: &[u8]| critical_ext(oid::MS_APPLICATION_POLICIES, b);
        let matching = pol(&[0x30, 12, 0x30, 4, 6, 2, 42, 4, 0x30, 4, 6, 2, 42, 3]);
        for list in [
            [&eku[..], &matching].concat(),
            [&matching[..], &eku].concat(),
        ] {
            let out = parse_exts(&list).unwrap();
            assert!(
                out.unhandled_critical.is_empty() && out.extended_key_usage.unwrap().len() == 2
            );
        }
        let unhandled = [ObjectId::from_der(oid::MS_APPLICATION_POLICIES)];
        let any_eku = critical_ext(oid::EXT_KEY_USAGE, &[0x30, 6, 6, 4, 0x55, 0x1d, 0x25, 0]);
        let any_pol = pol(&[0x30, 8, 0x30, 6, 6, 4, 0x55, 0x1d, 0x25, 0]);
        assert_eq!(
            parse_exts(&[any_eku, any_pol].concat())
                .unwrap()
                .unhandled_critical,
            unhandled
        );
        assert_eq!(parse_exts(&matching).unwrap().unhandled_critical, unhandled);
        for other in [
            pol(&[0x30, 0]),
            pol(&[0x30, 6, 0x30, 4, 6, 2, 42, 3]),
            pol(&[0x30, 12, 0x30, 4, 6, 2, 42, 3, 0x30, 4, 6, 2, 42, 5]),
            pol(&[
                0x30, 14, 0x30, 6, 6, 2, 42, 3, 0x30, 0, 0x30, 4, 6, 2, 42, 4,
            ]),
        ] {
            assert_eq!(
                parse_exts(&[&eku[..], &other].concat())
                    .unwrap()
                    .unhandled_critical,
                unhandled
            );
        }
    }

    #[test]
    fn report_only_extensions_are_unhandled_when_critical() {
        assert_eq!(
            parse_exts(&critical_ext(
                oid::SUBJECT_ALT_NAME,
                &[0x30, 0x03, 0x02, 0x01, 0x05]
            ))
            .unwrap()
            .unhandled_critical,
            [ObjectId::from_der(oid::SUBJECT_ALT_NAME)]
        );
        for id in [oid::CRL_DISTRIBUTION_POINTS, oid::AUTHORITY_INFO_ACCESS] {
            assert_eq!(
                parse_exts(&critical_ext(id, &[0x30, 0x00]))
                    .unwrap()
                    .unhandled_critical
                    .len(),
                1
            );
        }
        let policies = |q_oid: &[u8]| {
            let q = tlv(
                tag::SEQUENCE,
                &[tlv(tag::OID, q_oid), vec![0x16, 0x01, b'x']].concat(),
            );
            let info = tlv(
                tag::SEQUENCE,
                &[vec![0x06, 0x02, 0x2a, 0x03], tlv(tag::SEQUENCE, &q)].concat(),
            );
            critical_ext(oid::CERTIFICATE_POLICIES, &tlv(tag::SEQUENCE, &info))
        };
        let p = [ObjectId::from_der(&[0x2a, 0x03])];
        let out = parse_exts(&policies(oid::QT_CPS)).unwrap();
        assert!(out.unhandled_critical.is_empty() && out.certificate_policies == p);
        let out = parse_exts(&policies(&[0x2a, 0x04])).unwrap();
        assert_eq!(
            out.unhandled_critical,
            [ObjectId::from_der(oid::CERTIFICATE_POLICIES)]
        );
        assert_eq!(out.certificate_policies, p);
    }

    #[test]
    fn key_usage_names() {
        let ku = KeyUsage(0x8000 | 0x0400 | 0x0080);
        assert_eq!(
            ku.names().collect::<Vec<_>>(),
            ["digital_signature", "key_cert_sign", "decipher_only"]
        );
        assert!(ku.contains(KeyUsage::KEY_CERT_SIGN) && !ku.contains(KeyUsage::CRL_SIGN));
    }
}
