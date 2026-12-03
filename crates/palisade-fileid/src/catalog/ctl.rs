//! Decodes strict-DER certificate trust lists (CTLs) embedded in catalog files.

#![forbid(unsafe_code)]

use std::mem::size_of;

use crate::authenticode::asn1::{self, Asn1Error, Asn1ErrorKind, ObjectId, Tlv, read_oid, tag};
use crate::authenticode::pkcs7::parse_digest_alg;
use crate::authenticode::{DigestAlgorithm, SignatureError};

/// Maximum members kept per catalog (262,144); extra members are validated then dropped.
pub const MAX_MEMBERS: usize = 1 << 18;
/// Maximum attributes per member, catalog extensions, or subject usage OIDs.
pub const MAX_ATTRIBUTES: usize = 64;
/// Maximum name-value pairs kept per member or for the catalog itself.
pub const MAX_NAME_VALUES: usize = 32;
/// Maximum byte length kept for a name-value payload or binary member tag.
pub const MAX_VALUE_BYTES: usize = 8192;
/// Maximum warnings kept per catalog.
pub const MAX_CTL_WARNINGS: usize = 64;
/// Maximum decoded heap bytes permitted for one trust list (128 MiB).
pub const MAX_DECODED_BYTES: usize = 128 * 1024 * 1024;

pub(crate) mod oid {
    pub const CTL: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x01];
    pub const CATALOG_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x01];
    pub const CATALOG_LIST_MEMBER: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x02];
    pub const CATALOG_LIST_MEMBER2: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x03];
    pub const SPC_INDIRECT_DATA: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
    pub const SPC_PE_IMAGE_DATA: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];
    pub const CAT_NAMEVALUE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x02, 0x01];
    pub const SPC_CAB_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x19];
    pub const CAT_MEMBERINFO: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x02, 0x02];
    pub const CAT_MEMBERINFO2: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x02, 0x03];
}

/// Fatal error decoding a CTL; renders the entire catalog unusable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CtlError {
    /// Invalid DER encoding.
    Asn1(Asn1Error),
    /// Malformed algorithm identifier or member digest structure.
    Signature(SignatureError),
    /// Explicit CTL `version` is not v1.
    Version(u32),
    /// `subjectUsage` does not include `szOID_CATALOG_LIST`.
    NotCatalogList,
    /// Single-occurrence member attribute appeared more than once.
    DuplicateAttribute {
        /// Member index in the CTL.
        member: usize,
        /// Duplicate attribute OID.
        attribute: ObjectId,
    },
    /// Single-valued member attribute had zero or multiple values.
    AttributeValueCount {
        /// Member index in the CTL.
        member: usize,
        /// Attribute OID with invalid value count.
        attribute: ObjectId,
    },
    /// Member digest length does not match its digest algorithm.
    DigestLength {
        /// Member index in the CTL.
        member: usize,
    },
    /// Attributes, extensions, or subject usages exceeded [`MAX_ATTRIBUTES`].
    TooManyAttributes,
    /// Unhandled critical CTL extension.
    UnhandledCriticalExtension(ObjectId),
    /// Decoded CTL memory usage exceeded [`MAX_DECODED_BYTES`].
    DecodedTooLarge {
        /// Byte offset of the member or extension that crossed the limit.
        offset: usize,
    },
}

crate::impl_display_error!(CtlError => {
    Self::Asn1(e) => "invalid DER: {e}";
    Self::Signature(e) => "{e}";
    Self::Version(v) => "CTL version {v} is not v1";
    Self::NotCatalogList => "the trust list is not a catalog list";
    Self::DuplicateAttribute { member, attribute } => "member {member} has attribute {attribute} twice";
    Self::AttributeValueCount { member, attribute } => "member {member} attribute {attribute} must have one value";
    Self::DigestLength { member } => "member {member} digest has the wrong length";
    Self::TooManyAttributes => "too many attributes or extensions";
    Self::UnhandledCriticalExtension(o) => "critical CTL extension {o} is not processed";
    Self::DecodedTooLarge { offset } => "the decoded trust list exceeds {MAX_DECODED_BYTES} bytes at offset {offset:#x}";
});

impl From<Asn1Error> for CtlError {
    fn from(e: Asn1Error) -> Self {
        Self::Asn1(e)
    }
}

impl From<SignatureError> for CtlError {
    fn from(e: SignatureError) -> Self {
        match e {
            SignatureError::Asn1(e) => Self::Asn1(e),
            other => Self::Signature(other),
        }
    }
}

type Result<T> = std::result::Result<T, CtlError>;

/// CTL `subjectAlgorithm` describing how member tags are encoded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectAlgorithm {
    /// v1 catalog (`szOID_CATALOG_LIST_MEMBER`): UTF-16LE text member tags.
    CatalogListMember,
    /// v2 catalog (`szOID_CATALOG_LIST_MEMBER2`): raw octet member tags.
    CatalogListMemberV2,
    /// Any other algorithm OID.
    Other(ObjectId),
}

/// Decoded payload of a `CAT_NAMEVALUE` entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NameValueData {
    /// Decoded UTF-16LE text (ill-formed units replaced with U+FFFD).
    Text(String),
    /// Raw binary payload (`CRYPTCAT_ATTR_DATABASE64` set).
    Bytes(Vec<u8>),
}

/// Decoded `CAT_NAMEVALUE` attribute or CTL extension.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NameValue {
    /// Attribute name (e.g. `File`, `OSAttr`, `HWID1`).
    pub name: String,
    /// Raw `CRYPTCAT_ATTR_*` flags.
    pub flags: u32,
    /// Decoded value payload.
    pub value: NameValueData,
}

impl NameValue {
    /// `CRYPTCAT_ATTR_DATABASE64` flag indicating binary data.
    pub const DATA_BASE64: u32 = 0x0002_0000;
    /// Returns the value as text, if it is [`NameValueData::Text`].
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match &self.value {
            NameValueData::Text(t) => Some(t),
            NameValueData::Bytes(_) => None,
        }
    }
}

/// Signed digest from a member's `SPC_INDIRECT_DATA` attribute.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MemberDigest {
    /// Digest algorithm.
    pub alg: DigestAlgorithm,
    /// Digest bytes matching `alg`'s output length.
    pub digest: Vec<u8>,
    /// Indirect data type OID (e.g. `SPC_PE_IMAGE_DATA` for PE images).
    pub data_type: ObjectId,
}

impl MemberDigest {
    /// Whether `data_type` is `SPC_PE_IMAGE_DATA`.
    #[must_use]
    pub fn is_pe_image(&self) -> bool {
        self.data_type.as_bytes() == oid::SPC_PE_IMAGE_DATA
    }
}

/// Member tag (`subjectIdentifier`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MemberTag {
    /// UTF-16LE text tag used in v1 catalogs (typically hex digest).
    Text(String),
    /// Raw octet tag used in v2 catalogs, capped at [`MAX_VALUE_BYTES`].
    Bytes(Vec<u8>),
}

impl MemberTag {
    /// Whether this tag matches `digest` (case-insensitive hex for text, exact octets for bytes).
    #[must_use]
    pub fn is_digest(&self, digest: &[u8]) -> bool {
        match self {
            Self::Text(t) => tag_is_hex_of(t, digest),
            Self::Bytes(b) => b == digest,
        }
    }
}

/// One `TrustedSubject` entry in a CTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogMember {
    /// Member tag (`subjectIdentifier`); informational only.
    pub tag: MemberTag,
    /// Signed digest, or `None` if absent or using an unknown algorithm.
    pub digest: Option<MemberDigest>,
    /// Member name-value pairs, capped at [`MAX_NAME_VALUES`].
    pub name_values: Vec<NameValue>,
    /// `CAT_MEMBERINFO.subjGuid` SIP GUID, if present.
    pub subject_guid: Option<String>,
    /// `CAT_MEMBERINFO.certVersion`, if present.
    pub cert_version: Option<u32>,
    /// Whether a DER-validated `CAT_MEMBERINFO2` attribute is present.
    pub member_info2: bool,
}

impl CatalogMember {
    /// Returns the first text name-value pair matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        find_text(&self.name_values, name)
    }
    /// Returns the informational `File` attribute, if present.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        self.attribute("File")
    }
    /// Returns the `OSAttr` attribute, if present.
    #[must_use]
    pub fn os_attr(&self) -> Option<&str> {
        self.attribute("OSAttr")
    }
}

fn find_text<'a>(values: &'a [NameValue], name: &str) -> Option<&'a str> {
    values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(name))
        .and_then(NameValue::text)
}

/// Non-fatal anomaly recorded while decoding a CTL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CtlWarning {
    /// Member lacked an `SPC_INDIRECT_DATA` attribute.
    NoDigest {
        /// Member index in the CTL.
        member: usize,
    },
    /// Member used an unknown digest algorithm.
    UnknownDigest {
        /// Member index in the CTL.
        member: usize,
        /// Unknown digest algorithm OID.
        alg: ObjectId,
    },
    /// Member tag did not match its signed digest.
    TagNotDigest {
        /// Member index in the CTL.
        member: usize,
    },
    /// Unknown member attribute OID was DER-validated and ignored.
    UnknownAttribute(ObjectId),
    /// Unknown non-critical CTL extension OID was ignored.
    UnknownExtension(ObjectId),
    /// Extra name-value pairs past [`MAX_NAME_VALUES`] were dropped.
    TooManyNameValues,
    /// Text or binary value exceeded its size limit and was truncated.
    Truncated,
    /// Ill-formed UTF-16 was decoded lossily using U+FFFD.
    LossyText,
    /// Extra warnings past [`MAX_CTL_WARNINGS`] were dropped.
    WarningsTruncated,
}

/// Decoded catalog `CertificateTrustList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateTrustList {
    /// `subjectUsage` OIDs (always includes `szOID_CATALOG_LIST`).
    pub subject_usage: Vec<ObjectId>,
    /// Optional `listIdentifier` octets.
    pub list_identifier: Option<Vec<u8>>,
    /// Optional minimal two's-complement `sequenceNumber` octets.
    pub sequence_number: Option<Vec<u8>>,
    /// `ctlThisUpdate` timestamp in Unix seconds (UTC).
    pub this_update: i64,
    /// Optional `ctlNextUpdate` timestamp in Unix seconds (UTC).
    pub next_update: Option<i64>,
    /// `subjectAlgorithm`.
    pub subject_algorithm: SubjectAlgorithm,
    /// Decoded members up to [`MAX_MEMBERS`].
    pub members: Vec<CatalogMember>,
    /// Whether members past [`MAX_MEMBERS`] were dropped.
    pub members_truncated: bool,
    /// Catalog-wide `CAT_NAMEVALUE` extensions up to [`MAX_NAME_VALUES`].
    pub attributes: Vec<NameValue>,
    /// Non-fatal decoding warnings.
    pub warnings: Vec<CtlWarning>,
}

impl CertificateTrustList {
    /// Returns the first catalog-wide text attribute matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        find_text(&self.attributes, name)
    }
    /// Returns the catalog-wide OS attribute (`OSAttr`, falling back to `OS`).
    #[must_use]
    pub fn os_attr(&self) -> Option<&str> {
        self.attribute("OSAttr").or_else(|| self.attribute("OS"))
    }
}

#[derive(Default)]
struct Warnings(Vec<CtlWarning>);

impl Warnings {
    fn push(&mut self, warning: CtlWarning) {
        if self.0.contains(&warning) {
            return;
        }
        if self.0.len() < MAX_CTL_WARNINGS {
            self.0.push(warning);
        } else if !self.0.contains(&CtlWarning::WarningsTruncated) {
            self.0.push(CtlWarning::WarningsTruncated);
        }
    }
}

/// Decodes a standalone DER-encoded `CertificateTrustList` SEQUENCE without verifying signatures.
pub fn parse_ctl(der: &[u8]) -> std::result::Result<CertificateTrustList, CtlError> {
    parse_ctl_tlv(&asn1::single(der, 0, tag::SEQUENCE)?)
}

pub(crate) fn parse_ctl_tlv(seq: &Tlv<'_>) -> Result<CertificateTrustList> {
    let (mut warnings, mut r) = (Warnings::default(), seq.reader());
    if r.peek_tag() == Some(tag::INTEGER) {
        let at = r.offset();
        let version = read_minimal_uint(&mut r)?;
        return Err(if version == 0 {
            asn1::err(Asn1ErrorKind::InvalidValue, at).into()
        } else {
            CtlError::Version(version)
        });
    }

    let usage = r.read(tag::SEQUENCE)?;
    let (mut u, mut subject_usage, mut catalog_list) = (usage.reader(), Vec::new(), false);
    while !u.is_empty() {
        let id = read_oid(&mut u)?;
        if subject_usage.len() >= MAX_ATTRIBUTES {
            return Err(CtlError::TooManyAttributes);
        }
        catalog_list |= id == oid::CATALOG_LIST;
        subject_usage.push(ObjectId::from_der(id));
    }
    if !catalog_list {
        return Err(CtlError::NotCatalogList);
    }

    let list_identifier = r
        .read_optional(tag::OCTET_STRING)?
        .map(|t| t.content.to_vec());
    let sequence_number = match r.read_optional(tag::INTEGER)? {
        Some(t) => Some(minimal_integer(&t)?.to_vec()),
        None => None,
    };
    let this_update = asn1::time(&r.read_any()?)?;
    let next_update = match r.peek_tag() {
        Some(tag::UTC_TIME | tag::GENERALIZED_TIME) => Some(asn1::time(&r.read_any()?)?),
        _ => None,
    };
    let subject_algorithm = match parse_digest_alg(&r.read(tag::SEQUENCE)?)? {
        Err(id) if id.as_bytes() == oid::CATALOG_LIST_MEMBER => SubjectAlgorithm::CatalogListMember,
        Err(id) if id.as_bytes() == oid::CATALOG_LIST_MEMBER2 => {
            SubjectAlgorithm::CatalogListMemberV2
        }
        Err(id) => SubjectAlgorithm::Other(id),
        Ok(alg) => SubjectAlgorithm::Other(digest_oid(alg)),
    };

    let binary_tags = subject_algorithm == SubjectAlgorithm::CatalogListMemberV2;
    let (mut budget, mut members, mut members_truncated, mut position) =
        (Budget::default(), Vec::new(), false, 0_usize);
    if let Some(subjects) = r.read_optional(tag::SEQUENCE)? {
        let mut s = subjects.reader();
        while !s.is_empty() {
            let subject = s.read(tag::SEQUENCE)?;
            let index = position;
            position = position.saturating_add(1);
            if index >= MAX_MEMBERS {
                parse_member(&subject, index, binary_tags, &mut Warnings::default())?;
                members_truncated = true;
                continue;
            }
            let member = parse_member(&subject, index, binary_tags, &mut warnings)?;
            budget.charge(member_heap(&member), subject.offset)?;
            budget.reserve_member(&mut members, subject.offset)?;
            members.push(member);
        }
    }

    let mut attributes = Vec::new();
    if let Some(ext) = r.read_optional(tag::context_cons(0))? {
        let list = asn1::single(ext.content, ext.content_offset, tag::SEQUENCE)?;
        parse_extensions(&list, &mut attributes, &mut warnings, &mut budget)?;
    }
    r.finish()?;

    Ok(CertificateTrustList {
        subject_usage,
        list_identifier,
        sequence_number,
        this_update,
        next_update,
        subject_algorithm,
        members,
        members_truncated,
        attributes,
        warnings: warnings.0,
    })
}

#[derive(Default)]
struct Budget {
    used: usize,
    list_capacity: usize,
}

impl Budget {
    fn charge(&mut self, bytes: usize, offset: usize) -> Result<()> {
        self.used = self.used.saturating_add(bytes);
        if self.used > MAX_DECODED_BYTES {
            return Err(CtlError::DecodedTooLarge { offset });
        }
        Ok(())
    }

    fn reserve_member(&mut self, members: &mut Vec<CatalogMember>, offset: usize) -> Result<()> {
        if members.len() < members.capacity() {
            return Ok(());
        }
        let room = MAX_MEMBERS.saturating_sub(members.len()).max(1);
        let extra = members.capacity().max(4).min(room);
        self.charge(extra.saturating_mul(size_of::<CatalogMember>()), offset)?;
        members.reserve_exact(extra);
        let surplus = members
            .capacity()
            .saturating_sub(self.list_capacity.saturating_add(extra));
        self.list_capacity = members.capacity();
        self.charge(surplus.saturating_mul(size_of::<CatalogMember>()), offset)
    }
}

fn member_heap(member: &CatalogMember) -> usize {
    let tag = match &member.tag {
        MemberTag::Text(t) => t.capacity(),
        MemberTag::Bytes(b) => b.capacity(),
    };
    let digest = member.digest.as_ref().map_or(0, |d| {
        d.digest
            .capacity()
            .saturating_add(d.data_type.as_bytes().len())
    });
    let guid = member.subject_guid.as_ref().map_or(0, String::capacity);
    tag.saturating_add(digest)
        .saturating_add(guid)
        .saturating_add(name_values_heap(&member.name_values))
}

fn name_values_heap(values: &Vec<NameValue>) -> usize {
    values.iter().fold(
        values.capacity().saturating_mul(size_of::<NameValue>()),
        |acc, v| {
            let value = match &v.value {
                NameValueData::Text(t) => t.capacity(),
                NameValueData::Bytes(b) => b.capacity(),
            };
            acc.saturating_add(v.name.capacity()).saturating_add(value)
        },
    )
}

fn minimal_integer<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    let content = asn1::integer_bytes(tlv)?;
    if let [first, second, ..] = content
        && ((*first == 0x00 && second & 0x80 == 0) || (*first == 0xff && second & 0x80 != 0))
    {
        return Err(tlv.error(Asn1ErrorKind::InvalidValue).into());
    }
    Ok(content)
}

fn read_minimal_uint(reader: &mut asn1::Reader<'_>) -> Result<u32> {
    let tlv = reader.read(tag::INTEGER)?;
    minimal_integer(&tlv)?;
    let (magnitude, _) = asn1::unsigned_integer(&tlv)?;
    if magnitude.len() > 4 {
        return Err(tlv.error(Asn1ErrorKind::InvalidValue).into());
    }
    Ok(magnitude
        .iter()
        .fold(0_u32, |acc, b| (acc << 8) | u32::from(*b)))
}

fn read_set_element<'a>(
    reader: &mut asn1::Reader<'a>,
    prev: &mut Option<&'a [u8]>,
) -> Result<Tlv<'a>> {
    let element = reader.read_any()?;
    if prev.is_some_and(|p| element.raw < p) {
        return Err(element.error(Asn1ErrorKind::InvalidValue).into());
    }
    *prev = Some(element.raw);
    Ok(element)
}

fn digest_oid(alg: DigestAlgorithm) -> ObjectId {
    use crate::authenticode::asn1::oid;
    ObjectId::from_der(match alg {
        DigestAlgorithm::Md2 => oid::MD2,
        DigestAlgorithm::Md5 => oid::MD5,
        DigestAlgorithm::Sha1 => oid::SHA1,
        DigestAlgorithm::Sha256 => oid::SHA256,
        DigestAlgorithm::Sha384 => oid::SHA384,
        DigestAlgorithm::Sha512 => oid::SHA512,
    })
}

fn parse_extensions(
    list: &Tlv<'_>,
    attributes: &mut Vec<NameValue>,
    warnings: &mut Warnings,
    budget: &mut Budget,
) -> Result<()> {
    let (mut l, mut count) = (list.reader(), 0_usize);
    while !l.is_empty() {
        count = count.saturating_add(1);
        if count > MAX_ATTRIBUTES {
            return Err(CtlError::TooManyAttributes);
        }
        let extension = l.read(tag::SEQUENCE)?;
        let mut e = extension.reader();
        let id = read_oid(&mut e)?;
        let critical = match e.read_optional(tag::BOOLEAN)? {
            Some(flag) => {
                if !asn1::boolean(&flag)? {
                    return Err(flag.error(Asn1ErrorKind::InvalidValue).into());
                }
                true
            }
            None => false,
        };
        let value = e.read(tag::OCTET_STRING)?;
        e.finish()?;
        if id == oid::CAT_NAMEVALUE {
            let nv = asn1::single(value.content, value.content_offset, tag::SEQUENCE)?;
            let before = name_values_heap(attributes);
            push_name_value(attributes, parse_name_value(&nv, warnings)?, warnings);
            budget.charge(
                name_values_heap(attributes).saturating_sub(before),
                extension.offset,
            )?;
        } else if critical {
            return Err(CtlError::UnhandledCriticalExtension(ObjectId::from_der(id)));
        } else {
            warnings.push(CtlWarning::UnknownExtension(ObjectId::from_der(id)));
        }
    }
    Ok(())
}

fn push_name_value(list: &mut Vec<NameValue>, value: NameValue, warnings: &mut Warnings) {
    if list.len() < MAX_NAME_VALUES {
        list.push(value);
    } else {
        warnings.push(CtlWarning::TooManyNameValues);
    }
}

fn bounded_bytes(raw: &[u8], warnings: &mut Warnings) -> Vec<u8> {
    let kept = raw.get(..MAX_VALUE_BYTES).unwrap_or(raw);
    if kept.len() < raw.len() {
        warnings.push(CtlWarning::Truncated);
    }
    kept.to_vec()
}

fn parse_member(
    subject: &Tlv<'_>,
    index: usize,
    binary_tags: bool,
    warnings: &mut Warnings,
) -> Result<CatalogMember> {
    let mut s = subject.reader();
    let identifier = s.read(tag::OCTET_STRING)?;
    let attrs = s.read_optional(tag::SET)?;
    s.finish()?;

    let tag = if binary_tags {
        MemberTag::Bytes(bounded_bytes(identifier.content, warnings))
    } else {
        MemberTag::Text(utf16le_text(identifier.content, warnings))
    };
    let mut member = CatalogMember {
        tag,
        digest: None,
        name_values: Vec::new(),
        subject_guid: None,
        cert_version: None,
        member_info2: false,
    };
    let (mut seen_indirect, mut seen_info) = (false, false);
    if let Some(attrs) = attrs {
        let (mut a, mut count, mut previous) = (attrs.reader(), 0_usize, None);
        while !a.is_empty() {
            count = count.saturating_add(1);
            if count > MAX_ATTRIBUTES {
                return Err(CtlError::TooManyAttributes);
            }
            let attr = read_set_element(&mut a, &mut previous)?.expect(tag::SEQUENCE)?;
            let mut at = attr.reader();
            let attr_type = read_oid(&mut at)?;
            let values = at.read(tag::SET)?;
            at.finish()?;
            let (mut v, mut prev_val) = (values.reader(), None);
            while !v.is_empty() {
                read_set_element(&mut v, &mut prev_val)?;
            }
            let dup = || CtlError::DuplicateAttribute {
                member: index,
                attribute: ObjectId::from_der(attr_type),
            };
            match attr_type {
                oid::SPC_INDIRECT_DATA => {
                    if seen_indirect {
                        return Err(dup());
                    }
                    seen_indirect = true;
                    let value = single_value(attr_type, &values, index)?;
                    member.digest = parse_member_digest(&value, index, warnings)?;
                }
                oid::CAT_NAMEVALUE => {
                    let mut v = values.reader();
                    while !v.is_empty() {
                        let parsed = parse_name_value(&v.read(tag::SEQUENCE)?, warnings)?;
                        push_name_value(&mut member.name_values, parsed, warnings);
                    }
                }
                oid::CAT_MEMBERINFO => {
                    if seen_info {
                        return Err(dup());
                    }
                    seen_info = true;
                    let value = single_value(attr_type, &values, index)?.expect(tag::SEQUENCE)?;
                    let mut m = value.reader();
                    let guid = m.read(tag::BMP_STRING)?;
                    let text = asn1::bmp_text(guid.content, guid.offset)?;
                    if text.truncated {
                        warnings.push(CtlWarning::Truncated);
                    }
                    member.subject_guid = Some(text.text);
                    member.cert_version = Some(read_minimal_uint(&mut m)?);
                    m.finish()?;
                }
                oid::CAT_MEMBERINFO2 => {
                    asn1::validate(&values)?;
                    member.member_info2 = true;
                }
                other => {
                    asn1::validate(&values)?;
                    warnings.push(CtlWarning::UnknownAttribute(ObjectId::from_der(other)));
                }
            }
        }
    }
    member.name_values.shrink_to_fit();
    match &member.digest {
        None if !seen_indirect => warnings.push(CtlWarning::NoDigest { member: index }),
        Some(d) if !member.tag.is_digest(&d.digest) => {
            warnings.push(CtlWarning::TagNotDigest { member: index })
        }
        _ => {}
    }
    Ok(member)
}

fn single_value<'a>(attr_type: &[u8], values: &Tlv<'a>, member: usize) -> Result<Tlv<'a>> {
    let mut v = values.reader();
    let err = || CtlError::AttributeValueCount {
        member,
        attribute: ObjectId::from_der(attr_type),
    };
    if v.is_empty() {
        return Err(err());
    }
    let value = v.read_any()?;
    if !v.is_empty() {
        return Err(err());
    }
    Ok(value)
}

fn parse_member_digest(
    value: &Tlv<'_>,
    member: usize,
    warnings: &mut Warnings,
) -> Result<Option<MemberDigest>> {
    let mut r = value.expect(tag::SEQUENCE)?.reader();
    let mut d = r.read(tag::SEQUENCE)?.reader();
    let data_type = read_oid(&mut d)?;
    if !d.is_empty() {
        asn1::validate(&d.read_any()?)?;
    }
    d.finish()?;
    let mut di = r.read(tag::SEQUENCE)?.reader();
    let alg = parse_digest_alg(&di.read(tag::SEQUENCE)?)?;
    let digest = di.read(tag::OCTET_STRING)?.content;
    di.finish()?;
    r.finish()?;
    match alg {
        Ok(alg) if digest.len() != alg.digest_len() => Err(CtlError::DigestLength { member }),
        Ok(alg) => Ok(Some(MemberDigest {
            alg,
            digest: digest.to_vec(),
            data_type: ObjectId::from_der(data_type),
        })),
        Err(alg) => {
            warnings.push(CtlWarning::UnknownDigest { member, alg });
            Ok(None)
        }
    }
}

fn parse_name_value(nv: &Tlv<'_>, warnings: &mut Warnings) -> Result<NameValue> {
    let mut r = nv.expect(tag::SEQUENCE)?.reader();
    let name = r.read(tag::BMP_STRING)?;
    let name_text = asn1::bmp_text(name.content, name.offset)?;
    if name_text.truncated {
        warnings.push(CtlWarning::Truncated);
    }
    let flags = read_minimal_uint(&mut r)?;
    let value = r.read(tag::OCTET_STRING)?.content;
    r.finish()?;
    let value = if flags & NameValue::DATA_BASE64 != 0 {
        NameValueData::Bytes(bounded_bytes(value, warnings))
    } else {
        NameValueData::Text(utf16le_text(value, warnings))
    };
    Ok(NameValue {
        name: name_text.text,
        flags,
        value,
    })
}

fn utf16le_text(bytes: &[u8], warnings: &mut Warnings) -> String {
    let end = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .position(|pair| pair == &[0, 0])
        .map_or(bytes.len(), |units| units.saturating_mul(2));
    let body = bytes.get(..end).unwrap_or_default();
    let mut truncated = body.len() > MAX_VALUE_BYTES;
    let body = body.get(..MAX_VALUE_BYTES).unwrap_or(body);
    let mut units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    if truncated && units.last().is_some_and(|u| (0xd800..0xdc00).contains(u)) {
        units.pop();
    }
    let (mut text, mut lossy) = (String::new(), false);
    for (count, c) in char::decode_utf16(units).enumerate() {
        if count >= asn1::MAX_TEXT_CHARS {
            truncated = true;
            break;
        }
        text.push(c.unwrap_or_else(|_| {
            lossy = true;
            char::REPLACEMENT_CHARACTER
        }));
    }
    if !truncated && body.len() % 2 == 1 {
        lossy = true;
        text.push(char::REPLACEMENT_CHARACTER);
    }
    if lossy {
        warnings.push(CtlWarning::LossyText);
    }
    if truncated {
        warnings.push(CtlWarning::Truncated);
    }
    text
}

fn tag_is_hex_of(tag: &str, digest: &[u8]) -> bool {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = tag.as_bytes();
    if bytes.len() != digest.len().saturating_mul(2) {
        return false;
    }
    digest
        .iter()
        .zip(bytes.as_chunks::<2>().0)
        .all(|(b, [h, l])| {
            Some(h.to_ascii_uppercase()) == DIGITS.get(usize::from(b >> 4)).copied()
                && Some(l.to_ascii_uppercase()) == DIGITS.get(usize::from(b & 0x0f)).copied()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8]) -> (String, Vec<CtlWarning>) {
        let mut w = Warnings::default();
        (utf16le_text(bytes, &mut w), w.0)
    }
    fn le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn utf16le_decoding_and_limits() {
        let mut nul = le("AB");
        nul.extend([0, 0]);
        nul.extend(le("CD"));
        for (input, exp_text, exp_warn) in [
            (nul, "AB", vec![]),
            (le("x"), "x", vec![]),
            (vec![], "", vec![]),
            (
                vec![b'A', 0, b'B'],
                "A\u{fffd}",
                vec![CtlWarning::LossyText],
            ),
            (
                vec![0x00, 0xd8, b'A', 0],
                "\u{fffd}A",
                vec![CtlWarning::LossyText],
            ),
            (le("\u{1f600}"), "\u{1f600}", vec![]),
        ] {
            assert_eq!(text(&input), (exp_text.to_owned(), exp_warn));
        }
        let (t, w) = text(&le(&"a".repeat(asn1::MAX_TEXT_CHARS + 10)));
        assert_eq!(
            (t.chars().count(), w),
            (asn1::MAX_TEXT_CHARS, vec![CtlWarning::Truncated])
        );
        let mut exact = le(&"a".repeat(asn1::MAX_TEXT_CHARS));
        exact.extend([0, 0]);
        let (t, w) = text(&exact);
        assert_eq!((t.len(), w), (asn1::MAX_TEXT_CHARS, vec![]));
    }

    #[test]
    fn tag_hex_comparison() {
        for (tag, digest, ok) in [
            ("0AFF", &[0x0a, 0xff][..], true),
            ("0aff", &[0x0a, 0xff], true),
            ("0AFE", &[0x0a, 0xff], false),
            ("0AF", &[0x0a, 0xff], false),
            ("\u{e9}\u{e9}", &[0x0a], false),
        ] {
            assert_eq!(tag_is_hex_of(tag, digest), ok);
        }
    }

    #[test]
    fn known_oids_encode_their_dotted_form() {
        for (der, dotted) in [
            (oid::CTL, "1.3.6.1.4.1.311.10.1"),
            (oid::CATALOG_LIST, "1.3.6.1.4.1.311.12.1.1"),
            (oid::CATALOG_LIST_MEMBER, "1.3.6.1.4.1.311.12.1.2"),
            (oid::CATALOG_LIST_MEMBER2, "1.3.6.1.4.1.311.12.1.3"),
            (oid::SPC_INDIRECT_DATA, "1.3.6.1.4.1.311.2.1.4"),
            (oid::SPC_PE_IMAGE_DATA, "1.3.6.1.4.1.311.2.1.15"),
            (oid::CAT_NAMEVALUE, "1.3.6.1.4.1.311.12.2.1"),
            (oid::CAT_MEMBERINFO, "1.3.6.1.4.1.311.12.2.2"),
            (oid::CAT_MEMBERINFO2, "1.3.6.1.4.1.311.12.2.3"),
        ] {
            assert_eq!(ObjectId::from_der(der).to_string(), dotted);
        }
    }
}
