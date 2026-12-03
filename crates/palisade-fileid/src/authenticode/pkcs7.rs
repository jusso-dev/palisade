//! Zero-copy DER decoding of Authenticode PKCS#7 SignedData structures.

#![forbid(unsafe_code)]

use super::asn1::{self, ObjectId, Reader, Tlv, oid, read_oid, read_small_uint, tag};
use super::signature::{
    Curve, DigestAlgorithm, KeyAlgorithm, PageHashes, SignatureAlgorithm, SignatureError,
    SignatureWarning, SignedMetadata, SignerIdentifier, StatementType, TimestampKind,
    TimestampToken,
};
use crate::hash::HashAlgorithm;

/// Maximum certificates kept from one SignedData.
pub const MAX_CERTIFICATES: usize = 64;
/// Maximum timestamps kept from one SignerInfo.
pub const MAX_TIMESTAMPS: usize = 8;
/// Maximum warnings kept for one signature.
pub const MAX_WARNINGS: usize = 32;

const MAX_NESTED_COLLECTED: usize = super::MAX_SIGNATURES + 1;
const PAGE_HASH_CLASS_ID: [u8; 16] = [
    0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 0x05, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6,
];

type Result<T> = std::result::Result<T, SignatureError>;
pub(crate) type DigestId = std::result::Result<DigestAlgorithm, ObjectId>;

#[derive(Debug, Default)]
pub(crate) struct Warnings(pub Vec<SignatureWarning>);

impl Warnings {
    pub fn push(&mut self, warning: SignatureWarning) {
        asn1::push_capped(
            &mut self.0,
            warning,
            MAX_WARNINGS,
            SignatureWarning::WarningsTruncated,
        );
    }
}

#[derive(Debug)]
pub(crate) struct IndirectData<'a> {
    pub content: &'a [u8],
    pub digest_alg: DigestId,
    pub digest: &'a [u8],
    pub pe_image_flags: Option<u8>,
    pub page_hashes: Option<PageHashes>,
}

#[derive(Debug, Default)]
pub(crate) struct Opus {
    pub program_name: Option<String>,
    pub more_info_url: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Signer<'a> {
    pub sid: SignerIdentifier,
    pub digest_alg: DigestId,
    pub signed_attrs: Vec<u8>,
    pub message_digest: &'a [u8],
    pub opus: Opus,
    pub statement_type: Option<StatementType>,
    pub signing_time: Option<i64>,
    pub signed_metadata: SignedMetadata,
    pub sig_alg: SignatureAlgorithm,
    pub signature: &'a [u8],
    pub nested: Vec<(&'a [u8], usize)>,
    pub timestamps: Vec<TimestampToken>,
}

#[derive(Debug)]
pub(crate) struct SignedData<'a> {
    pub signer_digest_listed: bool,
    pub indirect: IndirectData<'a>,
    pub certificates: Vec<&'a [u8]>,
    pub signer: Signer<'a>,
    pub warnings: Warnings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Subject {
    PeImage,
    Sip([u8; 16]),
    SipBlob([u8; 16]),
}

pub(crate) fn parse_content_info_for(
    der: &[u8],
    base: usize,
    subject: Subject,
) -> Result<(SignedData<'_>, &[u8])> {
    let (env, indirect, trailing) = parse_envelope(
        der,
        base,
        oid::SPC_INDIRECT_DATA,
        SignatureError::NotIndirectData,
        |seq, warnings| parse_indirect_data(seq, subject, warnings),
    )?;
    Ok((env.into_signed_data(indirect), trailing))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SipInfo {
    pub version: u32,
    pub guid: [u8; 16],
}

pub(crate) fn parse_sip_content_info(
    der: &[u8],
    base: usize,
) -> Result<(SignedData<'_>, SipInfo, &[u8])> {
    let (env, (indirect, sip), trailing) = parse_envelope(
        der,
        base,
        oid::SPC_INDIRECT_DATA,
        SignatureError::NotIndirectData,
        |seq, _| parse_sip_indirect_data(seq),
    )?;
    Ok((env.into_signed_data(indirect), sip, trailing))
}

#[derive(Debug)]
pub(crate) struct Envelope<'a> {
    pub signer_digest_listed: bool,
    pub certificates: Vec<&'a [u8]>,
    pub signer: Signer<'a>,
    pub warnings: Warnings,
}

impl<'a> Envelope<'a> {
    fn into_signed_data(self, indirect: IndirectData<'a>) -> SignedData<'a> {
        SignedData {
            signer_digest_listed: self.signer_digest_listed,
            indirect,
            certificates: self.certificates,
            signer: self.signer,
            warnings: self.warnings,
        }
    }
}

pub(crate) fn parse_envelope<'a, C>(
    der: &'a [u8],
    base: usize,
    content_type: &[u8],
    mismatch: fn(ObjectId) -> SignatureError,
    content: impl FnOnce(&Tlv<'a>, &mut Warnings) -> Result<C>,
) -> Result<(Envelope<'a>, C, &'a [u8])> {
    let mut outer = Reader::new(der, base);
    let content_info = outer.read(tag::SEQUENCE)?;
    let trailing = outer.remaining();
    let mut ci = content_info.reader();
    let outer_type = read_oid(&mut ci)?;
    if outer_type != oid::SIGNED_DATA {
        return Err(SignatureError::NotSignedData(ObjectId::from_der(
            outer_type,
        )));
    }
    let explicit = ci.read(tag::context_cons(0))?;
    ci.finish()?;
    let signed_data = explicit.inner(tag::SEQUENCE)?;
    let (envelope, decoded) = parse_signed_data(&signed_data, content_type, mismatch, content)?;
    Ok((envelope, decoded, trailing))
}

fn parse_signed_data<'a, C>(
    sd: &Tlv<'a>,
    expected_type: &[u8],
    mismatch: fn(ObjectId) -> SignatureError,
    content: impl FnOnce(&Tlv<'a>, &mut Warnings) -> Result<C>,
) -> Result<(Envelope<'a>, C)> {
    let mut warnings = Warnings::default();
    let mut r = sd.reader();
    read_small_uint(&mut r)?;
    let digest_algorithms = r.read(tag::SET)?;

    let mut e = r.read(tag::SEQUENCE)?.reader();
    let content_type = read_oid(&mut e)?;
    if content_type != expected_type {
        return Err(mismatch(ObjectId::from_der(content_type)));
    }
    let explicit = e
        .read_optional(tag::context_cons(0))?
        .ok_or(SignatureError::MissingContent)?;
    e.finish()?;
    let decoded = content(&explicit.inner(tag::SEQUENCE)?, &mut warnings)?;

    let mut certificates = Vec::new();
    if let Some(set) = r.read_optional(tag::context_cons(0))? {
        let mut certs = set.reader();
        while !certs.is_empty() {
            let choice = certs.read_any()?;
            asn1::validate(&choice)?;
            if choice.tag == tag::SEQUENCE {
                certificate_signature_is_der(&choice)?;
                if certificates.len() < MAX_CERTIFICATES {
                    certificates.push(choice.raw);
                } else {
                    warnings.push(SignatureWarning::TooManyCertificates);
                }
            } else {
                warnings.push(SignatureWarning::NonX509Certificate);
            }
        }
    }
    if let Some(crls) = r.read_optional(tag::context_cons(1))? {
        let mut c = crls.reader();
        while !c.is_empty() {
            asn1::validate(&c.read(tag::SEQUENCE)?)?;
        }
    }

    let signer_infos = r.read(tag::SET)?;
    r.finish()?;
    let (mut count, mut first) = (0_usize, None);
    let mut infos = signer_infos.reader();
    while !infos.is_empty() {
        let info = infos.read_any()?;
        count = count.saturating_add(1);
        first.get_or_insert(info);
    }
    let signer = match (count, first) {
        (1, Some(info)) => parse_signer_info(&info, expected_type, &mut warnings)?,
        _ => return Err(SignatureError::SignerCount(count)),
    };
    let signer_digest_listed = digest_set_lists(&digest_algorithms, &signer.digest_alg)?;
    Ok((
        Envelope {
            signer_digest_listed,
            certificates,
            signer,
            warnings,
        },
        decoded,
    ))
}

fn digest_set_lists(set: &Tlv<'_>, wanted: &DigestId) -> Result<bool> {
    let (mut r, mut found) = (set.reader(), false);
    while !r.is_empty() {
        if parse_digest_alg(&r.read(tag::SEQUENCE)?)? == *wanted {
            found = true;
        }
    }
    Ok(found)
}

pub(crate) fn parse_digest_alg(id: &Tlv<'_>) -> Result<DigestId> {
    let mut r = id.expect(tag::SEQUENCE)?.reader();
    let alg = read_oid(&mut r)?;
    if let Some(params) = r.read_optional(tag::NULL)?
        && !params.content.is_empty()
    {
        return Err(SignatureError::AlgorithmParameters);
    }
    if !r.is_empty() {
        return Err(SignatureError::AlgorithmParameters);
    }
    Ok(match alg {
        oid::MD2 => Ok(DigestAlgorithm::Md2),
        oid::MD5 => Ok(DigestAlgorithm::Md5),
        oid::SHA1 => Ok(DigestAlgorithm::Sha1),
        oid::SHA256 => Ok(DigestAlgorithm::Sha256),
        oid::SHA384 => Ok(DigestAlgorithm::Sha384),
        oid::SHA512 => Ok(DigestAlgorithm::Sha512),
        other => Err(ObjectId::from_der(other)),
    })
}

fn parse_indirect_data<'a>(
    seq: &Tlv<'a>,
    subject: Subject,
    warnings: &mut Warnings,
) -> Result<IndirectData<'a>> {
    let mut r = seq.reader();
    let mut d = r.read(tag::SEQUENCE)?.reader();
    let data_type = read_oid(&mut d)?;
    if let Subject::Sip(guid) | Subject::SipBlob(guid) = subject {
        if data_type != oid::SPC_SIPINFO {
            return Err(SignatureError::NotSipInfo(ObjectId::from_der(data_type)));
        }
        parse_sip_info(&d.read(tag::SEQUENCE)?, &guid)?;
        d.finish()?;
        return finish_indirect_data(seq, &mut r, None, None, matches!(subject, Subject::Sip(_)));
    }
    if data_type != oid::SPC_PE_IMAGE_DATA {
        return Err(SignatureError::NotPeImageData(ObjectId::from_der(
            data_type,
        )));
    }
    let (mut pe_image_flags, mut page_hashes) = (None, None);
    if let Some(value) = d.read_optional(tag::SEQUENCE)? {
        let mut v = value.reader();
        if let Some(flags) = v.read_optional(tag::BIT_STRING)? {
            pe_image_flags = Some(asn1::bit_string_flags(&flags)?);
        }
        if let Some(file) = v.read_optional(tag::context_cons(0))? {
            let mut f = file.reader();
            let link = f.read_any()?;
            f.finish()?;
            page_hashes = parse_spc_link(&link, warnings)?;
        }
        v.finish()?;
    }
    d.finish()?;
    finish_indirect_data(seq, &mut r, pe_image_flags, page_hashes, true)
}

fn parse_sip_info(info: &Tlv<'_>, guid: &[u8; 16]) -> Result<()> {
    let mut r = info.reader();
    asn1::integer_bytes(&r.read(tag::INTEGER)?)?;
    if r.read(tag::OCTET_STRING)?.content != guid {
        return Err(SignatureError::SubjectTypeMismatch);
    }
    for _ in 0..5 {
        asn1::integer_bytes(&r.read(tag::INTEGER)?)?;
    }
    r.finish()?;
    Ok(())
}

fn finish_indirect_data<'a>(
    seq: &Tlv<'a>,
    r: &mut Reader<'a>,
    pe_image_flags: Option<u8>,
    page_hashes: Option<PageHashes>,
    fixed_len: bool,
) -> Result<IndirectData<'a>> {
    let mut di = r.read(tag::SEQUENCE)?.reader();
    let digest_alg = parse_digest_alg(&di.read(tag::SEQUENCE)?)?;
    let digest = di.read(tag::OCTET_STRING)?.content;
    di.finish()?;
    r.finish()?;
    if let Ok(alg) = digest_alg
        && fixed_len
        && digest.len() != alg.digest_len()
    {
        return Err(SignatureError::DigestLength);
    }
    Ok(IndirectData {
        content: seq.content,
        digest_alg,
        digest,
        pe_image_flags,
        page_hashes,
    })
}

fn parse_sip_indirect_data<'a>(seq: &Tlv<'a>) -> Result<(IndirectData<'a>, SipInfo)> {
    let mut r = seq.reader();
    let mut d = r.read(tag::SEQUENCE)?.reader();
    let data_type = read_oid(&mut d)?;
    if data_type != oid::SPC_SIPINFO {
        return Err(SignatureError::NotSipInfo(ObjectId::from_der(data_type)));
    }
    let value = d.read(tag::SEQUENCE)?;
    d.finish()?;
    let mut v = value.reader();
    let version = read_small_uint(&mut v)?;
    let guid = <[u8; 16]>::try_from(v.read(tag::OCTET_STRING)?.content)
        .map_err(|_| SignatureError::SipInfo)?;
    for _ in 0..5 {
        read_small_uint(&mut v)?;
    }
    v.finish()?;
    let indirect = finish_indirect_data(seq, &mut r, None, None, true)?;
    Ok((indirect, SipInfo { version, guid }))
}

fn parse_spc_link(link: &Tlv<'_>, warnings: &mut Warnings) -> Result<Option<PageHashes>> {
    match link.tag {
        t if t == tag::context_prim(0) => Ok(None),
        t if t == tag::context_cons(1) => parse_page_hash_moniker(link, warnings),
        t if t == tag::context_cons(2) => {
            let mut f = link.reader();
            let text = f.read_any()?;
            f.finish()?;
            if text.tag != tag::context_prim(0) && text.tag != tag::context_prim(1) {
                return Err(text
                    .error(asn1::Asn1ErrorKind::UnexpectedTag {
                        expected: tag::context_prim(0),
                        found: text.tag,
                    })
                    .into());
            }
            spc_text(&text, warnings)?;
            Ok(None)
        }
        found => Err(link
            .error(asn1::Asn1ErrorKind::UnexpectedTag {
                expected: tag::context_cons(1),
                found,
            })
            .into()),
    }
}

fn parse_page_hash_moniker(
    moniker: &Tlv<'_>,
    warnings: &mut Warnings,
) -> Result<Option<PageHashes>> {
    let mut r = moniker.reader();
    let class_id = r.read(tag::OCTET_STRING)?;
    let data = r.read(tag::OCTET_STRING)?;
    r.finish()?;
    if class_id.content != PAGE_HASH_CLASS_ID {
        return Ok(None);
    }
    let parsed = parse_page_hash_table(data.content, data.content_offset)?;
    if parsed.is_none() {
        warnings.push(SignatureWarning::PageHashesMalformed);
    }
    Ok(parsed)
}

fn parse_page_hash_table(data: &[u8], base: usize) -> Result<Option<PageHashes>> {
    let mut entries = asn1::single(data, base, tag::SET)?.reader();
    let entry = entries.read(tag::SEQUENCE)?;
    entries.finish()?;
    let mut e = entry.reader();
    let version = read_oid(&mut e)?;
    let values = e.read(tag::SET)?;
    e.finish()?;
    let table = values.inner(tag::OCTET_STRING)?;
    let algorithm = match version {
        oid::PAGE_HASHES_V1 => HashAlgorithm::Sha1,
        oid::PAGE_HASHES_V2 => HashAlgorithm::Sha256,
        _ => return Ok(None),
    };
    let record = algorithm.digest_len().saturating_add(4);
    if table.content.is_empty() || table.content.len() % record != 0 {
        return Ok(None);
    }
    Ok(Some(PageHashes {
        algorithm,
        table: table.content.to_vec(),
    }))
}

fn parse_signer_info<'a>(
    info: &Tlv<'a>,
    content_type: &[u8],
    warnings: &mut Warnings,
) -> Result<Signer<'a>> {
    let mut r = info.expect(tag::SEQUENCE)?.reader();
    let version = read_small_uint(&mut r)?;
    let sid = parse_sid(&mut r)?;
    if version != sid_version(&sid) {
        warnings.push(SignatureWarning::SignerVersionMismatch(version));
    }
    let digest_alg = parse_digest_alg(&r.read(tag::SEQUENCE)?)?;
    let attrs = r
        .read_optional(tag::context_cons(0))?
        .ok_or(SignatureError::MissingAuthenticatedAttributes)?;
    let sig_alg_id = r.read(tag::SEQUENCE)?;
    let signature = r.read(tag::OCTET_STRING)?.content;
    let unsigned = r.read_optional(tag::context_cons(1))?;
    r.finish()?;

    let mut signed_attrs = attrs.raw.to_vec();
    if let Some(first) = signed_attrs.first_mut() {
        *first = tag::SET;
    }
    let auth = parse_authenticated_attributes(&attrs, content_type, warnings)?;
    let sig_alg = parse_signature_alg(&sig_alg_id, &digest_alg)?;

    let (mut nested, mut timestamps) = (Vec::new(), Vec::new());
    if let Some(unsigned) = unsigned {
        parse_unauthenticated_attributes(&unsigned, &mut nested, &mut timestamps, warnings)?;
    }
    Ok(Signer {
        sid,
        digest_alg,
        signed_attrs,
        message_digest: auth.message_digest,
        opus: auth.opus,
        statement_type: auth.statement_type,
        signing_time: auth.signing_time,
        signed_metadata: auth.signed_metadata,
        sig_alg,
        signature,
        nested,
        timestamps,
    })
}

pub(crate) fn parse_sid(r: &mut Reader<'_>) -> Result<SignerIdentifier> {
    Ok(match r.peek_tag() {
        Some(tag::SEQUENCE) => {
            let mut i = r.read(tag::SEQUENCE)?.reader();
            let issuer = i.read(tag::SEQUENCE)?;
            asn1::validate(&issuer)?;
            let serial = i.read(tag::INTEGER)?;
            i.finish()?;
            SignerIdentifier::IssuerAndSerial {
                issuer: issuer.raw.to_vec(),
                serial: asn1::integer_bytes(&serial)?.to_vec(),
            }
        }
        _ => SignerIdentifier::SubjectKeyId(r.read(tag::context_prim(0))?.content.to_vec()),
    })
}

pub(crate) const fn sid_version(sid: &SignerIdentifier) -> u32 {
    match sid {
        SignerIdentifier::IssuerAndSerial { .. } => 1,
        SignerIdentifier::SubjectKeyId(_) => 3,
    }
}

struct Authenticated<'a> {
    message_digest: &'a [u8],
    opus: Opus,
    statement_type: Option<StatementType>,
    signing_time: Option<i64>,
    signed_metadata: SignedMetadata,
}

pub(crate) fn read_attribute<'a>(r: &mut Reader<'a>) -> Result<(&'a [u8], Tlv<'a>)> {
    let mut a = r.read(tag::SEQUENCE)?.reader();
    let attr_type = read_oid(&mut a)?;
    let values = a.read(tag::SET)?;
    a.finish()?;
    Ok((attr_type, values))
}

pub(crate) fn single_value<'a>(attr_type: &[u8], values: &Tlv<'a>) -> Result<Tlv<'a>> {
    let mut v = values.reader();
    let count_error = || SignatureError::AttributeValueCount(ObjectId::from_der(attr_type));
    if v.is_empty() {
        return Err(count_error());
    }
    let value = v.read_any()?;
    if !v.is_empty() {
        return Err(count_error());
    }
    Ok(value)
}

fn set_once<T>(slot: &mut Option<T>, val: T, attr_type: &[u8]) -> Result<()> {
    if slot.replace(val).is_some() {
        Err(SignatureError::DuplicateAttribute(ObjectId::from_der(
            attr_type,
        )))
    } else {
        Ok(())
    }
}

fn parse_authenticated_attributes<'a>(
    attrs: &Tlv<'a>,
    expected_type: &[u8],
    warnings: &mut Warnings,
) -> Result<Authenticated<'a>> {
    let mut r = attrs.reader();
    let (mut content_type, mut message_digest, mut opus, mut statement_type, mut signing_time) =
        (None, None, None, None, None);
    let mut signed_metadata = SignedMetadata::default();
    let mut metadata_seen = [false; 10];
    while !r.is_empty() {
        let (attr_type, values) = read_attribute(&mut r)?;
        match attr_type {
            oid::CONTENT_TYPE => {
                set_once(
                    &mut content_type,
                    asn1::oid_bytes(&single_value(attr_type, &values)?)?,
                    attr_type,
                )?;
            }
            oid::MESSAGE_DIGEST => {
                let v = single_value(attr_type, &values)?.expect(tag::OCTET_STRING)?;
                set_once(&mut message_digest, v.content, attr_type)?;
            }
            oid::SIGNING_TIME => {
                set_once(
                    &mut signing_time,
                    asn1::time(&single_value(attr_type, &values)?)?,
                    attr_type,
                )?;
            }
            oid::SPC_SP_OPUS_INFO => {
                let v = single_value(attr_type, &values)?;
                set_once(&mut opus, parse_opus_info(&v, warnings)?, attr_type)?;
            }
            oid::SPC_STATEMENT_TYPE => {
                let v = single_value(attr_type, &values)?;
                set_once(&mut statement_type, parse_statement_type(&v)?, attr_type)?;
            }
            other => match signed_metadata_arc(other) {
                Some(arc) => {
                    let dup = || SignatureError::DuplicateAttribute(ObjectId::from_der(attr_type));
                    let seen = metadata_seen
                        .get_mut(usize::from(arc) - 1)
                        .ok_or_else(dup)?;
                    if std::mem::replace(seen, true) {
                        return Err(dup());
                    }
                    let value = single_value(attr_type, &values)?;
                    asn1::validate(&value)?;
                    match (signed_metadata_text(&value), signed_metadata.field_mut(arc)) {
                        (Some(text), Some(field)) => *field = Some(text),
                        _ => warnings.push(SignatureWarning::SignedMetadataUnreadable(
                            ObjectId::from_der(other),
                        )),
                    }
                }
                None => {
                    asn1::validate(&values)?;
                    warnings.push(SignatureWarning::UnknownAuthenticatedAttribute(
                        ObjectId::from_der(other),
                    ));
                }
            },
        }
    }
    let content_type = content_type
        .ok_or_else(|| SignatureError::MissingAttribute(ObjectId::from_der(oid::CONTENT_TYPE)))?;
    if content_type != expected_type {
        return Err(SignatureError::ContentTypeMismatch(ObjectId::from_der(
            content_type,
        )));
    }
    let message_digest = message_digest
        .ok_or_else(|| SignatureError::MissingAttribute(ObjectId::from_der(oid::MESSAGE_DIGEST)))?;
    Ok(Authenticated {
        message_digest,
        opus: opus.unwrap_or_default(),
        statement_type,
        signing_time,
        signed_metadata,
    })
}

fn signed_metadata_arc(attr_type: &[u8]) -> Option<u8> {
    match attr_type.strip_prefix(oid::SIGNED_METADATA_ARC)? {
        [arc @ 1..=10] => Some(*arc),
        _ => None,
    }
}

fn signed_metadata_text(value: &Tlv<'_>) -> Option<String> {
    if value.tag != tag::UTF8_STRING {
        return None;
    }
    let text = std::str::from_utf8(value.content).ok()?;
    (!text.contains('\0') && text.chars().count() <= asn1::MAX_TEXT_CHARS).then(|| text.to_owned())
}

fn parse_opus_info(value: &Tlv<'_>, warnings: &mut Warnings) -> Result<Opus> {
    let mut r = value.expect(tag::SEQUENCE)?.reader();
    let mut opus = Opus::default();
    if let Some(name) = r.read_optional(tag::context_cons(0))? {
        let mut n = name.reader();
        let inner = n.read_any()?;
        n.finish()?;
        if inner.tag != tag::context_prim(0) && inner.tag != tag::context_prim(1) {
            return Err(inner
                .error(asn1::Asn1ErrorKind::UnexpectedTag {
                    expected: tag::context_prim(0),
                    found: inner.tag,
                })
                .into());
        }
        opus.program_name = Some(spc_text(&inner, warnings)?);
    }
    if let Some(more) = r.read_optional(tag::context_cons(1))? {
        let mut m = more.reader();
        let link = m.read_any()?;
        m.finish()?;
        if link.tag == tag::context_prim(0) {
            let text = asn1::ascii_text(link.content);
            if text.truncated {
                warnings.push(SignatureWarning::TextTruncated);
            }
            opus.more_info_url = Some(text.text);
        } else {
            parse_spc_link(&link, warnings)?;
            warnings.push(SignatureWarning::UnreadLinkForm);
        }
    }
    r.finish()?;
    Ok(opus)
}

fn spc_text(inner: &Tlv<'_>, warnings: &mut Warnings) -> Result<String> {
    let text = if inner.tag == tag::context_prim(0) {
        asn1::bmp_text(inner.content, inner.offset)?
    } else {
        asn1::ascii_text(inner.content)
    };
    if text.truncated {
        warnings.push(SignatureWarning::TextTruncated);
    }
    Ok(text.text)
}

fn parse_statement_type(value: &Tlv<'_>) -> Result<StatementType> {
    let mut r = value.expect(tag::SEQUENCE)?.reader();
    let (mut individual, mut commercial, mut other) = (false, false, false);
    while !r.is_empty() {
        match read_oid(&mut r)? {
            oid::SPC_INDIVIDUAL => individual = true,
            oid::SPC_COMMERCIAL => commercial = true,
            _ => other = true,
        }
    }
    Ok(match (individual, commercial, other) {
        (true, false, false) => StatementType::Individual,
        (false, true, false) => StatementType::Commercial,
        _ => StatementType::Other,
    })
}

fn parse_unauthenticated_attributes<'a>(
    attrs: &Tlv<'a>,
    nested: &mut Vec<(&'a [u8], usize)>,
    timestamps: &mut Vec<TimestampToken>,
    warnings: &mut Warnings,
) -> Result<()> {
    let mut r = attrs.reader();
    while !r.is_empty() {
        let (attr_type, values) = read_attribute(&mut r)?;
        let kind = match attr_type {
            oid::NESTED_SIGNATURE => None,
            oid::COUNTER_SIGNATURE => Some(TimestampKind::CounterSignature),
            oid::RFC3161_TIMESTAMP | oid::TIMESTAMP_TOKEN => Some(TimestampKind::Rfc3161),
            other => {
                asn1::validate(&values)?;
                warnings.push(SignatureWarning::UnknownUnauthenticatedAttribute(
                    ObjectId::from_der(other),
                ));
                continue;
            }
        };
        let mut v = values.reader();
        while !v.is_empty() {
            let value = v.read_any()?;
            if kind.is_some() {
                asn1::validate(&value)?;
            }
            match kind {
                None if nested.len() < MAX_NESTED_COLLECTED => {
                    nested.push((value.raw, value.offset))
                }
                Some(kind) if timestamps.len() < MAX_TIMESTAMPS => {
                    timestamps.push(TimestampToken {
                        kind,
                        der: value.raw.to_vec(),
                    });
                }
                _ => warnings.push(SignatureWarning::LimitReached),
            }
        }
    }
    Ok(())
}

pub(crate) fn sig_oid_alg(alg: &[u8]) -> Option<SignatureAlgorithm> {
    Some(match alg {
        oid::MD2_WITH_RSA => SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Md2),
        oid::MD5_WITH_RSA => SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Md5),
        oid::SHA1_WITH_RSA => SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha1),
        oid::SHA256_WITH_RSA => SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256),
        oid::SHA384_WITH_RSA => SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha384),
        oid::SHA512_WITH_RSA => SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha512),
        oid::ECDSA_WITH_SHA1 => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1),
        oid::ECDSA_WITH_SHA256 => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        oid::ECDSA_WITH_SHA384 => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        oid::ECDSA_WITH_SHA512 => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
        _ => return None,
    })
}

pub(crate) fn parse_signature_alg(
    id: &Tlv<'_>,
    signer_digest: &DigestId,
) -> Result<SignatureAlgorithm> {
    let mut r = id.expect(tag::SEQUENCE)?.reader();
    let alg = read_oid(&mut r)?;
    let params = (!r.is_empty()).then(|| r.read_any()).transpose()?;
    r.finish()?;
    if let Some(p) = &params {
        asn1::validate(p)?;
    }
    let null_or_absent = params
        .as_ref()
        .is_none_or(|p| p.tag == tag::NULL && p.content.is_empty());
    let other = || SignatureAlgorithm::Other(ObjectId::from_der(alg));
    if let Some(sa) = sig_oid_alg(alg) {
        if !null_or_absent {
            return Err(SignatureError::AlgorithmParameters);
        }
        return if super::x509::signature_digest(&sa) == signer_digest.as_ref().ok().copied() {
            Ok(sa)
        } else {
            Err(SignatureError::InconsistentDigestAlgorithms)
        };
    }
    Ok(match alg {
        oid::RSA_ENCRYPTION | oid::EC_PUBLIC_KEY if !null_or_absent => {
            return Err(SignatureError::AlgorithmParameters);
        }
        oid::RSA_ENCRYPTION => match signer_digest {
            Ok(d) => SignatureAlgorithm::RsaPkcs1(*d),
            Err(_) => other(),
        },
        oid::EC_PUBLIC_KEY => match signer_digest {
            Ok(d) => SignatureAlgorithm::Ecdsa(*d),
            Err(_) => other(),
        },
        oid::RSASSA_PSS => parse_pss_params(params.as_ref())?.unwrap_or_else(other),
        oid::ED25519 if params.is_none() => SignatureAlgorithm::Ed25519,
        oid::ED448 if params.is_none() => SignatureAlgorithm::Ed448,
        oid::ED25519 | oid::ED448 => return Err(SignatureError::AlgorithmParameters),
        _ => other(),
    })
}

pub(crate) fn parse_pss_params(params: Option<&Tlv<'_>>) -> Result<Option<SignatureAlgorithm>> {
    let Some(params) = params else {
        return Err(SignatureError::AlgorithmParameters);
    };
    let mut r = params.expect(tag::SEQUENCE)?.reader();
    let (mut digest, mut mgf1_digest, mut mgf_known) =
        (Ok(DigestAlgorithm::Sha1), Ok(DigestAlgorithm::Sha1), true);
    let (mut salt_len, mut trailer) = (20, 1);
    if let Some(hash) = r.read_optional(tag::context_cons(0))? {
        digest = parse_digest_alg(&hash.inner(tag::SEQUENCE)?)?;
    }
    if let Some(mgf) = r.read_optional(tag::context_cons(1))? {
        let mut m = mgf.inner(tag::SEQUENCE)?.reader();
        mgf_known = read_oid(&mut m)? == oid::MGF1;
        if mgf_known {
            let hash = m.read(tag::SEQUENCE)?;
            m.finish()?;
            mgf1_digest = parse_digest_alg(&hash)?;
        } else {
            while !m.is_empty() {
                asn1::validate(&m.read_any()?)?;
            }
        }
    }
    if let Some(salt) = r.read_optional(tag::context_cons(2))? {
        salt_len = asn1::small_uint(&salt.inner(tag::INTEGER)?)?;
    }
    if let Some(field) = r.read_optional(tag::context_cons(3))? {
        trailer = asn1::small_uint(&field.inner(tag::INTEGER)?)?;
    }
    r.finish()?;
    Ok(match (digest, mgf1_digest, mgf_known, trailer) {
        (Ok(digest), Ok(mgf1_digest), true, 1) => Some(SignatureAlgorithm::RsaPss {
            digest,
            mgf1_digest,
            salt_len,
        }),
        _ => None,
    })
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CertKey<'a> {
    Rsa { der: &'a [u8], bits: u32 },
    Ec { curve: Curve, point: &'a [u8] },
}

impl<'a> CertKey<'a> {
    pub(crate) const fn to_public_key(self) -> super::crypto::PublicKey<'a> {
        match self {
            Self::Rsa { der, bits } => super::crypto::PublicKey::Rsa { der, bits },
            Self::Ec { curve, point } => super::crypto::PublicKey::Ec { curve, point },
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Certificate<'a> {
    pub issuer: &'a [u8],
    pub serial: &'a [u8],
    pub subject_key_id: Option<&'a [u8]>,
    pub key_alg: KeyAlgorithm,
    pub key_bits: Option<u32>,
    pub key: Option<CertKey<'a>>,
}

fn certificate_signature_is_der(cert: &Tlv<'_>) -> Result<()> {
    let mut r = cert.reader();
    let mut last = None;
    while !r.is_empty() {
        last = Some(r.read_any()?);
    }
    if let Some(value) = last.filter(|t| t.tag == tag::BIT_STRING) {
        asn1::bit_string_octets(&value)?;
    }
    Ok(())
}

pub(crate) fn parse_certificate(
    der: &[u8],
) -> std::result::Result<Certificate<'_>, asn1::Asn1Error> {
    let mut c = asn1::single(der, 0, tag::SEQUENCE)?.reader();
    let tbs = c.read(tag::SEQUENCE)?;
    c.read(tag::SEQUENCE)?;
    asn1::bit_string_octets(&c.read(tag::BIT_STRING)?)?;
    c.finish()?;

    let mut t = tbs.reader();
    t.read_optional(tag::context_cons(0))?;
    let serial = asn1::integer_bytes(&t.read(tag::INTEGER)?)?;
    t.read(tag::SEQUENCE)?;
    let issuer = t.read(tag::SEQUENCE)?.raw;
    t.read(tag::SEQUENCE)?;
    t.read(tag::SEQUENCE)?;
    let spki = t.read(tag::SEQUENCE)?;
    t.read_optional(tag::context_prim(1))?;
    t.read_optional(tag::context_prim(2))?;
    let mut subject_key_id = None;
    if let Some(ext) = t.read_optional(tag::context_cons(3))? {
        let mut l = ext.inner(tag::SEQUENCE)?.reader();
        while !l.is_empty() {
            let mut e = l.read(tag::SEQUENCE)?.reader();
            let id = read_oid(&mut e)?;
            e.read_optional(tag::BOOLEAN)?;
            let value = e.read(tag::OCTET_STRING)?;
            e.finish()?;
            if id == oid::SUBJECT_KEY_IDENTIFIER && subject_key_id.is_none() {
                subject_key_id = Some(value.inner(tag::OCTET_STRING)?.content);
            }
        }
    }
    t.finish()?;

    let (key_alg, key_bits, key) = parse_spki(&spki)?;
    Ok(Certificate {
        issuer,
        serial,
        subject_key_id,
        key_alg,
        key_bits,
        key,
    })
}

type Spki<'a> = (KeyAlgorithm, Option<u32>, Option<CertKey<'a>>);

pub(crate) fn parse_spki<'a>(spki: &Tlv<'a>) -> std::result::Result<Spki<'a>, asn1::Asn1Error> {
    let mut s = spki.reader();
    let alg_id = s.read(tag::SEQUENCE)?;
    let key_bits_tlv = s.read(tag::BIT_STRING)?;
    s.finish()?;
    let key = asn1::bit_string_octets(&key_bits_tlv)?;
    let mut a = alg_id.reader();
    let alg = read_oid(&mut a)?;
    let params = (!a.is_empty()).then(|| a.read_any()).transpose()?;
    a.finish()?;
    if let Some(p) = &params {
        asn1::validate(p)?;
    }
    let invalid_params = || Err(asn1::err(asn1::Asn1ErrorKind::InvalidValue, alg_id.offset));
    let null_or_absent = params
        .as_ref()
        .is_none_or(|p| p.tag == tag::NULL && p.content.is_empty());
    match alg {
        oid::RSA_ENCRYPTION if !null_or_absent => return invalid_params(),
        oid::ED25519 | oid::ED448 if params.is_some() => return invalid_params(),
        _ => {}
    }
    Ok(match alg {
        oid::RSA_ENCRYPTION | oid::RSASSA_PSS => {
            let mut k = asn1::single(key, key_bits_tlv.content_offset, tag::SEQUENCE)?.reader();
            let (_, bits) = asn1::unsigned_integer(&k.read(tag::INTEGER)?)?;
            asn1::unsigned_integer(&k.read(tag::INTEGER)?)?;
            k.finish()?;
            if alg == oid::RSASSA_PSS {
                (KeyAlgorithm::RsaPss, Some(bits), None)
            } else {
                (
                    KeyAlgorithm::Rsa,
                    Some(bits),
                    Some(CertKey::Rsa { der: key, bits }),
                )
            }
        }
        oid::EC_PUBLIC_KEY => {
            let curve_oid = match &params {
                Some(p) if p.tag == tag::OID => Some(asn1::oid_bytes(p)?),
                _ => None,
            };
            let (curve, bits) = match curve_oid {
                Some(oid::P256) => (Curve::P256, 256),
                Some(oid::P384) => (Curve::P384, 384),
                Some(oid::P521) => (Curve::P521, 521),
                Some(other) => {
                    return Ok((KeyAlgorithm::EcOther(ObjectId::from_der(other)), None, None));
                }
                None => return Ok((KeyAlgorithm::Other(ObjectId::from_der(alg)), None, None)),
            };
            (
                KeyAlgorithm::Ec(curve),
                Some(bits),
                Some(CertKey::Ec { curve, point: key }),
            )
        }
        oid::ED25519 => (KeyAlgorithm::Ed25519, Some(256), None),
        oid::ED448 => (KeyAlgorithm::Ed448, Some(456), None),
        other => (KeyAlgorithm::Other(ObjectId::from_der(other)), None, None),
    })
}

pub(crate) fn matches(cert: &Certificate<'_>, sid: &SignerIdentifier) -> bool {
    match sid {
        SignerIdentifier::IssuerAndSerial { issuer, serial } => {
            cert.issuer == issuer.as_slice() && cert.serial == serial.as_slice()
        }
        SignerIdentifier::SubjectKeyId(id) => cert.subject_key_id == Some(id.as_slice()),
    }
}
