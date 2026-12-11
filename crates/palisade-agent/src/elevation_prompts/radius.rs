//! Pure RFC 2865 RADIUS wire packet codec, PAP password obfuscation, and
//! RFC 2548 MS-CHAPv2 Vendor-Specific Attributes (#156).
//!
//! Uses MD5 via the workspace's existing `palisade_fileid::hash::MultiHasher`
//! (backed by `md-5`) as mandated by RFC 2865 §3 and §5.2.

use std::fmt;

use palisade_fileid::hash::{AlgorithmSet, HashAlgorithm, MultiHasher};
use zeroize::Zeroizing;

use super::constant_time_eq;

/// Fixed RFC 2865 RADIUS packet header length in bytes (Code + ID + Length +
/// 16-byte Authenticator).
pub const RADIUS_HEADER_LEN: usize = 20;
/// Maximum RFC 2865 RADIUS packet length in bytes.
pub const RADIUS_MAX_PACKET_LEN: usize = 4_096;
/// Maximum PAP password length in bytes per RFC 2865 §5.2.
pub const RADIUS_MAX_PAP_PASSWORD_LEN: usize = 128;
/// RFC 2548 Enterprise Vendor-ID (311) for MS-CHAPv2 Vendor-Specific
/// Attributes.
pub const MSCHAPV2_VENDOR_ID: u32 = 311;
/// RFC 2548 vendor sub-attribute type for `MS-CHAP-Challenge` (16 bytes).
pub const MSCHAP_ATTR_CHALLENGE: u8 = 11;
/// RFC 2548 vendor sub-attribute type for `MS-CHAP2-Response` (50 bytes).
pub const MSCHAP_ATTR_RESPONSE2: u8 = 25;

/// Errors raised while encoding, decoding, or authenticating RADIUS packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RadiusError {
    /// Packet is shorter than [`RADIUS_HEADER_LEN`] or exceeds
    /// [`RADIUS_MAX_PACKET_LEN`].
    InvalidPacketLength(usize),
    /// Declared packet length header field does not match the actual buffer
    /// length.
    LengthMismatch {
        /// Declared length in header.
        declared: usize,
        /// Actual byte slice length.
        actual: usize,
    },
    /// Unknown or unsupported RADIUS packet code.
    UnknownCode(u8),
    /// Attribute TLV header or length byte (`< 2` or out of bounds) is invalid.
    MalformedAttribute,
    /// Shared secret was empty.
    EmptySharedSecret,
    /// PAP password exceeds 128 bytes or obfuscated length is not a non-zero
    /// multiple of 16 bytes.
    InvalidPapPasswordLength(usize),
    /// Response packet identifier did not match the outgoing request ID.
    IdentifierMismatch {
        /// Outgoing request ID.
        expected: u8,
        /// Incoming response ID.
        actual: u8,
    },
    /// RFC 2865 Response Authenticator MD5 verification failed.
    InvalidResponseAuthenticator,
    /// Packet is not an `Access-Accept`, `Access-Reject`, or `Access-Challenge`.
    UnexpectedResponseCode(RadiusCode),
    /// Username or attribute value exceeded RFC 2865 single-attribute ceiling
    /// (253 bytes).
    AttributeValueTooLong(usize),
}

impl fmt::Display for RadiusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPacketLength(n) => write!(
                f,
                "RADIUS packet length {n} outside {RADIUS_HEADER_LEN}..={RADIUS_MAX_PACKET_LEN}"
            ),
            Self::LengthMismatch { declared, actual } => write!(
                f,
                "RADIUS declared length {declared} does not match buffer length {actual}"
            ),
            Self::UnknownCode(c) => write!(f, "unknown RADIUS packet code {c}"),
            Self::MalformedAttribute => f.write_str("malformed RADIUS attribute TLV"),
            Self::EmptySharedSecret => f.write_str("RADIUS shared secret must not be empty"),
            Self::InvalidPapPasswordLength(n) => {
                write!(f, "invalid RADIUS PAP password length {n}")
            }
            Self::IdentifierMismatch { expected, actual } => write!(
                f,
                "RADIUS response identifier {actual} did not match request {expected}"
            ),
            Self::InvalidResponseAuthenticator => {
                f.write_str("RADIUS Response Authenticator verification failed")
            }
            Self::UnexpectedResponseCode(c) => {
                write!(f, "unexpected RADIUS response code {c:?}")
            }
            Self::AttributeValueTooLong(n) => {
                write!(f, "RADIUS attribute value length {n} exceeds 253 bytes")
            }
        }
    }
}

impl std::error::Error for RadiusError {}

/// RFC 2865 RADIUS packet code.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RadiusCode {
    /// `Access-Request` (code 1).
    AccessRequest = 1,
    /// `Access-Accept` (code 2).
    AccessAccept = 2,
    /// `Access-Reject` (code 3).
    AccessReject = 3,
    /// `Access-Challenge` (code 11).
    AccessChallenge = 11,
}

impl RadiusCode {
    /// Converts a wire packet code byte into [`RadiusCode`].
    ///
    /// # Errors
    ///
    /// Returns [`RadiusError::UnknownCode`] for unsupported packet codes.
    pub const fn from_wire(code: u8) -> Result<Self, RadiusError> {
        match code {
            1 => Ok(Self::AccessRequest),
            2 => Ok(Self::AccessAccept),
            3 => Ok(Self::AccessReject),
            11 => Ok(Self::AccessChallenge),
            other => Err(RadiusError::UnknownCode(other)),
        }
    }
}

/// Well-known RFC 2865 attribute types used in elevation MFA requests.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RadiusAttributeType {
    /// `User-Name` (1).
    UserName = 1,
    /// `User-Password` (2).
    UserPassword = 2,
    /// `NAS-IP-Address` (4).
    NasIpAddress = 4,
    /// `Reply-Message` (18).
    ReplyMessage = 18,
    /// `State` (24).
    State = 24,
    /// `Vendor-Specific` (26).
    VendorSpecific = 26,
    /// `NAS-Identifier` (32).
    NasIdentifier = 32,
    /// `Message-Authenticator` (80).
    MessageAuthenticator = 80,
}

/// A single RFC 2865 attribute TLV (`Type`, `Length`, `Value`).
#[derive(Clone, PartialEq, Eq)]
pub struct RadiusAttribute {
    /// Wire attribute type code.
    pub attr_type: u8,
    /// Raw attribute value bytes (0..=253 bytes).
    pub value: Vec<u8>,
}

impl RadiusAttribute {
    /// Constructs a validated attribute TLV.
    ///
    /// # Errors
    ///
    /// Returns [`RadiusError::AttributeValueTooLong`] if `value.len() > 253`.
    pub fn new(attr_type: u8, value: Vec<u8>) -> Result<Self, RadiusError> {
        if value.len() > 253 {
            return Err(RadiusError::AttributeValueTooLong(value.len()));
        }
        Ok(Self { attr_type, value })
    }
}

impl fmt::Debug for RadiusAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.attr_type == RadiusAttributeType::UserPassword as u8 {
            f.debug_struct("RadiusAttribute")
                .field("attr_type", &self.attr_type)
                .field("value", &"<redacted>")
                .finish()
        } else {
            f.debug_struct("RadiusAttribute")
                .field("attr_type", &self.attr_type)
                .field("value_len", &self.value.len())
                .finish()
        }
    }
}

/// Decoded RFC 2865 RADIUS packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadiusPacket {
    /// Packet code (`AccessRequest`, `AccessAccept`, `AccessReject`, `AccessChallenge`).
    pub code: RadiusCode,
    /// Packet identifier matching request and response.
    pub identifier: u8,
    /// 16-byte Request or Response Authenticator.
    pub authenticator: [u8; 16],
    /// Ordered list of attribute TLVs.
    pub attributes: Vec<RadiusAttribute>,
}

impl RadiusPacket {
    /// Returns the first `Reply-Message` (type 18) decoded as lossy UTF-8, if
    /// present.
    #[must_use]
    pub fn reply_message(&self) -> Option<String> {
        self.attributes
            .iter()
            .find(|a| a.attr_type == RadiusAttributeType::ReplyMessage as u8)
            .map(|a| String::from_utf8_lossy(&a.value).into_owned())
    }
}

/// RFC 2548 MS-CHAPv2 challenge and response material encoded inside
/// `Vendor-Specific` (type 26, Vendor-ID 311) attributes.
#[derive(Clone, PartialEq, Eq)]
pub struct MsChapV2Attributes {
    /// Challenge identifier byte.
    pub ident: u8,
    /// 16-byte `MS-CHAP-Challenge` (vendor type 11).
    pub authenticator_challenge: [u8; 16],
    /// 16-byte peer challenge inside `MS-CHAP2-Response` (vendor type 25).
    pub peer_challenge: [u8; 16],
    /// 24-byte NT-Response inside `MS-CHAP2-Response` (vendor type 25).
    pub nt_response: [u8; 24],
}

impl fmt::Debug for MsChapV2Attributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MsChapV2Attributes")
            .field("ident", &self.ident)
            .field("nt_response", &"<redacted>")
            .finish()
    }
}

impl MsChapV2Attributes {
    /// Encodes `MS-CHAP-Challenge` and `MS-CHAP2-Response` as RFC 2548
    /// `Vendor-Specific` (type 26) attributes.
    ///
    /// # Errors
    ///
    /// Returns [`RadiusError`] only on unexpected internal length overflow.
    pub fn to_vsa_attributes(&self) -> Result<[RadiusAttribute; 2], RadiusError> {
        let challenge_vsa = build_vsa(
            MSCHAPV2_VENDOR_ID,
            MSCHAP_ATTR_CHALLENGE,
            &self.authenticator_challenge,
        )?;
        let mut resp_payload = Vec::with_capacity(50);
        resp_payload.push(self.ident);
        resp_payload.push(0u8); // Flags (RFC 2548 §2.3.2: MUST be 0)
        resp_payload.extend_from_slice(&self.peer_challenge);
        resp_payload.extend_from_slice(&[0u8; 8]); // Reserved (8 zero octets)
        resp_payload.extend_from_slice(&self.nt_response);
        let response_vsa = build_vsa(MSCHAPV2_VENDOR_ID, MSCHAP_ATTR_RESPONSE2, &resp_payload)?;
        Ok([challenge_vsa, response_vsa])
    }
}

fn build_vsa(
    vendor_id: u32,
    vendor_type: u8,
    vendor_value: &[u8],
) -> Result<RadiusAttribute, RadiusError> {
    let sub_len = u8::try_from(vendor_value.len().saturating_add(2))
        .map_err(|_| RadiusError::AttributeValueTooLong(vendor_value.len()))?;
    let mut buf = Vec::with_capacity(4 + usize::from(sub_len));
    buf.extend_from_slice(&vendor_id.to_be_bytes());
    buf.push(vendor_type);
    buf.push(sub_len);
    buf.extend_from_slice(vendor_value);
    RadiusAttribute::new(RadiusAttributeType::VendorSpecific as u8, buf)
}

/// Computes RFC 2865 §5.2 MD5 PAP password obfuscation.
///
/// # Errors
///
/// Returns [`RadiusError::EmptySharedSecret`] or
/// [`RadiusError::InvalidPapPasswordLength`] if the password exceeds 128 bytes.
pub fn obfuscate_pap_password(
    password: &[u8],
    shared_secret: &[u8],
    request_authenticator: &[u8; 16],
) -> Result<Vec<u8>, RadiusError> {
    if shared_secret.is_empty() {
        return Err(RadiusError::EmptySharedSecret);
    }
    if password.len() > RADIUS_MAX_PAP_PASSWORD_LEN {
        return Err(RadiusError::InvalidPapPasswordLength(password.len()));
    }

    let padded_len = if password.is_empty() {
        16
    } else {
        password.len().div_ceil(16) * 16
    };
    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    padded[..password.len()].copy_from_slice(password);

    let mut out = Vec::with_capacity(padded_len);
    let mut prev_block: [u8; 16] = *request_authenticator;

    for chunk in padded.as_chunks::<16>().0 {
        let pad = md5_two(shared_secret, &prev_block);
        let mut cipher = [0u8; 16];
        for i in 0..16 {
            cipher[i] = chunk[i] ^ pad[i];
        }
        out.extend_from_slice(&cipher);
        prev_block = cipher;
    }

    Ok(out)
}

/// Reverses RFC 2865 §5.2 MD5 PAP password obfuscation, stripping trailing NUL
/// padding.
///
/// # Errors
///
/// Returns [`RadiusError::EmptySharedSecret`] or
/// [`RadiusError::InvalidPapPasswordLength`].
pub fn deobfuscate_pap_password(
    obfuscated: &[u8],
    shared_secret: &[u8],
    request_authenticator: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, RadiusError> {
    if shared_secret.is_empty() {
        return Err(RadiusError::EmptySharedSecret);
    }
    if obfuscated.is_empty()
        || !obfuscated.len().is_multiple_of(16)
        || obfuscated.len() > RADIUS_MAX_PAP_PASSWORD_LEN
    {
        return Err(RadiusError::InvalidPapPasswordLength(obfuscated.len()));
    }

    let mut plain = Zeroizing::new(Vec::with_capacity(obfuscated.len()));
    let mut prev_block: [u8; 16] = *request_authenticator;

    for chunk in obfuscated.as_chunks::<16>().0 {
        let pad = md5_two(shared_secret, &prev_block);
        for i in 0..16 {
            plain.push(chunk[i] ^ pad[i]);
        }
        prev_block = *chunk;
    }

    while plain.last() == Some(&0) {
        plain.pop();
    }
    Ok(plain)
}

/// Computes the 16-byte RFC 2865 §3 Response Authenticator:
/// `MD5(Code || ID || Length || RequestAuth || ResponseAttributes || Secret)`.
#[must_use]
pub fn compute_response_authenticator(
    code: RadiusCode,
    identifier: u8,
    length: u16,
    request_authenticator: &[u8; 16],
    attributes_wire: &[u8],
    shared_secret: &[u8],
) -> [u8; 16] {
    let mut hasher = MultiHasher::new(AlgorithmSet::MD5);
    hasher.update(&[code as u8, identifier]);
    hasher.update(&length.to_be_bytes());
    hasher.update(request_authenticator);
    hasher.update(attributes_wire);
    hasher.update(shared_secret);
    extract_md5(hasher)
}

/// Encodes a [`RadiusPacket`] into its RFC 2865 wire representation.
///
/// # Errors
///
/// Returns [`RadiusError`] if any attribute exceeds 253 bytes or the total
/// packet exceeds [`RADIUS_MAX_PACKET_LEN`].
pub fn encode_packet(packet: &RadiusPacket) -> Result<Vec<u8>, RadiusError> {
    let mut attrs_wire = Vec::new();
    for attr in &packet.attributes {
        if attr.value.len() > 253 {
            return Err(RadiusError::AttributeValueTooLong(attr.value.len()));
        }
        let attr_len = u8::try_from(attr.value.len() + 2)
            .map_err(|_| RadiusError::AttributeValueTooLong(attr.value.len()))?;
        attrs_wire.push(attr.attr_type);
        attrs_wire.push(attr_len);
        attrs_wire.extend_from_slice(&attr.value);
    }

    let total_len = RADIUS_HEADER_LEN.saturating_add(attrs_wire.len());
    if total_len > RADIUS_MAX_PACKET_LEN {
        return Err(RadiusError::InvalidPacketLength(total_len));
    }
    let total_u16 =
        u16::try_from(total_len).map_err(|_| RadiusError::InvalidPacketLength(total_len))?;

    let mut out = Vec::with_capacity(total_len);
    out.push(packet.code as u8);
    out.push(packet.identifier);
    out.extend_from_slice(&total_u16.to_be_bytes());
    out.extend_from_slice(&packet.authenticator);
    out.extend_from_slice(&attrs_wire);
    Ok(out)
}

/// Decodes a raw RFC 2865 RADIUS packet without verifying its authenticator.
///
/// # Errors
///
/// Returns [`RadiusError`] if the header, length, code, or any attribute TLV is
/// malformed.
pub fn decode_packet(raw: &[u8]) -> Result<RadiusPacket, RadiusError> {
    if raw.len() < RADIUS_HEADER_LEN || raw.len() > RADIUS_MAX_PACKET_LEN {
        return Err(RadiusError::InvalidPacketLength(raw.len()));
    }
    let code = RadiusCode::from_wire(raw[0])?;
    let identifier = raw[1];
    let declared = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if declared != raw.len() {
        return Err(RadiusError::LengthMismatch {
            declared,
            actual: raw.len(),
        });
    }
    let mut authenticator = [0u8; 16];
    authenticator.copy_from_slice(&raw[4..20]);

    let mut attributes = Vec::new();
    let mut cursor = RADIUS_HEADER_LEN;
    while cursor < raw.len() {
        if raw.len() - cursor < 2 {
            return Err(RadiusError::MalformedAttribute);
        }
        let attr_type = raw[cursor];
        let attr_len = usize::from(raw[cursor + 1]);
        if attr_len < 2 || cursor + attr_len > raw.len() {
            return Err(RadiusError::MalformedAttribute);
        }
        let value = raw[cursor + 2..cursor + attr_len].to_vec();
        attributes.push(RadiusAttribute { attr_type, value });
        cursor += attr_len;
    }

    Ok(RadiusPacket {
        code,
        identifier,
        authenticator,
        attributes,
    })
}

/// Decodes and cryptographically authenticates an incoming RADIUS response
/// packet against the outgoing request's `identifier`, `request_authenticator`,
/// and `shared_secret`.
///
/// # Errors
///
/// Returns [`RadiusError`] if the packet is malformed, the ID mismatches, the
/// code is not a response code, or the MD5 Response Authenticator fails
/// constant-time verification.
pub fn verify_response_packet(
    raw: &[u8],
    expected_identifier: u8,
    request_authenticator: &[u8; 16],
    shared_secret: &[u8],
) -> Result<RadiusPacket, RadiusError> {
    if shared_secret.is_empty() {
        return Err(RadiusError::EmptySharedSecret);
    }
    let packet = decode_packet(raw)?;
    if packet.identifier != expected_identifier {
        return Err(RadiusError::IdentifierMismatch {
            expected: expected_identifier,
            actual: packet.identifier,
        });
    }
    if packet.code == RadiusCode::AccessRequest {
        return Err(RadiusError::UnexpectedResponseCode(packet.code));
    }
    let length_u16 =
        u16::try_from(raw.len()).map_err(|_| RadiusError::InvalidPacketLength(raw.len()))?;
    let expected_auth = compute_response_authenticator(
        packet.code,
        packet.identifier,
        length_u16,
        request_authenticator,
        &raw[RADIUS_HEADER_LEN..],
        shared_secret,
    );
    if !constant_time_eq(&packet.authenticator, &expected_auth) {
        return Err(RadiusError::InvalidResponseAuthenticator);
    }
    Ok(packet)
}

/// Builds a wire-encoded RFC 2865 PAP `Access-Request` packet.
///
/// # Errors
///
/// Returns [`RadiusError`] if the shared secret, username, or password is
/// invalid.
pub fn build_pap_access_request(
    identifier: u8,
    request_authenticator: [u8; 16],
    username: &str,
    password: &[u8],
    shared_secret: &[u8],
    nas_identifier: Option<&str>,
) -> Result<Vec<u8>, RadiusError> {
    let obfuscated = obfuscate_pap_password(password, shared_secret, &request_authenticator)?;
    let mut attributes = vec![
        RadiusAttribute::new(
            RadiusAttributeType::UserName as u8,
            username.as_bytes().to_vec(),
        )?,
        RadiusAttribute::new(RadiusAttributeType::UserPassword as u8, obfuscated)?,
    ];
    if let Some(nas) = nas_identifier {
        attributes.push(RadiusAttribute::new(
            RadiusAttributeType::NasIdentifier as u8,
            nas.as_bytes().to_vec(),
        )?);
    }
    encode_packet(&RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier,
        authenticator: request_authenticator,
        attributes,
    })
}

/// Builds a wire-encoded RFC 2865 + RFC 2548 MS-CHAPv2 `Access-Request` packet.
///
/// # Errors
///
/// Returns [`RadiusError`] if any attribute exceeds RFC 2865 limits.
pub fn build_mschapv2_access_request(
    identifier: u8,
    request_authenticator: [u8; 16],
    username: &str,
    mschapv2: &MsChapV2Attributes,
    nas_identifier: Option<&str>,
) -> Result<Vec<u8>, RadiusError> {
    let [challenge_attr, response_attr] = mschapv2.to_vsa_attributes()?;
    let mut attributes = vec![
        RadiusAttribute::new(
            RadiusAttributeType::UserName as u8,
            username.as_bytes().to_vec(),
        )?,
        challenge_attr,
        response_attr,
    ];
    if let Some(nas) = nas_identifier {
        attributes.push(RadiusAttribute::new(
            RadiusAttributeType::NasIdentifier as u8,
            nas.as_bytes().to_vec(),
        )?);
    }
    encode_packet(&RadiusPacket {
        code: RadiusCode::AccessRequest,
        identifier,
        authenticator: request_authenticator,
        attributes,
    })
}

fn md5_two(a: &[u8], b: &[u8]) -> [u8; 16] {
    let mut hasher = MultiHasher::new(AlgorithmSet::MD5);
    hasher.update(a);
    hasher.update(b);
    extract_md5(hasher)
}

fn extract_md5(hasher: MultiHasher) -> [u8; 16] {
    let flat = hasher.finalize();
    let mut out = [0u8; 16];
    if let Some(digest) = flat.get(HashAlgorithm::Md5)
        && digest.as_bytes().len() == 16
    {
        out.copy_from_slice(digest.as_bytes());
    }
    out
}
