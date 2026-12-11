//! Minimal strict DER reader for the X.509 and PKCS#8 structures SSO needs
//! (#204): an IdP signing certificate's public key and validity, and an RSA
//! private key for decrypting encrypted SAML assertions.

/// A DER decoding failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerError(pub &'static str);

impl std::fmt::Display for DerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;

/// `rsaEncryption`.
pub const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `id-ecPublicKey`.
pub const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime256v1`.
pub const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1`.
pub const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// A forward-only DER cursor.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `data`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Whether all input was consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The next tag without consuming it.
    #[must_use]
    pub fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// Reads one TLV and returns `(tag, value)`.
    pub fn read_any(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let (&tag, rest) = self.data.split_first().ok_or(DerError("truncated DER"))?;
        if tag & 0x1f == 0x1f {
            return Err(DerError("multi-byte DER tags are not supported"));
        }
        let (&first, rest) = rest.split_first().ok_or(DerError("truncated DER length"))?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return Err(DerError("bad DER length"));
            }
            let mut len = 0usize;
            for &b in &rest[..n] {
                len = (len << 8) | usize::from(b);
            }
            if rest[0] == 0 || len < 0x80 {
                return Err(DerError("non-minimal DER length"));
            }
            (len, &rest[n..])
        };
        if rest.len() < len {
            return Err(DerError("truncated DER value"));
        }
        let (value, rest) = rest.split_at(len);
        self.data = rest;
        Ok((tag, value))
    }

    /// Reads one TLV that must carry `tag`.
    pub fn read(&mut self, tag: u8) -> Result<&'a [u8], DerError> {
        let (t, v) = self.read_any()?;
        if t != tag {
            return Err(DerError("unexpected DER tag"));
        }
        Ok(v)
    }

    /// Reads a SEQUENCE and returns a reader over its contents.
    pub fn sequence(&mut self) -> Result<Self, DerError> {
        Ok(Self::new(self.read(SEQUENCE)?))
    }

    /// Reads a non-negative INTEGER as big-endian magnitude bytes (leading
    /// zero stripped).
    pub fn unsigned_integer(&mut self) -> Result<&'a [u8], DerError> {
        let v = self.read(INTEGER)?;
        match v {
            [] => Err(DerError("empty INTEGER")),
            [first, ..] if first & 0x80 != 0 => Err(DerError("negative INTEGER")),
            [0, rest @ ..] if !rest.is_empty() => {
                if rest[0] & 0x80 == 0 {
                    return Err(DerError("non-minimal INTEGER"));
                }
                Ok(rest)
            }
            _ => Ok(v),
        }
    }
}

/// The public key carried by a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertKey {
    /// RSA: the PKCS#1 `RSAPublicKey` DER, with the modulus and exponent.
    Rsa {
        /// `RSAPublicKey` DER.
        pkcs1: Vec<u8>,
        /// Modulus bit length.
        bits: usize,
    },
    /// ECDSA P-256 uncompressed point.
    P256(Vec<u8>),
    /// ECDSA P-384 uncompressed point.
    P384(Vec<u8>),
}

/// The parts of an X.509 certificate SSO uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// Subject public key.
    pub key: CertKey,
    /// `notBefore` (Unix seconds).
    pub not_before: i64,
    /// `notAfter` (Unix seconds).
    pub not_after: i64,
    /// SHA-256 fingerprint of the certificate DER (lowercase hex).
    pub sha256_fingerprint: String,
}

/// Parses an X.509 certificate.
///
/// # Errors
///
/// A [`DerError`] for malformed input or an unsupported key type.
pub fn parse_certificate(der: &[u8]) -> Result<CertInfo, DerError> {
    let mut outer = Reader::new(der);
    let mut cert = outer.sequence()?;
    if !outer.is_empty() {
        return Err(DerError("trailing data after certificate"));
    }
    let mut tbs = cert.sequence()?;
    // version [0] EXPLICIT (optional)
    if tbs.peek_tag() == Some(0xa0) {
        tbs.read_any()?;
    }
    tbs.read(INTEGER)?; // serial
    tbs.sequence()?; // signature algorithm
    tbs.sequence()?; // issuer
    let mut validity = tbs.sequence()?;
    let not_before = read_time(&mut validity)?;
    let not_after = read_time(&mut validity)?;
    tbs.sequence()?; // subject
    let spki_reader = tbs.sequence()?;
    let key = parse_spki(spki_reader)?;
    use sha2::Digest as _;
    let fp = sha2::Sha256::digest(der);
    Ok(CertInfo {
        key,
        not_before,
        not_after,
        sha256_fingerprint: super::super::audit::hex_encode(&fp),
    })
}

fn parse_spki(mut spki: Reader<'_>) -> Result<CertKey, DerError> {
    let mut alg = spki.sequence()?;
    let oid = alg.read(OID)?;
    let bits = spki.read(BIT_STRING)?;
    let (&unused, key) = bits.split_first().ok_or(DerError("empty BIT STRING"))?;
    if unused != 0 {
        return Err(DerError("unaligned BIT STRING"));
    }
    if oid == OID_RSA {
        let mut r = Reader::new(key);
        let mut seq = r.sequence()?;
        let n = seq.unsigned_integer()?;
        seq.unsigned_integer()?;
        let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
        if bits < 2048 {
            return Err(DerError("RSA keys shorter than 2048 bits are not accepted"));
        }
        // The signature verifier (ring `RSA_PKCS1_2048_8192_*`) accepts at
        // most 8192-bit moduli; refuse larger keys at setup, not at sign-in.
        if bits > 8192 {
            return Err(DerError("RSA keys longer than 8192 bits are not supported"));
        }
        Ok(CertKey::Rsa {
            pkcs1: key.to_vec(),
            bits,
        })
    } else if oid == OID_EC {
        let curve = alg.read(OID)?;
        if curve == OID_P256 && key.len() == 65 && key[0] == 4 {
            Ok(CertKey::P256(key.to_vec()))
        } else if curve == OID_P384 && key.len() == 97 && key[0] == 4 {
            Ok(CertKey::P384(key.to_vec()))
        } else {
            Err(DerError("unsupported EC curve or point encoding"))
        }
    } else {
        Err(DerError("unsupported certificate key algorithm"))
    }
}

fn digits(s: &[u8]) -> Result<i64, DerError> {
    let mut v = 0i64;
    for &c in s {
        if !c.is_ascii_digit() {
            return Err(DerError("bad time digit"));
        }
        v = v * 10 + i64::from(c - b'0');
    }
    Ok(v)
}

fn read_time(r: &mut Reader<'_>) -> Result<i64, DerError> {
    let (tag, v) = r.read_any()?;
    let (year, rest) = match tag {
        UTC_TIME if v.len() == 13 => {
            let y = digits(&v[..2])?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, &v[2..])
        }
        GENERALIZED_TIME if v.len() == 15 => (digits(&v[..4])?, &v[4..]),
        _ => return Err(DerError("unsupported certificate time")),
    };
    if rest.last() != Some(&b'Z') {
        return Err(DerError("certificate time must be UTC"));
    }
    let month = digits(&rest[0..2])?;
    let day = digits(&rest[2..4])?;
    let hour = digits(&rest[4..6])?;
    let min = digits(&rest[6..8])?;
    let sec = digits(&rest[8..10])?;
    let to_i8 = |v: i64| i8::try_from(v).map_err(|_| DerError("bad time field"));
    let dt = jiff::civil::DateTime::new(
        i16::try_from(year).map_err(|_| DerError("bad year"))?,
        to_i8(month)?,
        to_i8(day)?,
        to_i8(hour)?,
        to_i8(min)?,
        to_i8(sec)?,
        0,
    )
    .map_err(|_| DerError("invalid certificate date"))?;
    let ts = jiff::tz::TimeZone::UTC
        .to_timestamp(dt)
        .map_err(|_| DerError("invalid certificate date"))?;
    Ok(ts.as_second())
}

/// RSA private key components (big-endian magnitudes).
pub struct RsaPrivateParts {
    /// Modulus.
    pub n: Vec<u8>,
    /// Public exponent.
    pub e: Vec<u8>,
    /// Private exponent.
    pub d: Vec<u8>,
    /// First prime.
    pub p: Vec<u8>,
    /// Second prime.
    pub q: Vec<u8>,
}

impl Drop for RsaPrivateParts {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.d.zeroize();
        self.p.zeroize();
        self.q.zeroize();
    }
}

/// Parses an unencrypted PKCS#8 `PrivateKeyInfo` (or a bare PKCS#1
/// `RSAPrivateKey`) holding an RSA key.
///
/// # Errors
///
/// A [`DerError`] for malformed input or a non-RSA key.
pub fn parse_rsa_private_key(der: &[u8]) -> Result<RsaPrivateParts, DerError> {
    let mut outer = Reader::new(der);
    let mut seq = outer.sequence()?;
    let version = seq.unsigned_integer()?;
    if version != [0] {
        return Err(DerError("unsupported private key version"));
    }
    let pkcs1: &[u8] = if seq.peek_tag() == Some(SEQUENCE) {
        let mut alg = seq.sequence()?;
        if alg.read(OID)? != OID_RSA {
            return Err(DerError("private key is not RSA"));
        }
        seq.read(OCTET_STRING)?
    } else {
        der
    };
    let mut r = Reader::new(pkcs1);
    let mut k = r.sequence()?;
    if k.unsigned_integer()? != [0] {
        return Err(DerError("multi-prime RSA keys are not supported"));
    }
    let n = k.unsigned_integer()?.to_vec();
    let e = k.unsigned_integer()?.to_vec();
    let d = k.unsigned_integer()?.to_vec();
    let p = k.unsigned_integer()?.to_vec();
    let q = k.unsigned_integer()?.to_vec();
    Ok(RsaPrivateParts { n, e, d, p, q })
}

/// Decodes the first PEM block labelled `label` (or any label when `label`
/// is `None`) to DER; input that is not PEM is returned as-is (DER).
///
/// # Errors
///
/// A [`DerError`] when the PEM body is not valid base64.
pub fn pem_or_der(input: &[u8], label: Option<&str>) -> Result<Vec<u8>, DerError> {
    let Ok(text) = std::str::from_utf8(input) else {
        return Ok(input.to_vec());
    };
    let Some(start) = text.find("-----BEGIN ") else {
        return Ok(input.to_vec());
    };
    let after = &text[start + 11..];
    let label_end = after.find("-----").ok_or(DerError("malformed PEM"))?;
    let found = &after[..label_end];
    if let Some(want) = label
        && found != want
    {
        return Err(DerError("unexpected PEM label"));
    }
    let body_start = &after[label_end + 5..];
    let end = body_start
        .find("-----END ")
        .ok_or(DerError("malformed PEM"))?;
    decode_b64_lenient(&body_start[..end])
}

/// Decodes standard base64, ignoring ASCII whitespace.
///
/// # Errors
///
/// A [`DerError`] for invalid base64.
pub fn decode_b64_lenient(s: &str) -> Result<Vec<u8>, DerError> {
    use base64::Engine as _;
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| DerError("invalid base64"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_minimal_lengths_and_truncation() {
        assert!(
            Reader::new(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5])
                .read_any()
                .is_err()
        );
        assert!(Reader::new(&[0x30, 0x05, 1]).read_any().is_err());
        assert!(
            Reader::new(&[0x02, 0x02, 0x00, 0x01])
                .unsigned_integer()
                .is_err()
        );
        assert!(Reader::new(&[0x02, 0x01, 0x80]).unsigned_integer().is_err());
        assert_eq!(
            Reader::new(&[0x02, 0x02, 0x00, 0x80])
                .unsigned_integer()
                .unwrap(),
            &[0x80]
        );
    }

    #[test]
    fn pem_passthrough_and_label_check() {
        assert_eq!(pem_or_der(&[0x30, 0x00], None).unwrap(), vec![0x30, 0x00]);
        let pem = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
        assert_eq!(
            pem_or_der(pem.as_bytes(), Some("CERTIFICATE")).unwrap(),
            vec![0x30, 0x00]
        );
        assert!(pem_or_der(pem.as_bytes(), Some("PRIVATE KEY")).is_err());
    }

    #[test]
    fn parses_utc_and_generalized_times() {
        let mut r = Reader::new(b"\x17\x0d260101000000Z");
        assert_eq!(read_time(&mut r).unwrap(), 1_767_225_600);
        let mut r = Reader::new(b"\x18\x0f20500101000000Z");
        assert_eq!(read_time(&mut r).unwrap(), 2_524_608_000);
        let mut r = Reader::new(b"\x17\x0d261301000000Z");
        assert!(read_time(&mut r).is_err());
    }
}
