//! Test-only SAML IdP: keys are generated at run time and never committed.

use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use sha2::Digest as _;

use super::super::xml::{self, C14nOptions};
use super::DSIG_NS;

pub const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// DER helpers for building test certificates and keys.
pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else if len < 0x100 {
        out.extend([0x81, u8::try_from(len).unwrap()]);
    } else {
        out.extend([
            0x82,
            u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]);
    }
    out.extend_from_slice(body);
    out
}

pub fn int(mag: &[u8]) -> Vec<u8> {
    let mut m: Vec<u8> = mag.iter().copied().skip_while(|&b| b == 0).collect();
    if m.is_empty() {
        m.push(0);
    }
    if m[0] & 0x80 != 0 {
        m.insert(0, 0);
    }
    tlv(0x02, &m)
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]);
    seq(&[tlv(0x31, &atv)])
}

/// A self-signed P-256 certificate valid between two `UTCTime`s.
pub fn p256_cert_valid(
    pair: &EcdsaKeyPair,
    cn: &str,
    not_before: &[u8],
    not_after: &[u8],
) -> Vec<u8> {
    let alg = seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let spki_alg = seq(&[
        tlv(0x06, super::super::der::OID_EC),
        tlv(0x06, super::super::der::OID_P256),
    ]);
    let mut bits = vec![0u8];
    bits.extend_from_slice(pair.public_key().as_ref());
    let spki = seq(&[spki_alg, tlv(0x03, &bits)]);
    let validity = seq(&[tlv(0x17, not_before), tlv(0x17, not_after)]);
    let tbs = seq(&[
        tlv(0xa0, &int(&[2])),
        int(&[1]),
        alg.clone(),
        name(cn),
        validity,
        name(cn),
        spki,
    ]);
    let rng = SystemRandom::new();
    let sig = pair.sign(&rng, &tbs).unwrap();
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(sig.as_ref());
    seq(&[tbs, alg, tlv(0x03, &sig_bits)])
}

/// A test IdP holding a P-256 signing key and certificate.
pub struct TestIdp {
    pair: EcdsaKeyPair,
    pub cert_b64: String,
}

impl TestIdp {
    pub fn new() -> Self {
        Self::with_validity(b"200101000000Z", b"491231235959Z")
    }

    /// A test IdP whose certificate is valid between two `UTCTime`s.
    pub fn with_validity(not_before: &[u8], not_after: &[u8]) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let cert_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let cert = p256_cert_valid(&cert_pair, "palisade-test-idp", not_before, not_after);
        Self {
            pair,
            cert_b64: B64.encode(cert),
        }
    }

    /// Signs the element with `ID="{id}"` in `doc_xml` (enveloped,
    /// exclusive C14N, ECDSA-SHA256) and inserts the signature right after
    /// that element's `<saml:Issuer>` (or as its first child).
    pub fn sign(&self, doc_xml: &str, id: &str) -> String {
        let doc = xml::parse(doc_xml.as_bytes()).unwrap();
        let target = (0..doc.elements.len())
            .find(|&i| doc.attr(i, "ID") == Some(id))
            .unwrap();
        let canon = xml::exc_c14n(&doc, target, &C14nOptions::default());
        let digest = B64.encode(sha2::Sha256::digest(&canon));
        let signed_info = format!(
            "<ds:SignedInfo xmlns:ds=\"{DSIG_NS}\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"/><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        let si_doc = xml::parse(signed_info.as_bytes()).unwrap();
        let si_canon = xml::exc_c14n(&si_doc, 0, &C14nOptions::default());
        let rng = SystemRandom::new();
        let sig = B64.encode(self.pair.sign(&rng, &si_canon).unwrap());
        let inner = signed_info.replacen(&format!(" xmlns:ds=\"{DSIG_NS}\""), "", 1);
        let signature = format!(
            "<ds:Signature xmlns:ds=\"{DSIG_NS}\">{inner}<ds:SignatureValue>{sig}</ds:SignatureValue></ds:Signature>"
        );
        // Insert after the target's own (direct-child) Issuer, else as the
        // target's first child. Positions come from the parsed tree, so an
        // Issuer deeper in the subtree is never chosen.
        let open_start = doc_xml.find(&format!("ID=\"{id}\"")).unwrap();
        let open_end = open_start + doc_xml[open_start..].find('>').unwrap();
        let self_closing = doc_xml[..open_end].ends_with('/');
        let direct_issuer = doc
            .child_elements(target)
            .next()
            .filter(|&c| doc.is(c, super::SAML_NS, "Issuer"));
        if self_closing {
            let tag_start = doc_xml[..open_start].rfind('<').unwrap();
            let qname = doc_xml[tag_start + 1..]
                .split(|c: char| c.is_whitespace() || c == '/' || c == '>')
                .next()
                .unwrap();
            return format!(
                "{}>{signature}</{qname}>{}",
                &doc_xml[..open_end - 1],
                &doc_xml[open_end + 1..]
            );
        }
        let insert_at = if direct_issuer.is_some() {
            let after_open = open_end + 1;
            after_open
                + doc_xml[after_open..].find("</saml:Issuer>").unwrap()
                + "</saml:Issuer>".len()
        } else {
            open_end + 1
        };
        format!(
            "{}{}{}",
            &doc_xml[..insert_at],
            signature,
            &doc_xml[insert_at..]
        )
    }
}

/// Default SP/IdP identifiers used in tests.
pub const SP_ENTITY: &str = "https://palisade.example.test/sp";
pub const ACS: &str = "https://palisade.example.test/api/v1/sso/saml/acs";
pub const IDP_ENTITY: &str = "https://idp.example.test/realms/palisade";

/// An unsigned assertion issued at `now`.
pub fn assertion(
    id: &str,
    now: i64,
    in_response_to: Option<&str>,
    email: &str,
    groups: &[&str],
) -> String {
    let t = |off: i64| jiff::Timestamp::from_second(now + off).unwrap().to_string();
    let irt = in_response_to.map_or_else(String::new, |r| format!(" InResponseTo=\"{r}\""));
    let group_values: String = groups
        .iter()
        .map(|g| {
            format!(
                "<saml:AttributeValue>{}</saml:AttributeValue>",
                xml::escape(g)
            )
        })
        .collect();
    format!(
        "<saml:Assertion xmlns:saml=\"{SAML}\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{now_s}\"><saml:Issuer>{IDP_ENTITY}</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{email}</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData{irt} NotOnOrAfter=\"{exp}\" Recipient=\"{ACS}\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"{nb}\" NotOnOrAfter=\"{exp}\"><saml:AudienceRestriction><saml:Audience>{SP_ENTITY}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant=\"{now_s}\" SessionIndex=\"_s1\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name=\"email\"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name=\"groups\">{group_values}</saml:Attribute></saml:AttributeStatement></saml:Assertion>",
        SAML = super::SAML_NS,
        now_s = t(0),
        nb = t(-30),
        exp = t(300),
    )
}

/// Wraps assertion XML (signed or encrypted) in a `Response`.
pub fn response(inner: &str, now: i64, in_response_to: Option<&str>) -> String {
    let t = jiff::Timestamp::from_second(now).unwrap().to_string();
    let irt = in_response_to.map_or_else(String::new, |r| format!(" InResponseTo=\"{r}\""));
    format!(
        "<samlp:Response xmlns:samlp=\"{P}\" xmlns:saml=\"{S}\" ID=\"_resp1\" Version=\"2.0\" IssueInstant=\"{t}\" Destination=\"{ACS}\"{irt}><saml:Issuer>{IDP_ENTITY}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>{inner}</samlp:Response>",
        P = super::SAMLP_NS,
        S = super::SAML_NS,
    )
}

/// A deterministic RNG for repeatable throwaway RSA test keys.
pub struct TestRng {
    seed: [u8; 32],
    counter: u64,
}

impl TestRng {
    pub fn new(label: &str) -> Self {
        Self {
            seed: sha2::Sha256::digest(format!("palisade identity test key: {label}")).into(),
            counter: 0,
        }
    }
}

impl rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(32) {
            let mut h = sha2::Sha256::new();
            h.update(self.seed);
            h.update(self.counter.to_le_bytes());
            self.counter += 1;
            let out = h.finalize();
            chunk.copy_from_slice(&out[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for TestRng {}

/// A 2048-bit RSA SP key and its PKCS#1 DER encoding.
pub fn sp_rsa_key() -> (rsa::PrivateKey, Vec<u8>) {
    use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
    let mut rng = TestRng::new("sp-encryption");
    let key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
    let primes = key.primes();
    let der = seq(&[
        int(&[0]),
        int(&key.n_bytes()),
        int(&key.e_bytes()),
        int(&key.d().to_be_bytes()),
        int(&primes[0].to_be_bytes()),
        int(&primes[1].to_be_bytes()),
        int(&[0]),
        int(&[0]),
        int(&[0]),
    ]);
    (key, der)
}

/// Encrypts `assertion_xml` for `sp_key` with RSA-OAEP (SHA-1 MGF1) and
/// AES-256-GCM, returning an `EncryptedAssertion` element.
pub fn encrypt(assertion_xml: &str, sp_key: &rsa::PrivateKey, cbc: bool) -> String {
    let mut rng = TestRng::new("cek");
    let mut cek = [0u8; 32];
    rand_core::TryRng::try_fill_bytes(&mut rng, &mut cek).unwrap();
    let iv = [7u8; 12];
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &cek).unwrap(),
    );
    let mut buf = assertion_xml.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        ring::aead::Nonce::assume_unique_for_key(iv),
        ring::aead::Aad::empty(),
        &mut buf,
    )
    .unwrap();
    let mut blob = iv.to_vec();
    blob.extend_from_slice(&buf);
    let wrapped = sp_key
        .to_public_key()
        .encrypt(
            &mut rng,
            rsa::Oaep::<sha1::Sha1, sha1::Sha1>::new_with_mgf_hash(),
            &cek,
        )
        .unwrap();
    let data_alg = if cbc {
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
    } else {
        "http://www.w3.org/2009/xmlenc11#aes256-gcm"
    };
    format!(
        "<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMethod Algorithm=\"{data_alg}\"/><ds:KeyInfo xmlns:ds=\"{DSIG_NS}\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>",
        B64.encode(wrapped),
        B64.encode(blob),
    )
}
