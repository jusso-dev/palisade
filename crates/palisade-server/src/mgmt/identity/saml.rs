//! SAML 2.0 service provider (#204): SP-initiated `AuthnRequest` over the
//! HTTP-Redirect binding, `Response` validation over the HTTP-POST binding,
//! encrypted assertions, IdP metadata import and SP metadata export.
//!
//! Signature-wrapping (XSW) defences:
//! - the response must hold exactly one assertion (plain or encrypted), as a
//!   direct child of the root `Response`;
//! - that assertion must carry its own enveloped signature whose single
//!   reference names that exact element's `ID`;
//! - every value used (subject, conditions, attributes) is read from that
//!   same element, never searched for elsewhere in the document;
//! - `ID` values must be unique across the document;
//! - comments are removed before values are read, so comment injection
//!   cannot truncate a value the signature covers;
//! - the signing key only ever comes from configured IdP certificates.
//!
//! Replay defences: a replay cache keyed by assertion `ID` (kept until the
//! assertion expires), a maximum assertion age, `InResponseTo` bound to a
//! single-use pending request, and IdP-initiated responses refused unless
//! explicitly enabled for the connection.

use std::collections::BTreeMap;

use base64::Engine as _;

use super::der::{self, CertKey};
use super::dsig::{self, DSIG_NS};
use super::xml::{self, Document};
use crate::mgmt::tracked::{Part, TouchMap, Tracked, lock_tracked};

/// SAML 2.0 assertion namespace.
pub const SAML_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// SAML 2.0 protocol namespace.
pub const SAMLP_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// SAML 2.0 metadata namespace.
pub const MD_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// HTTP-Redirect binding URI.
pub const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
/// HTTP-POST binding URI.
pub const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

/// Largest base64 `SAMLResponse` accepted.
pub const MAX_RESPONSE_B64: usize = 700 * 1024;
/// Allowed clock skew in seconds.
pub const CLOCK_SKEW_SECS: i64 = 60;
/// Oldest `IssueInstant` accepted (seconds), bounding the replay window.
pub const MAX_ASSERTION_AGE_SECS: i64 = 5 * 60;
const MAX_REPLAY_ENTRIES: usize = 100_000;

/// A SAML validation failure. Messages are safe to log and to audit; they
/// never include assertion content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlError(pub String);

impl std::fmt::Display for SamlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn fail(msg: impl Into<String>) -> SamlError {
    SamlError(msg.into())
}

/// What a validator needs to know about the SP and the IdP.
#[derive(Debug, Clone)]
pub struct SamlTrust {
    /// SP entity ID (expected `Audience`).
    pub sp_entity_id: String,
    /// SP ACS URL (expected `Destination` and `Recipient`).
    pub acs_url: String,
    /// IdP entity ID (expected `Issuer`).
    pub idp_entity_id: String,
    /// IdP signing keys.
    pub idp_keys: Vec<CertKey>,
    /// Whether unsolicited (IdP-initiated) responses are accepted.
    pub allow_idp_initiated: bool,
    /// Whether assertions must be encrypted.
    pub require_encrypted: bool,
}

/// The verified result of a SAML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlAssertion {
    /// Assertion `ID` (used for replay detection).
    pub assertion_id: String,
    /// Subject `NameID`.
    pub name_id: String,
    /// `NameID` format, when given.
    pub name_id_format: Option<String>,
    /// `SessionIndex`, when given.
    pub session_index: Option<String>,
    /// `AuthnInstant` (Unix seconds).
    pub authn_instant: i64,
    /// Earliest `NotOnOrAfter` of the accepted conditions (Unix seconds).
    pub not_on_or_after: i64,
    /// Last second at which this assertion could still pass validation
    /// (Unix seconds); the replay cache holds its ID at least this long.
    pub replay_until: i64,
    /// Attributes by `Name` (and `FriendlyName`, when present).
    pub attributes: BTreeMap<String, Vec<String>>,
    /// Whether the assertion arrived encrypted.
    pub was_encrypted: bool,
}

/// Parses an `xs:dateTime` in UTC (or with an offset) to Unix seconds.
fn parse_instant(s: &str) -> Result<i64, SamlError> {
    s.trim()
        .parse::<jiff::Timestamp>()
        .map(jiff::Timestamp::as_second)
        .map_err(|_| fail("invalid SAML timestamp"))
}

fn required_attr<'a>(doc: &'a Document, idx: usize, name: &str) -> Result<&'a str, SamlError> {
    doc.attr(idx, name)
        .ok_or_else(|| fail(format!("missing required attribute '{name}'")))
}

fn sx(e: xml::XmlError) -> SamlError {
    fail(e.0)
}

/// Decrypts an `EncryptedAssertion` with the SP's RSA private key.
///
/// Allowed algorithms: key transport RSA-OAEP (`rsa-oaep-mgf1p` or xmlenc 1.1
/// `rsa-oaep`); content encryption AES-128-GCM or AES-256-GCM. RSA PKCS#1
/// v1.5 key transport and CBC content encryption are refused (padding
/// oracles).
fn decrypt_assertion(
    doc: &Document,
    enc_assertion: usize,
    sp_key: &rsa::PrivateKey,
) -> Result<Vec<u8>, SamlError> {
    let enc_data = doc
        .single_child(enc_assertion, XENC_NS, "EncryptedData")
        .map_err(sx)?
        .ok_or_else(|| fail("EncryptedAssertion has no EncryptedData"))?;
    let method = doc
        .single_child(enc_data, XENC_NS, "EncryptionMethod")
        .map_err(sx)?
        .ok_or_else(|| fail("EncryptedData has no EncryptionMethod"))?;
    let data_alg = required_attr(doc, method, "Algorithm")?;
    let aead_alg: &'static ring::aead::Algorithm = match data_alg {
        "http://www.w3.org/2009/xmlenc11#aes256-gcm" => &ring::aead::AES_256_GCM,
        "http://www.w3.org/2009/xmlenc11#aes128-gcm" => &ring::aead::AES_128_GCM,
        _ => {
            return Err(fail(
                "assertion content encryption must be AES-GCM (CBC is refused)",
            ));
        }
    };

    // The EncryptedKey may sit inside EncryptedData/KeyInfo or as a sibling.
    let mut enc_keys = doc.descendants_named(enc_data, XENC_NS, "EncryptedKey");
    enc_keys.extend(doc.children_named(enc_assertion, XENC_NS, "EncryptedKey"));
    let [enc_key] = enc_keys.as_slice() else {
        return Err(fail("expected exactly one EncryptedKey"));
    };
    let key_method = doc
        .single_child(*enc_key, XENC_NS, "EncryptionMethod")
        .map_err(sx)?
        .ok_or_else(|| fail("EncryptedKey has no EncryptionMethod"))?;
    let key_alg = required_attr(doc, key_method, "Algorithm")?;
    let digest = doc
        .single_child(key_method, DSIG_NS, "DigestMethod")
        .map_err(sx)?
        .map(|d| required_attr(doc, d, "Algorithm"))
        .transpose()?;
    let mgf = doc
        .single_child(key_method, XENC11_NS, "MGF")
        .map_err(sx)?
        .map(|d| required_attr(doc, d, "Algorithm"))
        .transpose()?;
    let wrapped = cipher_value(doc, *enc_key)?;
    let cek = match key_alg {
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" => match digest {
            None | Some("http://www.w3.org/2000/09/xmldsig#sha1") => {
                oaep_decrypt::<sha1::Sha1, sha1::Sha1>(sp_key, &wrapped)?
            }
            Some("http://www.w3.org/2001/04/xmlenc#sha256") => {
                oaep_decrypt::<sha2::Sha256, sha1::Sha1>(sp_key, &wrapped)?
            }
            _ => return Err(fail("unsupported RSA-OAEP digest")),
        },
        "http://www.w3.org/2009/xmlenc11#rsa-oaep" => {
            let mgf_sha256 = match mgf {
                None | Some("http://www.w3.org/2009/xmlenc11#mgf1sha1") => false,
                Some("http://www.w3.org/2009/xmlenc11#mgf1sha256") => true,
                _ => return Err(fail("unsupported RSA-OAEP MGF")),
            };
            match (digest, mgf_sha256) {
                (None | Some("http://www.w3.org/2000/09/xmldsig#sha1"), false) => {
                    oaep_decrypt::<sha1::Sha1, sha1::Sha1>(sp_key, &wrapped)?
                }
                (Some("http://www.w3.org/2001/04/xmlenc#sha256"), false) => {
                    oaep_decrypt::<sha2::Sha256, sha1::Sha1>(sp_key, &wrapped)?
                }
                (Some("http://www.w3.org/2001/04/xmlenc#sha256"), true) => {
                    oaep_decrypt::<sha2::Sha256, sha2::Sha256>(sp_key, &wrapped)?
                }
                _ => return Err(fail("unsupported RSA-OAEP digest")),
            }
        }
        _ => {
            return Err(fail(
                "assertion key transport must be RSA-OAEP (PKCS#1 v1.5 is refused)",
            ));
        }
    };
    let cek = zeroize::Zeroizing::new(cek);
    if cek.len() != aead_alg.key_len() {
        return Err(fail("decrypted content key has the wrong length"));
    }
    let blob = cipher_value(doc, enc_data)?;
    // xmlenc 1.1 AES-GCM: 12-byte IV || ciphertext || 16-byte tag.
    if blob.len() < 12 + 16 {
        return Err(fail("encrypted assertion is too short"));
    }
    let (iv, ct) = blob.split_at(12);
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(aead_alg, &cek).map_err(|_| fail("bad content key"))?,
    );
    let nonce = ring::aead::Nonce::try_assume_unique_for_key(iv).map_err(|_| fail("bad IV"))?;
    let mut buf = ct.to_vec();
    let plain = key
        .open_in_place(nonce, ring::aead::Aad::empty(), &mut buf)
        .map_err(|_| fail("encrypted assertion failed authentication"))?;
    Ok(plain.to_vec())
}

fn cipher_value(doc: &Document, owner: usize) -> Result<Vec<u8>, SamlError> {
    let cd = doc
        .single_child(owner, XENC_NS, "CipherData")
        .map_err(sx)?
        .ok_or_else(|| fail("missing CipherData"))?;
    let cv = doc
        .single_child(cd, XENC_NS, "CipherValue")
        .map_err(sx)?
        .ok_or_else(|| fail("missing CipherValue"))?;
    der::decode_b64_lenient(&doc.text(cv)).map_err(|_| fail("invalid CipherValue"))
}

struct SysRng;

/// The OS CSPRNG failed to produce bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngFailure;

impl std::fmt::Display for RngFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("system random number generator failed")
    }
}

impl std::error::Error for RngFailure {}

impl rand_core::TryRng for SysRng {
    type Error = RngFailure;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        use ring::rand::SecureRandom as _;
        // A failed fill is reported, so `decrypt_blinded` returns
        // `Error::Rng` and the response is rejected rather than decrypted
        // without blinding.
        ring::rand::SystemRandom::new()
            .fill(dst)
            .map_err(|_| RngFailure)
    }
}

impl rand_core::TryCryptoRng for SysRng {}

fn oaep_decrypt<D, M>(key: &rsa::PrivateKey, wrapped: &[u8]) -> Result<Vec<u8>, SamlError>
where
    D: sha2::Digest + sha2::digest::FixedOutputReset,
    M: sha2::Digest + sha2::digest::FixedOutputReset,
{
    key.decrypt_blinded(&mut SysRng, rsa::Oaep::<D, M>::new_with_mgf_hash(), wrapped)
        .map_err(|_| fail("could not decrypt the assertion key"))
}

/// Loads the SP decryption key from PEM or DER (PKCS#8 or PKCS#1).
///
/// # Errors
///
/// A [`SamlError`] when the key is not a usable RSA key of at least 2048 bits.
pub fn load_sp_private_key(pem_or_der: &[u8]) -> Result<rsa::PrivateKey, SamlError> {
    let der_bytes = zeroize::Zeroizing::new(
        der::pem_or_der(pem_or_der, None).map_err(|e| fail(format!("SP key: {e}")))?,
    );
    let parts = der::parse_rsa_private_key(&der_bytes).map_err(|e| fail(format!("SP key: {e}")))?;
    let bits = u32::try_from(parts.n.len() * 8).map_err(|_| fail("SP key is too large"))?;
    if bits < 2048 {
        return Err(fail("SP key must be at least 2048 bits"));
    }
    let e_bits = u32::try_from(parts.e.len() * 8).map_err(|_| fail("SP key exponent too large"))?;
    let uint = |b: &[u8], w: u32| {
        crypto_bigint_from(b, w).ok_or_else(|| fail("SP key component is malformed"))
    };
    let n = uint(&parts.n, bits)?;
    let e = uint(&parts.e, e_bits)?;
    let d = uint(&parts.d, bits)?;
    let p = uint(&parts.p, bits)?;
    let q = uint(&parts.q, bits)?;
    rsa::PrivateKey::from_components(n, e, d, vec![p, q])
        .map_err(|_| fail("SP key components are inconsistent"))
}

fn crypto_bigint_from(bytes: &[u8], bits: u32) -> Option<rsa::BoxedUint> {
    rsa::BoxedUint::from_be_slice(bytes, bits).ok()
}

fn check_unique_ids(doc: &Document) -> Result<(), SamlError> {
    let mut seen = std::collections::BTreeSet::new();
    for e in &doc.elements {
        for a in &e.attrs {
            if a.ns.is_empty()
                && (a.local == "ID" || a.local == "Id")
                && !seen.insert(a.value.clone())
            {
                return Err(fail("duplicate ID values in SAML document"));
            }
        }
    }
    Ok(())
}

/// Validates a base64 `SAMLResponse` from the HTTP-POST binding.
///
/// `expected_request_id` is the ID of the pending SP-initiated request this
/// response must answer; `None` means the response is unsolicited.
///
/// # Errors
///
/// A [`SamlError`] when any check fails.
pub fn validate_response(
    trust: &SamlTrust,
    response_b64: &str,
    expected_request_id: Option<&str>,
    sp_key: Option<&rsa::PrivateKey>,
    now: i64,
) -> Result<SamlAssertion, SamlError> {
    if response_b64.len() > MAX_RESPONSE_B64 {
        return Err(fail("SAMLResponse is too large"));
    }
    let raw =
        der::decode_b64_lenient(response_b64).map_err(|_| fail("SAMLResponse is not base64"))?;
    let doc = xml::parse(&raw).map_err(sx)?;
    let root = doc.root();
    if !doc.is(root, SAMLP_NS, "Response") {
        return Err(fail("document is not a SAML Response"));
    }
    check_unique_ids(&doc)?;
    if doc.attr(root, "Version") != Some("2.0") {
        return Err(fail("unsupported SAML version"));
    }
    required_attr(&doc, root, "ID")?;
    if let Some(dest) = doc.attr(root, "Destination")
        && dest != trust.acs_url
    {
        return Err(fail("Response Destination does not match this ACS URL"));
    }
    let in_response_to = doc.attr(root, "InResponseTo");
    match (expected_request_id, in_response_to) {
        (Some(want), Some(got)) if want == got => {}
        (Some(_), _) => return Err(fail("Response InResponseTo does not match the request")),
        (None, None) if trust.allow_idp_initiated => {}
        (None, None) => return Err(fail("IdP-initiated SAML is disabled for this connection")),
        (None, Some(_)) => return Err(fail("Response answers an unknown or used request")),
    }
    if let Some(issuer) = doc.single_child(root, SAML_NS, "Issuer").map_err(sx)?
        && doc.text(issuer).trim() != trust.idp_entity_id
    {
        return Err(fail("Response Issuer does not match the IdP"));
    }
    let status = doc
        .single_child(root, SAMLP_NS, "Status")
        .map_err(sx)?
        .ok_or_else(|| fail("Response has no Status"))?;
    let code = doc
        .single_child(status, SAMLP_NS, "StatusCode")
        .map_err(sx)?
        .ok_or_else(|| fail("Response has no StatusCode"))?;
    if doc.attr(code, "Value") != Some(SUCCESS) {
        return Err(fail("IdP reported an unsuccessful status"));
    }
    // A signed Response is optional, but when present it must verify.
    if !doc.children_named(root, DSIG_NS, "Signature").is_empty() {
        dsig::verify_enveloped(&doc, root, &trust.idp_keys)
            .map_err(|e| fail(format!("Response signature: {e}")))?;
    }

    let plain = doc.children_named(root, SAML_NS, "Assertion");
    let encrypted = doc.children_named(root, SAML_NS, "EncryptedAssertion");
    // Exactly one assertion anywhere in the document: wrapped or nested
    // copies are a signature-wrapping signal.
    let all_assertions = doc.descendants_named(root, SAML_NS, "Assertion").len()
        + doc
            .descendants_named(root, SAML_NS, "EncryptedAssertion")
            .len();
    if plain.len() + encrypted.len() != 1 || all_assertions != 1 {
        return Err(fail("Response must contain exactly one assertion"));
    }

    let (adoc, assertion, was_encrypted) = if let [enc] = encrypted.as_slice() {
        let key = sp_key.ok_or_else(|| fail("encrypted assertion but no SP decryption key"))?;
        let plaintext = decrypt_assertion(&doc, *enc, key)?;
        // Re-parse the plaintext with the namespaces in scope at the
        // EncryptedAssertion so prefixes declared on the Response resolve.
        let mut wrapped = String::from("<w");
        for (p, u) in doc.in_scope(*enc) {
            if p.is_empty() {
                wrapped.push_str(" xmlns=\"");
            } else {
                wrapped.push_str(" xmlns:");
                wrapped.push_str(&p);
                wrapped.push_str("=\"");
            }
            wrapped.push_str(&xml::escape(&u));
            wrapped.push('"');
        }
        wrapped.push('>');
        let body = std::str::from_utf8(&plaintext)
            .map_err(|_| fail("decrypted assertion is not UTF-8"))?;
        // Drop an optional leading XML declaration; any other declaration,
        // processing instruction or DTD is rejected by the strict parser.
        let mut body = body.trim_start_matches('\u{FEFF}').trim_start();
        if body.starts_with("<?xml ")
            && let Some(end) = body.find("?>")
        {
            body = &body[end + 2..];
        }
        wrapped.push_str(body);
        wrapped.push_str("</w>");
        let adoc = xml::parse(wrapped.as_bytes()).map_err(sx)?;
        let kids: Vec<usize> = adoc.child_elements(adoc.root()).collect();
        let [a] = kids.as_slice() else {
            return Err(fail("decrypted content must be exactly one assertion"));
        };
        if !adoc.is(*a, SAML_NS, "Assertion") {
            return Err(fail("decrypted content is not an assertion"));
        }
        check_unique_ids(&adoc)?;
        let a = *a;
        (adoc, a, true)
    } else {
        if trust.require_encrypted {
            return Err(fail("this connection requires encrypted assertions"));
        }
        (doc.clone(), plain[0], false)
    };

    // The assertion itself must be signed (a signed Response alone is not
    // enough, since the assertion is what carries identity).
    dsig::verify_enveloped(&adoc, assertion, &trust.idp_keys)
        .map_err(|e| fail(format!("Assertion signature: {e}")))?;

    read_assertion(
        &adoc,
        assertion,
        trust,
        expected_request_id,
        now,
        was_encrypted,
    )
}

fn read_assertion(
    doc: &Document,
    a: usize,
    trust: &SamlTrust,
    expected_request_id: Option<&str>,
    now: i64,
    was_encrypted: bool,
) -> Result<SamlAssertion, SamlError> {
    let assertion_id = required_attr(doc, a, "ID")?.to_owned();
    if doc.attr(a, "Version") != Some("2.0") {
        return Err(fail("unsupported assertion version"));
    }
    let issue_instant = parse_instant(required_attr(doc, a, "IssueInstant")?)?;
    if issue_instant > now + CLOCK_SKEW_SECS {
        return Err(fail("assertion IssueInstant is in the future"));
    }
    if now - issue_instant > MAX_ASSERTION_AGE_SECS + CLOCK_SKEW_SECS {
        return Err(fail("assertion is too old"));
    }
    let issuer = doc
        .single_child(a, SAML_NS, "Issuer")
        .map_err(sx)?
        .ok_or_else(|| fail("assertion has no Issuer"))?;
    if doc.text(issuer).trim() != trust.idp_entity_id {
        return Err(fail("assertion Issuer does not match the IdP"));
    }

    // Subject
    let subject = doc
        .single_child(a, SAML_NS, "Subject")
        .map_err(sx)?
        .ok_or_else(|| fail("assertion has no Subject"))?;
    if !doc
        .children_named(subject, SAML_NS, "EncryptedID")
        .is_empty()
    {
        return Err(fail("encrypted NameIDs are not supported"));
    }
    let name_id_el = doc
        .single_child(subject, SAML_NS, "NameID")
        .map_err(sx)?
        .ok_or_else(|| fail("Subject has no NameID"))?;
    let name_id = doc.text(name_id_el).trim().to_owned();
    if name_id.is_empty() || name_id.len() > 512 {
        return Err(fail("NameID is empty or too long"));
    }
    let name_id_format = doc.attr(name_id_el, "Format").map(str::to_owned);

    let mut bearer_ok = false;
    let mut subject_not_after = i64::MAX;
    for sc in doc.children_named(subject, SAML_NS, "SubjectConfirmation") {
        if doc.attr(sc, "Method") != Some(BEARER) {
            continue;
        }
        let Some(data) = doc
            .single_child(sc, SAML_NS, "SubjectConfirmationData")
            .map_err(sx)?
        else {
            continue;
        };
        if doc.attr(data, "Recipient") != Some(trust.acs_url.as_str()) {
            continue;
        }
        let Some(noa) = doc.attr(data, "NotOnOrAfter") else {
            continue;
        };
        let noa = parse_instant(noa)?;
        if now >= noa + CLOCK_SKEW_SECS {
            continue;
        }
        if let Some(nb) = doc.attr(data, "NotBefore")
            && now + CLOCK_SKEW_SECS < parse_instant(nb)?
        {
            continue;
        }
        if doc.attr(data, "InResponseTo") != expected_request_id {
            continue;
        }
        bearer_ok = true;
        subject_not_after = subject_not_after.min(noa);
    }
    if !bearer_ok {
        return Err(fail(
            "no valid bearer SubjectConfirmation for this ACS URL and request",
        ));
    }

    // Conditions and audience
    let conditions = doc
        .single_child(a, SAML_NS, "Conditions")
        .map_err(sx)?
        .ok_or_else(|| fail("assertion has no Conditions"))?;
    let mut not_after = subject_not_after;
    if let Some(nb) = doc.attr(conditions, "NotBefore")
        && now + CLOCK_SKEW_SECS < parse_instant(nb)?
    {
        return Err(fail("assertion is not yet valid"));
    }
    if let Some(noa) = doc.attr(conditions, "NotOnOrAfter") {
        let noa = parse_instant(noa)?;
        if now >= noa + CLOCK_SKEW_SECS {
            return Err(fail("assertion has expired"));
        }
        not_after = not_after.min(noa);
    }
    let restrictions = doc.children_named(conditions, SAML_NS, "AudienceRestriction");
    if restrictions.is_empty() {
        return Err(fail("assertion has no AudienceRestriction"));
    }
    for r in restrictions {
        let ok = doc
            .children_named(r, SAML_NS, "Audience")
            .into_iter()
            .any(|au| doc.text(au).trim() == trust.sp_entity_id);
        if !ok {
            return Err(fail("assertion is not addressed to this SP"));
        }
    }

    // AuthnStatement
    let authn = doc.children_named(a, SAML_NS, "AuthnStatement");
    let [authn] = authn.as_slice() else {
        return Err(fail("assertion must have exactly one AuthnStatement"));
    };
    let authn_instant = parse_instant(required_attr(doc, *authn, "AuthnInstant")?)?;
    if let Some(snoa) = doc.attr(*authn, "SessionNotOnOrAfter")
        && now >= parse_instant(snoa)?
    {
        return Err(fail("IdP session has ended"));
    }
    let session_index = doc.attr(*authn, "SessionIndex").map(str::to_owned);

    // Attributes
    let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for stmt in doc.children_named(a, SAML_NS, "AttributeStatement") {
        if !doc
            .children_named(stmt, SAML_NS, "EncryptedAttribute")
            .is_empty()
        {
            return Err(fail("encrypted attributes are not supported"));
        }
        for at in doc.children_named(stmt, SAML_NS, "Attribute") {
            let values: Vec<String> = doc
                .children_named(at, SAML_NS, "AttributeValue")
                .into_iter()
                .map(|v| doc.text(v).trim().to_owned())
                .filter(|v| !v.is_empty())
                .collect();
            for key in [doc.attr(at, "Name"), doc.attr(at, "FriendlyName")]
                .into_iter()
                .flatten()
            {
                attributes
                    .entry(key.to_owned())
                    .or_default()
                    .extend(values.iter().cloned());
            }
        }
    }

    Ok(SamlAssertion {
        assertion_id,
        name_id,
        name_id_format,
        session_index,
        authn_instant,
        not_on_or_after: not_after,
        // The validator refuses the assertion once `now - IssueInstant`
        // exceeds the age limit plus skew, whatever its other windows say,
        // so this is the last second it can ever validate.
        replay_until: issue_instant.saturating_add(MAX_ASSERTION_AGE_SECS + CLOCK_SKEW_SECS),
        attributes,
        was_encrypted,
    })
}

/// Replay cache of consumed assertion IDs, each held until it expires.
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: Tracked<TouchMap<String, i64>>,
}

impl ReplayCache {
    /// The stored state (ADR 0023): an assertion used on one server is used
    /// on all of them.
    pub(crate) fn part(&self) -> Part<'_> {
        Part::touched("saml_assertion", &self.seen, |s| s, |s| s, |_, _| None)
    }

    /// Records `id`, which can validate up to and including `valid_until`
    /// (see [`SamlAssertion::replay_until`]), and returns `false` if it was
    /// already used. Entries are kept while the assertion could still
    /// validate. When full, new entries are refused (fail closed) rather
    /// than evicting live ones.
    pub fn check_and_insert(&self, id: &str, valid_until: i64, now: i64) -> bool {
        let mut seen = lock_tracked(&self.seen);
        seen.retain(|_, until| *until >= now);
        if seen.contains_key(id) || seen.len() >= MAX_REPLAY_ENTRIES {
            return false;
        }
        seen.insert(id.to_owned(), valid_until);
        true
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(id)
    }
}

/// Builds an `AuthnRequest` for the HTTP-Redirect binding and returns the
/// full redirect URL.
#[must_use]
pub fn authn_request_redirect(
    idp_sso_url: &str,
    sp_entity_id: &str,
    acs_url: &str,
    request_id: &str,
    issue_instant: &str,
    relay_state: &str,
    force_authn: bool,
) -> String {
    let xml = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{SAMLP_NS}\" xmlns:saml=\"{SAML_NS}\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{}\" Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" ProtocolBinding=\"{BINDING_POST}\"{}><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",
        xml::escape(request_id),
        xml::escape(issue_instant),
        xml::escape(idp_sso_url),
        xml::escape(acs_url),
        if force_authn {
            " ForceAuthn=\"true\""
        } else {
            ""
        },
        xml::escape(sp_entity_id),
    );
    let deflated = miniz_oxide::deflate::compress_to_vec(xml.as_bytes(), 6);
    let encoded = base64::engine::general_purpose::STANDARD.encode(deflated);
    let query: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLRequest", &encoded)
        .append_pair("RelayState", relay_state)
        .finish();
    let sep = if idp_sso_url.contains('?') { '&' } else { '?' };
    format!("{idp_sso_url}{sep}{query}")
}

/// IdP settings read from metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdpMetadata {
    /// IdP entity ID.
    pub entity_id: String,
    /// SSO URL for the HTTP-Redirect binding.
    pub sso_url: String,
    /// Single logout URL, if any.
    pub slo_url: Option<String>,
    /// Base64 DER signing certificates.
    pub signing_certs: Vec<String>,
}

/// Parses IdP metadata (`EntityDescriptor` with an `IDPSSODescriptor`).
///
/// # Errors
///
/// A [`SamlError`] when required parts are missing.
pub fn parse_idp_metadata(xml_bytes: &[u8]) -> Result<IdpMetadata, SamlError> {
    let doc = xml::parse(xml_bytes).map_err(sx)?;
    let root = doc.root();
    if !doc.is(root, MD_NS, "EntityDescriptor") {
        return Err(fail("metadata root must be a single EntityDescriptor"));
    }
    let entity_id = required_attr(&doc, root, "entityID")?.to_owned();
    let idp = doc
        .single_child(root, MD_NS, "IDPSSODescriptor")
        .map_err(sx)?
        .ok_or_else(|| fail("metadata has no IDPSSODescriptor"))?;
    let mut sso_url = None;
    for s in doc.children_named(idp, MD_NS, "SingleSignOnService") {
        if doc.attr(s, "Binding") == Some(BINDING_REDIRECT) {
            sso_url = doc.attr(s, "Location").map(str::to_owned);
            break;
        }
    }
    let sso_url =
        sso_url.ok_or_else(|| fail("metadata has no HTTP-Redirect SingleSignOnService"))?;
    let slo_url = doc
        .children_named(idp, MD_NS, "SingleLogoutService")
        .into_iter()
        .find(|&s| doc.attr(s, "Binding") == Some(BINDING_REDIRECT))
        .and_then(|s| doc.attr(s, "Location").map(str::to_owned));
    let mut signing_certs = Vec::new();
    for kd in doc.children_named(idp, MD_NS, "KeyDescriptor") {
        if matches!(doc.attr(kd, "use"), Some("encryption")) {
            continue;
        }
        for c in doc.descendants_named(kd, DSIG_NS, "X509Certificate") {
            let b64: String = doc
                .text(c)
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            if !b64.is_empty() && !signing_certs.contains(&b64) {
                signing_certs.push(b64);
            }
        }
    }
    if signing_certs.is_empty() {
        return Err(fail("metadata has no signing certificate"));
    }
    Ok(IdpMetadata {
        entity_id,
        sso_url,
        slo_url,
        signing_certs,
    })
}

/// Renders SP metadata for the IdP administrator.
#[must_use]
pub fn sp_metadata(sp_entity_id: &str, acs_url: &str, encryption_cert_b64: Option<&str>) -> String {
    let enc = encryption_cert_b64.map_or_else(String::new, |c| {
        format!(
            "<md:KeyDescriptor use=\"encryption\"><ds:KeyInfo xmlns:ds=\"{DSIG_NS}\"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo><md:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/><md:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"/></md:KeyDescriptor>",
            xml::escape(c)
        )
    });
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<md:EntityDescriptor xmlns:md=\"{MD_NS}\" entityID=\"{}\"><md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">{enc}<md:AssertionConsumerService Binding=\"{BINDING_POST}\" Location=\"{}\" index=\"0\" isDefault=\"true\"/></md:SPSSODescriptor></md:EntityDescriptor>\n",
        xml::escape(sp_entity_id),
        xml::escape(acs_url),
    )
}

fn parse_idp_cert(i: usize, c: &str) -> Result<der::CertInfo, SamlError> {
    let der_bytes = if c.contains("-----BEGIN") {
        der::pem_or_der(c.as_bytes(), Some("CERTIFICATE"))
    } else {
        der::decode_b64_lenient(c)
    }
    .map_err(|e| fail(format!("IdP certificate {i}: {e}")))?;
    der::parse_certificate(&der_bytes).map_err(|e| fail(format!("IdP certificate {i}: {e}")))
}

fn cert_valid_at(info: &der::CertInfo, now: i64) -> bool {
    now >= info.not_before.saturating_sub(CLOCK_SKEW_SECS)
        && now <= info.not_after.saturating_add(CLOCK_SKEW_SECS)
}

/// Validates configured IdP certificates (PEM or base64 DER) when a
/// connection is saved: every certificate must parse and be currently
/// valid.
///
/// # Errors
///
/// A [`SamlError`] naming the first unusable certificate.
pub fn idp_keys(certs: &[String], now: i64) -> Result<Vec<CertKey>, SamlError> {
    let mut out = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let info = parse_idp_cert(i, c)?;
        if !cert_valid_at(&info, now) {
            return Err(fail(format!(
                "IdP certificate {i} is outside its validity period"
            )));
        }
        out.push(info.key);
    }
    if out.is_empty() {
        return Err(fail("no IdP signing certificate configured"));
    }
    Ok(out)
}

/// The keys usable to verify a response at `now`: certificates outside
/// their validity period are skipped, so an expired certificate left in the
/// list during rollover does not block the still-valid new one.
///
/// # Errors
///
/// A [`SamlError`] for a malformed certificate, or when no certificate is
/// currently valid.
pub fn active_idp_keys(certs: &[String], now: i64) -> Result<Vec<CertKey>, SamlError> {
    let mut out = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let info = parse_idp_cert(i, c)?;
        if cert_valid_at(&info, now) {
            out.push(info.key);
        }
    }
    if out.is_empty() {
        return Err(fail("no IdP signing certificate is currently valid"));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;
