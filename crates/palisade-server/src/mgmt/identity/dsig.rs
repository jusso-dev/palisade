//! XML Signature verification for SAML (#204), restricted to the profile
//! SAML 2.0 actually uses, so there is no algorithm or transform agility to
//! attack:
//! - exactly one `Reference`, whose `URI` is `#<ID>` of the element that
//!   directly contains the `Signature` (enveloped signature only),
//! - transforms: enveloped-signature, then Exclusive C14N 1.0 (with an
//!   optional `InclusiveNamespaces` prefix list), nothing else,
//! - `SignedInfo` canonicalized with Exclusive C14N 1.0,
//! - RSA PKCS#1 v1.5 or ECDSA with SHA-256/384/512 (SHA-1 is rejected),
//! - the key comes from configured IdP certificates only; any `KeyInfo` in
//!   the message is ignored.

use base64::Engine as _;
use ring::signature::{self, UnparsedPublicKey};
use sha2::Digest as _;

use super::der::CertKey;
use super::xml::{C14nOptions, Document, exc_c14n};

/// XML-DSig namespace.
pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// A signature verification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsigError(pub String);

impl std::fmt::Display for DsigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn fail(msg: impl Into<String>) -> DsigError {
    DsigError(msg.into())
}

#[derive(Clone, Copy)]
enum DigestAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlg {
    fn from_uri(uri: &str) -> Result<Self, DsigError> {
        match uri {
            "http://www.w3.org/2001/04/xmlenc#sha256" => Ok(Self::Sha256),
            "http://www.w3.org/2001/04/xmldsig-more#sha384" => Ok(Self::Sha384),
            "http://www.w3.org/2001/04/xmlenc#sha512" => Ok(Self::Sha512),
            other => Err(fail(format!("digest algorithm '{other}' is not allowed"))),
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigAlg {
    RsaSha256,
    RsaSha384,
    RsaSha512,
    EcdsaSha256,
    EcdsaSha384,
}

impl SigAlg {
    fn from_uri(uri: &str) -> Result<Self, DsigError> {
        match uri {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => Ok(Self::RsaSha256),
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => Ok(Self::RsaSha384),
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Ok(Self::RsaSha512),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => Ok(Self::EcdsaSha256),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => Ok(Self::EcdsaSha384),
            other => Err(fail(format!(
                "signature algorithm '{other}' is not allowed"
            ))),
        }
    }
}

fn verify_with_key(alg: SigAlg, key: &CertKey, msg: &[u8], sig: &[u8]) -> bool {
    match (alg, key) {
        (SigAlg::RsaSha256, CertKey::Rsa { pkcs1, .. }) => {
            UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, pkcs1)
                .verify(msg, sig)
                .is_ok()
        }
        (SigAlg::RsaSha384, CertKey::Rsa { pkcs1, .. }) => {
            UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA384, pkcs1)
                .verify(msg, sig)
                .is_ok()
        }
        (SigAlg::RsaSha512, CertKey::Rsa { pkcs1, .. }) => {
            UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA512, pkcs1)
                .verify(msg, sig)
                .is_ok()
        }
        (SigAlg::EcdsaSha256, CertKey::P256(pt)) => {
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pt)
                .verify(msg, sig)
                .is_ok()
        }
        (SigAlg::EcdsaSha384, CertKey::P384(pt)) => {
            UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, pt)
                .verify(msg, sig)
                .is_ok()
        }
        _ => false,
    }
}

fn only_child(doc: &Document, idx: usize, local: &str) -> Result<usize, DsigError> {
    let found = doc.children_named(idx, DSIG_NS, local);
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(fail(format!("signature is missing <{local}>"))),
        _ => Err(fail(format!("signature has more than one <{local}>"))),
    }
}

fn algorithm(doc: &Document, idx: usize) -> Result<&str, DsigError> {
    doc.attr(idx, "Algorithm")
        .ok_or_else(|| fail("Algorithm attribute missing"))
}

fn inclusive_prefixes(doc: &Document, idx: usize) -> Result<Vec<String>, DsigError> {
    let mut out = Vec::new();
    for c in doc.child_elements(idx) {
        if doc.is(c, EXC_C14N, "InclusiveNamespaces") {
            if let Some(list) = doc.attr(c, "PrefixList") {
                out.extend(list.split_ascii_whitespace().map(str::to_owned));
            }
        } else {
            return Err(fail("unexpected element inside a transform"));
        }
    }
    // Repeated tokens canonicalize the same as one; drop them up front.
    out.sort();
    out.dedup();
    Ok(out)
}

/// Verifies the enveloped signature that is a direct child of `signed`.
///
/// `signed` must carry an `ID` attribute; the signature's single reference
/// must point at exactly that ID. Returns `Ok(())` only when the digest and
/// the signature both verify against one of `keys`.
///
/// # Errors
///
/// A [`DsigError`] describing why the signature is not acceptable.
pub fn verify_enveloped(doc: &Document, signed: usize, keys: &[CertKey]) -> Result<(), DsigError> {
    let sig = only_child(doc, signed, "Signature")?;
    let id = doc
        .attr(signed, "ID")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| fail("signed element has no ID"))?;

    let signed_info = only_child(doc, sig, "SignedInfo")?;
    let sig_value_el = only_child(doc, sig, "SignatureValue")?;
    for c in doc.child_elements(sig) {
        let e = doc.el(c);
        if e.ns != DSIG_NS
            || !matches!(
                e.local.as_str(),
                "SignedInfo" | "SignatureValue" | "KeyInfo"
            )
        {
            return Err(fail("unexpected element inside <Signature>"));
        }
    }

    let c14n_method = only_child(doc, signed_info, "CanonicalizationMethod")?;
    if algorithm(doc, c14n_method)? != EXC_C14N {
        return Err(fail("SignedInfo must use Exclusive XML Canonicalization"));
    }
    let si_prefixes = inclusive_prefixes(doc, c14n_method)?;
    let sig_method = only_child(doc, signed_info, "SignatureMethod")?;
    let sig_alg = SigAlg::from_uri(algorithm(doc, sig_method)?)?;
    let reference = only_child(doc, signed_info, "Reference")?;
    for c in doc.child_elements(signed_info) {
        let e = doc.el(c);
        if e.ns != DSIG_NS
            || !matches!(
                e.local.as_str(),
                "CanonicalizationMethod" | "SignatureMethod" | "Reference"
            )
        {
            return Err(fail("unexpected element inside <SignedInfo>"));
        }
    }

    // The reference must name the enveloping element, and nothing else.
    let uri = doc
        .attr(reference, "URI")
        .ok_or_else(|| fail("Reference has no URI"))?;
    if uri.strip_prefix('#') != Some(id) {
        return Err(fail(
            "signature reference does not cover the signed element",
        ));
    }

    let transforms_el = only_child(doc, reference, "Transforms")?;
    let transforms = doc.children_named(transforms_el, DSIG_NS, "Transform");
    if doc.child_elements(transforms_el).count() != transforms.len() {
        return Err(fail("unexpected element inside <Transforms>"));
    }
    // Exactly enveloped-signature then Exclusive C14N. A lone enveloped
    // transform would fall back to inclusive C14N, which is not supported.
    let [t1, t2] = transforms.as_slice() else {
        return Err(fail(
            "the transform chain must be enveloped-signature followed by Exclusive C14N",
        ));
    };
    if algorithm(doc, *t1)? != ENVELOPED || algorithm(doc, *t2)? != EXC_C14N {
        return Err(fail(
            "the transform chain must be enveloped-signature followed by Exclusive C14N",
        ));
    }
    if doc.child_elements(*t1).next().is_some() {
        return Err(fail("unexpected element inside a transform"));
    }
    let ref_prefixes = inclusive_prefixes(doc, *t2)?;

    let digest_method = only_child(doc, reference, "DigestMethod")?;
    let digest_alg = DigestAlg::from_uri(algorithm(doc, digest_method)?)?;
    let digest_value_el = only_child(doc, reference, "DigestValue")?;
    let expected_digest = decode_b64(&doc.text(digest_value_el))?;

    let canonical = exc_c14n(
        doc,
        signed,
        &C14nOptions {
            inclusive_prefixes: ref_prefixes,
            exclude: Some(sig),
        },
    );
    let actual = digest_alg.digest(&canonical);
    if !super::super::auth::ct_eq(&actual, &expected_digest) {
        return Err(fail("digest mismatch: the signed content was modified"));
    }

    let si_canonical = exc_c14n(
        doc,
        signed_info,
        &C14nOptions {
            inclusive_prefixes: si_prefixes,
            exclude: None,
        },
    );
    let sig_bytes = decode_b64(&doc.text(sig_value_el))?;
    if keys
        .iter()
        .any(|k| verify_with_key(sig_alg, k, &si_canonical, &sig_bytes))
    {
        Ok(())
    } else {
        Err(fail(
            "signature does not verify with any configured IdP certificate",
        ))
    }
}

fn decode_b64(s: &str) -> Result<Vec<u8>, DsigError> {
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| fail("invalid base64 in signature"))
}
