//! Tamper-evident assessor evidence pack format (`palisade.evidence-pack.v1`, #216).
//!
//! An evidence pack is a standard stored PKZIP archive (see
//! [`crate::support_bundle::build_zip`]) holding:
//!
//! - the evidence files, at relative `/`-separated paths;
//! - `manifest.json`: every evidence file with its SHA-256 and size, the
//!   generator and catalogue versions, the request parameters, `as_of`, the
//!   volatile `generated_at` time and a [`content_digest`] over the file list;
//! - optionally `manifest.sig`: a detached signature over the exact
//!   `manifest.json` bytes under [`Domain::EvidencePack`], made with a
//!   `content-signing` key, plus `signing/public_key.pem` and
//!   `signing/VERIFY.txt` (both listed in the manifest).
//!
//! Generation time is the only volatile value and lives only in the manifest
//! (and the signature), so two packs generated from the same inputs, `as_of`
//! and parameters have byte-identical evidence files and the same
//! [`Manifest::content_sha256`].
//!
//! [`verify`] fails if any file is added, removed or changed, if the manifest
//! or its content digest is altered, if the signature does not verify, if a
//! signed manifest's signature has been stripped, or if the signing key is not
//! one of the caller's pinned keys.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events::Sha256Hex;
use crate::pki::crypto;
use crate::pki::{Domain, Kid, PublicKey, SignatureAlgorithm, Signer};
use crate::support_bundle::{self, ZipEntry};

/// Schema tag of `manifest.json`.
pub const MANIFEST_SCHEMA: &str = "palisade.evidence-pack.v1";
/// Schema tag of `manifest.sig`.
pub const SIGNATURE_SCHEMA: &str = "palisade.evidence-pack-signature.v1";
/// Archive path of the manifest.
pub const MANIFEST_PATH: &str = "manifest.json";
/// Archive path of the detached manifest signature.
pub const SIGNATURE_PATH: &str = "manifest.sig";
/// Archive path of the signing public key (PEM `SubjectPublicKeyInfo`).
pub const PUBLIC_KEY_PATH: &str = "signing/public_key.pem";
/// Archive path of the human-readable verification instructions.
pub const VERIFY_INSTRUCTIONS_PATH: &str = "signing/VERIFY.txt";
/// Largest evidence pack accepted or produced, in bytes.
pub const MAX_PACK_BYTES: usize = support_bundle::MAX_BUNDLE_BYTES;

const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 64 * 1024;

/// Errors assembling or verifying an evidence pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    /// The archive could not be built or read.
    Archive(String),
    /// An input file uses a path the pack format reserves.
    ReservedPath(String),
    /// The archive has no `manifest.json`.
    MissingManifest,
    /// `manifest.json` or `manifest.sig` is malformed.
    Malformed(String),
    /// The archive holds the same path more than once.
    DuplicateEntry(String),
    /// A file listed in the manifest is absent from the archive.
    MissingFile(String),
    /// The archive holds a file the manifest does not list.
    UnexpectedFile(String),
    /// A file's SHA-256 or size differs from the manifest.
    DigestMismatch(String),
    /// The manifest's content digest does not match its file list.
    ContentDigestMismatch,
    /// The pack has no signature but one is required.
    Unsigned,
    /// The signature, key or key binding is invalid.
    BadSignature(String),
    /// The pack is signed by a key that is not pinned.
    UntrustedKey(Kid),
    /// Signing failed.
    Signing(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Archive(msg) => write!(f, "evidence pack archive error: {msg}"),
            Self::ReservedPath(path) => write!(f, "`{path}` is reserved by the pack format"),
            Self::MissingManifest => write!(f, "evidence pack has no {MANIFEST_PATH}"),
            Self::Malformed(msg) => write!(f, "malformed evidence pack: {msg}"),
            Self::DuplicateEntry(path) => write!(f, "archive holds `{path}` more than once"),
            Self::MissingFile(path) => write!(f, "`{path}` is listed in the manifest but missing"),
            Self::UnexpectedFile(path) => {
                write!(f, "`{path}` is in the archive but not in the manifest")
            }
            Self::DigestMismatch(path) => {
                write!(f, "`{path}` does not match its manifest SHA-256 or size")
            }
            Self::ContentDigestMismatch => {
                f.write_str("manifest content_sha256 does not match its file list")
            }
            Self::Unsigned => f.write_str("evidence pack is not signed"),
            Self::BadSignature(msg) => write!(f, "evidence pack signature invalid: {msg}"),
            Self::UntrustedKey(kid) => {
                write!(
                    f,
                    "evidence pack is signed by key {kid}, which is not pinned"
                )
            }
            Self::Signing(msg) => write!(f, "evidence pack signing failed: {msg}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

/// Name and version of a component recorded in the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    /// Component name.
    pub name: String,
    /// Component version.
    pub version: String,
}

/// One evidence file in the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    /// Archive path.
    pub path: String,
    /// SHA-256 of the file contents.
    pub sha256: Sha256Hex,
    /// File size in bytes.
    pub size: u64,
}

/// The key a signed manifest commits to, so stripping the signature fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKeyRef {
    /// Key ID (first 16 bytes of the SPKI SHA-256, hex).
    pub kid: String,
    /// Signature algorithm label (`ecdsa-p384-sha384` or `ed25519`).
    pub algorithm: String,
    /// SHA-256 of the DER `SubjectPublicKeyInfo`.
    pub spki_sha256: Sha256Hex,
}

/// `manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Must equal [`MANIFEST_SCHEMA`].
    pub schema: String,
    /// The program that generated the pack.
    pub generator: Component,
    /// The control catalogue the evaluations come from.
    pub catalogue: Component,
    /// The request parameters, as given (after defaults).
    pub parameters: Value,
    /// The instant the evidence describes (RFC 3339 UTC).
    pub as_of: String,
    /// When the pack was generated (RFC 3339 UTC). The only volatile field.
    pub generated_at: String,
    /// [`content_digest`] over `files`: stable across regenerations.
    pub content_sha256: Sha256Hex,
    /// The signing key, when the pack is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<SigningKeyRef>,
    /// Every evidence file, sorted by path.
    pub files: Vec<ManifestEntry>,
}

/// `manifest.sig`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackSignature {
    /// Must equal [`SIGNATURE_SCHEMA`].
    pub schema: String,
    /// Signature algorithm label.
    pub algorithm: String,
    /// Key ID.
    pub kid: String,
    /// Standard base64 DER `SubjectPublicKeyInfo` of the signing key.
    pub public_key: String,
    /// SHA-256 of the exact `manifest.json` bytes.
    pub manifest_sha256: Sha256Hex,
    /// Standard base64 signature over [`Domain::EvidencePack`] followed by the
    /// exact `manifest.json` bytes.
    pub signature: String,
}

/// Everything in the manifest except the file list and signing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackMeta {
    /// The program that generated the pack.
    pub generator: Component,
    /// The control catalogue.
    pub catalogue: Component,
    /// The request parameters.
    pub parameters: Value,
    /// The instant the evidence describes (RFC 3339 UTC).
    pub as_of: String,
    /// When the pack was generated (RFC 3339 UTC).
    pub generated_at: String,
    /// Timestamp written into every ZIP entry (Unix seconds). Use `as_of`, not
    /// the generation time, so evidence entries stay reproducible.
    pub zip_time_unix: i64,
}

/// A signing key for [`assemble`].
pub struct PackSigner<'a> {
    /// The signer holding the key.
    pub signer: &'a dyn Signer,
    /// The `content-signing` key to use.
    pub kid: Kid,
}

impl fmt::Debug for PackSigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PackSigner(kid {})", self.kid)
    }
}

/// An assembled pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledPack {
    /// The ZIP archive bytes.
    pub zip: Vec<u8>,
    /// SHA-256 of [`Self::zip`].
    pub sha256: Sha256Hex,
    /// The manifest written into the pack.
    pub manifest: Manifest,
}

/// Signature state found by [`verify`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureStatus {
    /// The pack is unsigned (allowed only without pins and `require_signature`).
    Absent,
    /// The signature verifies.
    Valid {
        /// Signing key ID.
        kid: String,
        /// Signature algorithm label.
        algorithm: String,
        /// SHA-256 of the signing key's SPKI.
        spki_sha256: Sha256Hex,
        /// Whether the key matched one of the caller's pinned keys.
        pinned: bool,
    },
}

/// Options for [`verify`].
#[derive(Clone, Debug, Default)]
pub struct VerifyOptions {
    /// Keys the signer must be one of. When non-empty, a signature is required.
    pub trusted_keys: Vec<PublicKey>,
    /// Fail when the pack carries no signature.
    pub require_signature: bool,
}

/// The result of a successful [`verify`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// The verified manifest.
    pub manifest: Manifest,
    /// Number of evidence files whose digests were checked.
    pub files_checked: usize,
    /// SHA-256 of the whole archive.
    pub pack_sha256: Sha256Hex,
    /// Signature state.
    pub signature: SignatureStatus,
}

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(crypto::sha256(data))
}

/// The stable content digest: SHA-256 over one `"<sha256>  <path>\n"` line per
/// entry (the `sha256sum` format), in the order given.
#[must_use]
pub fn content_digest(entries: &[ManifestEntry]) -> Sha256Hex {
    let mut text = String::new();
    for entry in entries {
        text.push_str(&entry.sha256.to_string());
        text.push_str("  ");
        text.push_str(&entry.path);
        text.push('\n');
    }
    sha256(text.as_bytes())
}

/// Encodes a public key as a PEM `SubjectPublicKeyInfo`.
#[must_use]
pub fn public_key_pem(key: &PublicKey) -> String {
    let encoded = STANDARD.encode(key.spki_der());
    let mut pem = String::from(PEM_BEGIN);
    pem.push('\n');
    let mut line = String::new();
    for ch in encoded.chars() {
        line.push(ch);
        if line.len() == 64 {
            pem.push_str(&line);
            pem.push('\n');
            line.clear();
        }
    }
    if !line.is_empty() {
        pem.push_str(&line);
        pem.push('\n');
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    pem
}

/// Reads a PEM `SubjectPublicKeyInfo` or raw DER.
pub fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, EvidenceError> {
    let der = match std::str::from_utf8(bytes) {
        Ok(text) if text.contains(PEM_BEGIN) => {
            let body: String = text
                .lines()
                .map(str::trim)
                .skip_while(|l| *l != PEM_BEGIN)
                .skip(1)
                .take_while(|l| *l != PEM_END)
                .collect();
            STANDARD
                .decode(body.as_bytes())
                .map_err(|_| EvidenceError::BadSignature("public key PEM is not base64".into()))?
        }
        _ => bytes.to_vec(),
    };
    PublicKey::from_spki_der(&der).map_err(|e| EvidenceError::BadSignature(e.to_string()))
}

/// The exact bytes [`assemble`] writes for a JSON file: pretty, then `\n`.
fn canonical_json_bytes(value: &impl Serialize) -> Result<Vec<u8>, EvidenceError> {
    let mut bytes =
        serde_json::to_vec_pretty(value).map_err(|e| EvidenceError::Malformed(e.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn is_reserved(path: &str) -> bool {
    matches!(
        path,
        MANIFEST_PATH | SIGNATURE_PATH | PUBLIC_KEY_PATH | VERIFY_INSTRUCTIONS_PATH
    )
}

fn verify_instructions(kid: Kid, spki_sha256: Sha256Hex) -> String {
    format!(
        "Palisade assessor evidence pack: verification\n\
         \n\
         manifest.json lists every file in this pack with its SHA-256 and size.\n\
         manifest.sig is a detached signature over the exact bytes of manifest.json,\n\
         prefixed by the domain separator \"palisade-evidence-pack-v1\" and a NUL byte.\n\
         \n\
         Signing key ID:        {kid}\n\
         Signing key SPKI hash: {spki_sha256}\n\
         \n\
         To verify with the Palisade CLI, pinning the key you obtained independently:\n\
         \n\
         \x20   pal evidence verify pack.zip --key evidence-signing.pem\n\
         \n\
         To check file digests by hand, compare `sha256sum <file>` for every file\n\
         with the `files` list in manifest.json. Any file that is added, removed or\n\
         changed makes verification fail.\n"
    )
}

/// Assembles a deterministic evidence pack from `files`, optionally signed.
pub fn assemble(
    files: Vec<ZipEntry>,
    meta: PackMeta,
    signer: Option<&PackSigner<'_>>,
) -> Result<AssembledPack, EvidenceError> {
    let mut files = files;
    if let Some(entry) = files.iter().find(|f| is_reserved(&f.name)) {
        return Err(EvidenceError::ReservedPath(entry.name.clone()));
    }

    let signing = match signer {
        Some(s) => {
            let public = s.signer.public_key(&s.kid).ok_or_else(|| {
                EvidenceError::Signing(format!("signer does not hold key {}", s.kid))
            })?;
            Some(public)
        }
        None => None,
    };
    let mut signing_key = None;
    if let Some(public) = &signing {
        let algorithm = match public.key_type() {
            crate::pki::KeyType::P384 => SignatureAlgorithm::EcdsaP384Sha384,
            crate::pki::KeyType::Ed25519 => SignatureAlgorithm::Ed25519,
        };
        files.push(ZipEntry {
            name: PUBLIC_KEY_PATH.to_owned(),
            data: public_key_pem(public).into_bytes(),
        });
        files.push(ZipEntry {
            name: VERIFY_INSTRUCTIONS_PATH.to_owned(),
            data: verify_instructions(public.kid(), public.spki_sha256()).into_bytes(),
        });
        signing_key = Some(SigningKeyRef {
            kid: public.kid().to_string(),
            algorithm: algorithm.label().to_owned(),
            spki_sha256: public.spki_sha256(),
        });
    }

    files.sort_by(|a, b| a.name.cmp(&b.name));
    let mut entries = Vec::with_capacity(files.len());
    for file in &files {
        entries.push(ManifestEntry {
            path: file.name.clone(),
            sha256: sha256(&file.data),
            size: u64::try_from(file.data.len())
                .map_err(|_| EvidenceError::Archive("file too large".into()))?,
        });
    }
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        generator: meta.generator,
        catalogue: meta.catalogue,
        parameters: meta.parameters,
        as_of: meta.as_of,
        generated_at: meta.generated_at,
        content_sha256: content_digest(&entries),
        signing_key,
        files: entries,
    };
    let manifest_bytes = canonical_json_bytes(&manifest)?;

    let mut signature_file = None;
    if let (Some(s), Some(public)) = (signer, &signing) {
        let signature = s
            .signer
            .sign(&s.kid, Domain::EvidencePack, &manifest_bytes)
            .map_err(|e| EvidenceError::Signing(e.to_string()))?;
        let sig = PackSignature {
            schema: SIGNATURE_SCHEMA.to_owned(),
            algorithm: signature.algorithm().label().to_owned(),
            kid: signature.kid().to_string(),
            public_key: STANDARD.encode(public.spki_der()),
            manifest_sha256: sha256(&manifest_bytes),
            signature: STANDARD.encode(signature.bytes()),
        };
        signature_file = Some(canonical_json_bytes(&sig)?);
    }

    files.push(ZipEntry {
        name: MANIFEST_PATH.to_owned(),
        data: manifest_bytes,
    });
    if let Some(data) = signature_file {
        files.push(ZipEntry {
            name: SIGNATURE_PATH.to_owned(),
            data,
        });
    }
    let zip = support_bundle::build_zip(&files, meta.zip_time_unix, MAX_PACK_BYTES)
        .map_err(|e| EvidenceError::Archive(e.to_string()))?;
    Ok(AssembledPack {
        sha256: sha256(&zip),
        zip,
        manifest,
    })
}

/// Verifies an evidence pack: archive integrity, every file digest, the
/// content digest and the signature.
pub fn verify(zip: &[u8], options: &VerifyOptions) -> Result<VerifyReport, EvidenceError> {
    let entries = support_bundle::read_zip(zip, MAX_PACK_BYTES)
        .map_err(|e| EvidenceError::Archive(e.to_string()))?;
    let mut by_path: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for entry in &entries {
        if by_path
            .insert(entry.name.as_str(), entry.data.as_slice())
            .is_some()
        {
            return Err(EvidenceError::DuplicateEntry(entry.name.clone()));
        }
    }

    let manifest_bytes = by_path
        .get(MANIFEST_PATH)
        .copied()
        .ok_or(EvidenceError::MissingManifest)?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(EvidenceError::Malformed("manifest too large".into()));
    }
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| EvidenceError::Malformed(format!("{MANIFEST_PATH}: {e}")))?;
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(EvidenceError::Malformed(format!(
            "unsupported manifest schema `{}`",
            manifest.schema
        )));
    }
    // Any byte-level change, even whitespace, is tampering.
    if canonical_json_bytes(&manifest)? != manifest_bytes {
        return Err(EvidenceError::Malformed(format!(
            "{MANIFEST_PATH} is not in canonical form"
        )));
    }

    let mut listed = BTreeSet::new();
    for entry in &manifest.files {
        if is_reserved(&entry.path)
            && entry.path != PUBLIC_KEY_PATH
            && entry.path != VERIFY_INSTRUCTIONS_PATH
        {
            return Err(EvidenceError::Malformed(format!(
                "manifest lists reserved path `{}`",
                entry.path
            )));
        }
        if !listed.insert(entry.path.as_str()) {
            return Err(EvidenceError::Malformed(format!(
                "manifest lists `{}` more than once",
                entry.path
            )));
        }
        let data = by_path
            .get(entry.path.as_str())
            .copied()
            .ok_or_else(|| EvidenceError::MissingFile(entry.path.clone()))?;
        let size_ok = u64::try_from(data.len()).is_ok_and(|n| n == entry.size);
        if !size_ok || sha256(data) != entry.sha256 {
            return Err(EvidenceError::DigestMismatch(entry.path.clone()));
        }
    }
    for path in by_path.keys() {
        if !listed.contains(path) && *path != MANIFEST_PATH && *path != SIGNATURE_PATH {
            return Err(EvidenceError::UnexpectedFile((*path).to_owned()));
        }
    }
    if content_digest(&manifest.files) != manifest.content_sha256 {
        return Err(EvidenceError::ContentDigestMismatch);
    }

    let signature = match (by_path.get(SIGNATURE_PATH).copied(), &manifest.signing_key) {
        (None, None) => {
            if options.require_signature || !options.trusted_keys.is_empty() {
                return Err(EvidenceError::Unsigned);
            }
            SignatureStatus::Absent
        }
        (None, Some(_)) => {
            return Err(EvidenceError::BadSignature(
                "manifest names a signing key but manifest.sig is missing".into(),
            ));
        }
        (Some(_), None) => {
            return Err(EvidenceError::BadSignature(
                "manifest.sig is present but the manifest names no signing key".into(),
            ));
        }
        (Some(sig_bytes), Some(key_ref)) => verify_signature(
            sig_bytes,
            manifest_bytes,
            key_ref,
            by_path.get(PUBLIC_KEY_PATH).copied(),
            &options.trusted_keys,
        )?,
    };

    Ok(VerifyReport {
        files_checked: manifest.files.len(),
        pack_sha256: sha256(zip),
        manifest,
        signature,
    })
}

fn verify_signature(
    sig_bytes: &[u8],
    manifest_bytes: &[u8],
    key_ref: &SigningKeyRef,
    pem: Option<&[u8]>,
    trusted: &[PublicKey],
) -> Result<SignatureStatus, EvidenceError> {
    let bad = |msg: &str| EvidenceError::BadSignature(msg.to_owned());
    if sig_bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(bad("manifest.sig too large"));
    }
    let sig: PackSignature = serde_json::from_slice(sig_bytes)
        .map_err(|e| EvidenceError::Malformed(format!("{SIGNATURE_PATH}: {e}")))?;
    if sig.schema != SIGNATURE_SCHEMA {
        return Err(EvidenceError::Malformed(format!(
            "unsupported signature schema `{}`",
            sig.schema
        )));
    }
    if canonical_json_bytes(&sig)? != sig_bytes {
        return Err(EvidenceError::Malformed(format!(
            "{SIGNATURE_PATH} is not in canonical form"
        )));
    }
    if sig.manifest_sha256 != sha256(manifest_bytes) {
        return Err(bad("manifest SHA-256 does not match manifest.json"));
    }
    let algorithm: SignatureAlgorithm = sig
        .algorithm
        .parse()
        .map_err(|_| bad("unknown signature algorithm"))?;
    let spki = STANDARD
        .decode(sig.public_key.as_bytes())
        .map_err(|_| bad("public key is not base64"))?;
    let public =
        PublicKey::from_spki_der(&spki).map_err(|e| EvidenceError::BadSignature(e.to_string()))?;
    let raw_sig = STANDARD
        .decode(sig.signature.as_bytes())
        .map_err(|_| bad("signature is not base64"))?;

    if public.kid().to_string() != sig.kid
        || sig.kid != key_ref.kid
        || public.spki_sha256() != key_ref.spki_sha256
        || algorithm.label() != key_ref.algorithm
    {
        return Err(bad(
            "signing key does not match the key named in the manifest",
        ));
    }
    let pem = pem.ok_or_else(|| bad("signing/public_key.pem is missing"))?;
    if parse_public_key(pem)? != public {
        return Err(bad("signing/public_key.pem differs from the signing key"));
    }
    if !public.verify(algorithm, Domain::EvidencePack, manifest_bytes, &raw_sig) {
        return Err(bad("signature does not verify"));
    }
    let pinned = trusted.contains(&public);
    if !trusted.is_empty() && !pinned {
        return Err(EvidenceError::UntrustedKey(public.kid()));
    }
    Ok(SignatureStatus::Valid {
        kid: sig.kid,
        algorithm: sig.algorithm,
        spki_sha256: public.spki_sha256(),
        pinned,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use serde_json::json;

    use super::*;
    use crate::pki::{KeyPurpose, SoftwareSigner};

    fn files() -> Vec<ZipEntry> {
        vec![
            ZipEntry {
                name: "index.html".into(),
                data: b"<html>summary</html>".to_vec(),
            },
            ZipEntry {
                name: "controls/ISM-0843/evaluation.json".into(),
                data: br#"{"outcome":"Effective"}"#.to_vec(),
            },
            ZipEntry {
                name: "coverage/hosts.json".into(),
                data: b"[]".to_vec(),
            },
        ]
    }

    fn meta(generated_at: &str) -> PackMeta {
        PackMeta {
            generator: Component {
                name: "palisade-server".into(),
                version: "0.0.0-test".into(),
            },
            catalogue: Component {
                name: "e8-application-control".into(),
                version: "1".into(),
            },
            parameters: json!({"target_level": "ML2"}),
            as_of: "2026-12-01T00:00:00Z".into(),
            generated_at: generated_at.into(),
            zip_time_unix: 1_796_083_200,
        }
    }

    fn signer() -> (SoftwareSigner, Kid) {
        let mut s = SoftwareSigner::new();
        let kid = s
            .generate(
                KeyPurpose::ContentSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        (s, kid)
    }

    fn signed_pack() -> (AssembledPack, PublicKey) {
        let (s, kid) = signer();
        let public = s.public_key(&kid).unwrap();
        let pack = assemble(
            files(),
            meta("2026-12-10T01:02:03Z"),
            Some(&PackSigner { signer: &s, kid }),
        )
        .unwrap();
        (pack, public)
    }

    fn rezip(entries: &[ZipEntry]) -> Vec<u8> {
        support_bundle::build_zip(entries, 1_796_083_200, MAX_PACK_BYTES).unwrap()
    }

    fn entries(zip: &[u8]) -> Vec<ZipEntry> {
        support_bundle::read_zip(zip, MAX_PACK_BYTES).unwrap()
    }

    fn pinned(key: &PublicKey) -> VerifyOptions {
        VerifyOptions {
            trusted_keys: vec![key.clone()],
            require_signature: true,
        }
    }

    #[test]
    fn signed_pack_round_trips_with_pinned_key() {
        let (pack, public) = signed_pack();
        let report = verify(&pack.zip, &pinned(&public)).unwrap();
        assert_eq!(report.files_checked, 5);
        assert_eq!(report.pack_sha256, pack.sha256);
        assert_eq!(report.manifest, pack.manifest);
        match report.signature {
            SignatureStatus::Valid { pinned, kid, .. } => {
                assert!(pinned);
                assert_eq!(kid, public.kid().to_string());
            }
            SignatureStatus::Absent => panic!("expected a signature"),
        }
        let paths: Vec<_> = report.manifest.files.iter().map(|f| &f.path[..]).collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted, "manifest files are sorted");
        assert!(paths.contains(&PUBLIC_KEY_PATH));
    }

    #[test]
    fn unpinned_signed_pack_reports_unpinned() {
        let (pack, _) = signed_pack();
        let report = verify(&pack.zip, &VerifyOptions::default()).unwrap();
        assert!(matches!(
            report.signature,
            SignatureStatus::Valid { pinned: false, .. }
        ));
    }

    #[test]
    fn unsigned_pack_verifies_only_when_allowed() {
        let pack = assemble(files(), meta("2026-12-10T00:00:00Z"), None).unwrap();
        let report = verify(&pack.zip, &VerifyOptions::default()).unwrap();
        assert_eq!(report.signature, SignatureStatus::Absent);
        assert_eq!(report.files_checked, 3);
        let strict = VerifyOptions {
            require_signature: true,
            ..VerifyOptions::default()
        };
        assert_eq!(verify(&pack.zip, &strict), Err(EvidenceError::Unsigned));
        let (s, kid) = signer();
        let key = s.public_key(&kid).unwrap();
        assert_eq!(
            verify(&pack.zip, &pinned(&key)),
            Err(EvidenceError::Unsigned)
        );
    }

    #[test]
    fn altering_any_file_fails_verification() {
        let (pack, public) = signed_pack();
        let original = entries(&pack.zip);
        for (i, entry) in original.iter().enumerate() {
            let mut tampered = original.clone();
            let mut data = entry.data.clone();
            if let Some(b) = data.get_mut(0) {
                *b ^= 0x01;
            } else {
                data.push(b'x');
            }
            tampered[i].data = data;
            let result = verify(&rezip(&tampered), &pinned(&public));
            assert!(result.is_err(), "altering {} must fail", entry.name);
        }
    }

    #[test]
    fn appending_whitespace_to_any_file_fails() {
        let (pack, public) = signed_pack();
        let original = entries(&pack.zip);
        for (i, entry) in original.iter().enumerate() {
            let mut tampered = original.clone();
            tampered[i].data.extend_from_slice(b" \n");
            assert!(
                verify(&rezip(&tampered), &pinned(&public)).is_err(),
                "whitespace in {} must fail",
                entry.name
            );
        }
        let unsigned = assemble(files(), meta("2026-12-10T00:00:00Z"), None).unwrap();
        let mut tampered = entries(&unsigned.zip);
        for e in &mut tampered {
            if e.name == MANIFEST_PATH {
                e.data.push(b' ');
            }
        }
        assert!(verify(&rezip(&tampered), &VerifyOptions::default()).is_err());
    }

    #[test]
    fn raw_byte_flip_in_archive_fails() {
        let (pack, public) = signed_pack();
        let mut zip = pack.zip.clone();
        let pos = zip.windows(7).position(|w| w == b"summary").unwrap();
        zip[pos] ^= 0x20;
        assert!(verify(&zip, &pinned(&public)).is_err());
    }

    #[test]
    fn added_removed_and_duplicated_files_fail() {
        let (pack, public) = signed_pack();
        let original = entries(&pack.zip);

        let mut added = original.clone();
        added.push(ZipEntry {
            name: "extra.txt".into(),
            data: b"x".to_vec(),
        });
        assert_eq!(
            verify(&rezip(&added), &pinned(&public)),
            Err(EvidenceError::UnexpectedFile("extra.txt".into()))
        );

        let removed: Vec<_> = original
            .iter()
            .filter(|e| e.name != "coverage/hosts.json")
            .cloned()
            .collect();
        assert_eq!(
            verify(&rezip(&removed), &pinned(&public)),
            Err(EvidenceError::MissingFile("coverage/hosts.json".into()))
        );
    }

    #[test]
    fn stripped_or_swapped_signature_fails() {
        let (pack, public) = signed_pack();
        let original = entries(&pack.zip);

        let stripped: Vec<_> = original
            .iter()
            .filter(|e| e.name != SIGNATURE_PATH)
            .cloned()
            .collect();
        assert!(matches!(
            verify(&rezip(&stripped), &VerifyOptions::default()),
            Err(EvidenceError::BadSignature(_))
        ));

        // Re-signing with another key is caught by the pin.
        let (other, other_kid) = signer();
        let plain: Vec<_> = original
            .iter()
            .filter(|e| !is_reserved(&e.name))
            .cloned()
            .collect();
        let forged = assemble(
            plain,
            meta("2026-12-10T01:02:03Z"),
            Some(&PackSigner {
                signer: &other,
                kid: other_kid,
            }),
        )
        .unwrap();
        assert_eq!(
            verify(&forged.zip, &pinned(&public)),
            Err(EvidenceError::UntrustedKey(other_kid))
        );

        // Swapping only the signature file for the forger's fails.
        let forged_sig = entries(&forged.zip)
            .into_iter()
            .find(|e| e.name == SIGNATURE_PATH)
            .unwrap();
        let mut swapped = original.clone();
        for e in &mut swapped {
            if e.name == SIGNATURE_PATH {
                e.data.clone_from(&forged_sig.data);
            }
        }
        assert!(matches!(
            verify(&rezip(&swapped), &VerifyOptions::default()),
            Err(EvidenceError::BadSignature(_))
        ));
    }

    #[test]
    fn reserved_input_paths_are_refused() {
        let mut f = files();
        f.push(ZipEntry {
            name: MANIFEST_PATH.into(),
            data: b"{}".to_vec(),
        });
        assert_eq!(
            assemble(f, meta("2026-12-10T00:00:00Z"), None),
            Err(EvidenceError::ReservedPath(MANIFEST_PATH.into()))
        );
    }

    #[test]
    fn regeneration_keeps_evidence_and_content_digest_identical() {
        let a = assemble(files(), meta("2026-12-10T00:00:00Z"), None).unwrap();
        let b = assemble(files(), meta("2027-01-01T00:00:00Z"), None).unwrap();
        assert_eq!(a.manifest.content_sha256, b.manifest.content_sha256);
        assert_eq!(a.manifest.files, b.manifest.files);
        assert_ne!(a.sha256, b.sha256, "generated_at differs");
        let strip = |zip: &[u8]| -> Vec<ZipEntry> {
            entries(zip)
                .into_iter()
                .filter(|e| e.name != MANIFEST_PATH)
                .collect()
        };
        assert_eq!(strip(&a.zip), strip(&b.zip));
    }

    #[test]
    fn content_digest_matches_sha256sum_format() {
        let entry = ManifestEntry {
            path: "a.txt".into(),
            sha256: sha256(b"abc"),
            size: 3,
        };
        let expected =
            sha256(b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.txt\n");
        assert_eq!(content_digest(&[entry]), expected);
    }

    #[test]
    fn pem_round_trips() {
        let (s, kid) = signer();
        let key = s.public_key(&kid).unwrap();
        let pem = public_key_pem(&key);
        assert!(pem.lines().all(|l| l.len() <= 64));
        assert_eq!(parse_public_key(pem.as_bytes()).unwrap(), key);
        assert_eq!(parse_public_key(key.spki_der()).unwrap(), key);
    }

    #[test]
    fn zip_smuggling_against_signed_evidence_pack_is_rejected() {
        let (pack, public) = signed_pack();
        let opts = pinned(&public);
        let base = &pack.zip;
        let eocd = base.len() - 22;
        let cd_offset = u32::from_le_bytes(base[eocd + 16..eocd + 20].try_into().unwrap());
        let total_entries = u16::from_le_bytes(base[eocd + 10..eocd + 12].try_into().unwrap());

        // Prepend a forged local entry and shift every CD local_offset and EOCD cd_offset.
        let forged_zip = rezip(&[ZipEntry {
            name: "index.html".into(),
            data: b"<html>forged</html>".to_vec(),
        }]);
        let forged_eocd = forged_zip.len() - 22;
        let shift = u32::from_le_bytes(
            forged_zip[forged_eocd + 16..forged_eocd + 20]
                .try_into()
                .unwrap(),
        );
        let shift_usize = usize::try_from(shift).unwrap();
        let mut smuggled = Vec::with_capacity(shift_usize + base.len());
        smuggled.extend_from_slice(&forged_zip[..shift_usize]);
        smuggled.extend_from_slice(base);
        let new_eocd = smuggled.len() - 22;
        let new_cd_offset = cd_offset + shift;
        smuggled[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd_offset.to_le_bytes());
        let mut cur = usize::try_from(new_cd_offset).unwrap();
        for _ in 0..total_entries {
            let old_loc = u32::from_le_bytes(smuggled[cur + 42..cur + 46].try_into().unwrap());
            smuggled[cur + 42..cur + 46].copy_from_slice(&(old_loc + shift).to_le_bytes());
            let nlen = usize::from(u16::from_le_bytes(
                smuggled[cur + 28..cur + 30].try_into().unwrap(),
            ));
            let elen = usize::from(u16::from_le_bytes(
                smuggled[cur + 30..cur + 32].try_into().unwrap(),
            ));
            let comment_len = usize::from(u16::from_le_bytes(
                smuggled[cur + 32..cur + 34].try_into().unwrap(),
            ));
            cur += 46 + nlen + elen + comment_len;
        }
        assert!(matches!(
            verify(&smuggled, &opts),
            Err(EvidenceError::Archive(_))
        ));

        // Appending a trailing comment to a signed pack must also fail.
        let mut commented = base.clone();
        commented[eocd + 20..eocd + 22].copy_from_slice(&5u16.to_le_bytes());
        commented.extend_from_slice(b"extra");
        assert!(matches!(
            verify(&commented, &opts),
            Err(EvidenceError::Archive(_))
        ));

        // Flipping data-descriptor flag on the first entry must fail.
        let mut data_desc = base.clone();
        let flags = (0x0800u16 | 0x0008).to_le_bytes();
        data_desc[6..8].copy_from_slice(&flags);
        let cd_pos = usize::try_from(cd_offset).unwrap();
        data_desc[cd_pos + 8..cd_pos + 10].copy_from_slice(&flags);
        assert!(matches!(
            verify(&data_desc, &opts),
            Err(EvidenceError::Archive(_))
        ));
    }
}
