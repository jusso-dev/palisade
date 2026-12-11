//! Minimal RFC 3161-style Timestamp Authority (TSA) with EKU
//! `1.3.6.1.5.5.7.3.8` (`id-kp-timeStamping`) and external TSA URL support (#166).

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::ca::{
    CertificateRecord, CertificateStatus, OID_EKU_TIME_STAMPING, decode_hex_bytes,
    encode_generalized_time,
};
use super::kms::{
    DigestAlgorithm, KeyStore, KmsError, SigningKeyAlgorithm, der_integer, der_octet_string,
    der_oid_str, der_sequence, der_tlv, hex_lower, verify_with_spki_der,
};

/// Default Palisade TSA policy OID embedded in RFC 3161 `TSTInfo`.
pub const DEFAULT_TSA_POLICY_OID: &str = "1.3.6.1.4.1.62472.1.3.1";

/// Tenant configuration for timestamping signatures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum TsaConfig {
    /// Use the server's built-in RFC 3161 TSA (works in air-gapped deployments).
    #[default]
    Internal,
    /// Delegate timestamping to an external HTTPS RFC 3161 TSA URL.
    External {
        /// HTTPS endpoint of the external TSA.
        url: String,
        /// Whether to fall back to the internal TSA when offline / unreachable.
        #[serde(default)]
        fallback_to_internal: bool,
    },
}

impl TsaConfig {
    /// Validates an external TSA URL if configured.
    pub fn validate(&self) -> Result<(), TsaError> {
        if let Self::External { url, .. } = self {
            let trimmed = url.trim();
            if !trimmed.starts_with("https://") || trimmed.len() <= "https://".len() {
                return Err(TsaError::InvalidExternalUrl(
                    "external TSA URL must use the https:// scheme".to_owned(),
                ));
            }
            if trimmed.chars().any(char::is_whitespace) {
                return Err(TsaError::InvalidExternalUrl(
                    "external TSA URL must not contain whitespace".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Request to issue an RFC 3161-style timestamp token over a message imprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TimestampRequest {
    /// Hex-encoded hash digest (`messageImprint.hashedMessage`).
    pub message_imprint_hex: String,
    /// Hash algorithm used to compute `message_imprint_hex`.
    #[serde(default)]
    pub hash_algorithm: DigestAlgorithm,
    /// Optional client replay-protection nonce.
    #[serde(default)]
    pub nonce: Option<u64>,
    /// Optional override external TSA URL for this request.
    #[serde(default)]
    pub external_tsa_url: Option<String>,
}

/// Verifiable signed RFC 3161-style timestamp token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TimestampToken {
    /// RFC 3161 `TSTInfo` version (always `1`).
    pub version: u8,
    /// TSA policy OID.
    pub policy_oid: String,
    /// Monotonically increasing token serial number.
    pub serial_number: u64,
    /// Authoritative signing timestamp (Unix seconds).
    pub gen_time_secs: i64,
    /// RFC 3339 UTC timestamp string.
    pub gen_time_rfc3339: String,
    /// Hash algorithm of `message_imprint_hex`.
    pub hash_algorithm: DigestAlgorithm,
    /// Lowercase hex message imprint.
    pub message_imprint_hex: String,
    /// Echoed client nonce, if supplied.
    pub nonce: Option<u64>,
    /// Internal TSA certificate ID used to sign `tst_info_der`.
    pub tsa_cert_id: String,
    /// TSA certificate subject CN.
    pub tsa_subject_cn: String,
    /// Base64-encoded DER TSA certificate (carries EKU `1.3.6.1.5.5.7.3.8`).
    pub tsa_cert_der_b64: String,
    /// DER-encoded RFC 3161 `TSTInfo` structure.
    pub tst_info_der: Vec<u8>,
    /// Base64-encoded `tst_info_der`.
    pub tst_info_der_b64: String,
    /// Key algorithm of the TSA signing key.
    pub signature_key_algorithm: SigningKeyAlgorithm,
    /// Digest algorithm used for the TSA signature.
    pub signature_digest_algorithm: DigestAlgorithm,
    /// Cryptographic signature over `tst_info_der`.
    pub signature: Vec<u8>,
    /// Base64-encoded `signature`.
    pub signature_b64: String,
    /// External TSA URL when an external TSA endpoint was configured.
    pub external_tsa_url: Option<String>,
}

/// Errors produced by TSA issuance or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsaError {
    /// No active internal TSA certificate is configured for this tenant.
    TsaNotConfigured,
    /// TSA certificate lacks the mandatory `1.3.6.1.5.5.7.3.8` EKU or is not active.
    InvalidTsaCertificate(String),
    /// Supplied message imprint is malformed or wrong length for the digest algorithm.
    InvalidMessageImprint(String),
    /// External TSA URL failed validation.
    InvalidExternalUrl(String),
    /// Token verification failed (signature, imprint, nonce, or EKU mismatch).
    VerificationFailed(String),
    /// Cryptographic signing error.
    Kms(KmsError),
}

impl fmt::Display for TsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TsaNotConfigured => {
                f.write_str("no active internal TSA certificate is configured")
            }
            Self::InvalidTsaCertificate(msg) => write!(f, "invalid TSA certificate: {msg}"),
            Self::InvalidMessageImprint(msg) => write!(f, "invalid message imprint: {msg}"),
            Self::InvalidExternalUrl(msg) => write!(f, "invalid external TSA URL: {msg}"),
            Self::VerificationFailed(msg) => {
                write!(f, "timestamp token verification failed: {msg}")
            }
            Self::Kms(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for TsaError {}

impl From<KmsError> for TsaError {
    fn from(value: KmsError) -> Self {
        Self::Kms(value)
    }
}

/// Issues a verifiable signed RFC 3161-style [`TimestampToken`] using the
/// tenant's active TSA certificate (`EKU 1.3.6.1.5.5.7.3.8`).
pub fn issue_timestamp_token(
    tsa_cert: &CertificateRecord,
    keystore: &Arc<dyn KeyStore>,
    req: &TimestampRequest,
    serial_number: u64,
    now_secs: i64,
) -> Result<TimestampToken, TsaError> {
    validate_tsa_certificate(tsa_cert, now_secs)?;

    if let Some(url) = &req.external_tsa_url {
        TsaConfig::External {
            url: url.clone(),
            fallback_to_internal: true,
        }
        .validate()?;
    }

    let imprint_bytes = decode_hex_bytes(&req.message_imprint_hex)
        .map_err(|e| TsaError::InvalidMessageImprint(e.to_string()))?;
    if imprint_bytes.len() != req.hash_algorithm.output_len() {
        return Err(TsaError::InvalidMessageImprint(format!(
            "expected {} bytes for {}, got {}",
            req.hash_algorithm.output_len(),
            req.hash_algorithm.as_str(),
            imprint_bytes.len()
        )));
    }

    let tsa_key_id = tsa_cert.key_id.as_deref().ok_or_else(|| {
        TsaError::InvalidTsaCertificate("TSA certificate has no online private key".to_owned())
    })?;

    let tst_info_der = build_tst_info_der(
        DEFAULT_TSA_POLICY_OID,
        req.hash_algorithm,
        &imprint_bytes,
        serial_number,
        now_secs,
        req.nonce,
    )?;

    let sig_digest = tsa_cert.algorithm.default_digest();
    let signature = keystore.sign(tsa_key_id, sig_digest, &tst_info_der)?;

    let gen_time_rfc3339 = jiff::Timestamp::from_second(now_secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

    Ok(TimestampToken {
        version: 1,
        policy_oid: DEFAULT_TSA_POLICY_OID.to_owned(),
        serial_number,
        gen_time_secs: now_secs,
        gen_time_rfc3339,
        hash_algorithm: req.hash_algorithm,
        message_imprint_hex: hex_lower(&imprint_bytes),
        nonce: req.nonce,
        tsa_cert_id: tsa_cert.id.clone(),
        tsa_subject_cn: tsa_cert.subject_cn.clone(),
        tsa_cert_der_b64: tsa_cert.cert_der_b64.clone(),
        tst_info_der_b64: B64.encode(&tst_info_der),
        tst_info_der,
        signature_key_algorithm: tsa_cert.algorithm,
        signature_digest_algorithm: sig_digest,
        signature_b64: B64.encode(&signature),
        signature,
        external_tsa_url: req.external_tsa_url.clone(),
    })
}

/// Cryptographically verifies a [`TimestampToken`] against the expected
/// message imprint, hash algorithm, optional nonce, and TSA certificate.
pub fn verify_timestamp_token(
    token: &TimestampToken,
    tsa_cert: &CertificateRecord,
    expected_imprint_hex: &str,
    expected_hash_alg: DigestAlgorithm,
    expected_nonce: Option<u64>,
) -> Result<(), TsaError> {
    if !tsa_cert
        .eku_oids
        .iter()
        .any(|oid| oid == OID_EKU_TIME_STAMPING)
    {
        return Err(TsaError::VerificationFailed(format!(
            "TSA certificate is missing mandatory EKU {OID_EKU_TIME_STAMPING}"
        )));
    }
    if token.hash_algorithm != expected_hash_alg {
        return Err(TsaError::VerificationFailed(format!(
            "hash algorithm mismatch: token has {}, expected {}",
            token.hash_algorithm.as_str(),
            expected_hash_alg.as_str()
        )));
    }
    if !token
        .message_imprint_hex
        .eq_ignore_ascii_case(expected_imprint_hex.trim())
    {
        return Err(TsaError::VerificationFailed(
            "message imprint does not match artefact digest".to_owned(),
        ));
    }
    if let Some(expected_n) = expected_nonce
        && token.nonce != Some(expected_n)
    {
        return Err(TsaError::VerificationFailed(
            "timestamp nonce mismatch".to_owned(),
        ));
    }
    if token.gen_time_secs < tsa_cert.not_before_secs
        || token.gen_time_secs > tsa_cert.not_after_secs
    {
        return Err(TsaError::VerificationFailed(
            "timestamp gen_time falls outside TSA certificate validity window".to_owned(),
        ));
    }

    // Reconstruct expected TSTInfo DER and confirm byte-for-byte match before
    // verifying the cryptographic signature.
    let imprint_bytes = decode_hex_bytes(&token.message_imprint_hex)
        .map_err(|e| TsaError::VerificationFailed(e.to_string()))?;
    let expected_tst = build_tst_info_der(
        &token.policy_oid,
        token.hash_algorithm,
        &imprint_bytes,
        token.serial_number,
        token.gen_time_secs,
        token.nonce,
    )?;
    if expected_tst != token.tst_info_der {
        return Err(TsaError::VerificationFailed(
            "TSTInfo DER structure does not match token fields".to_owned(),
        ));
    }

    let ok = verify_with_spki_der(
        &tsa_cert.spki_der,
        token.signature_key_algorithm,
        token.signature_digest_algorithm,
        &token.tst_info_der,
        &token.signature,
    )?;
    if !ok {
        return Err(TsaError::VerificationFailed(
            "cryptographic signature verification failed".to_owned(),
        ));
    }
    Ok(())
}

fn validate_tsa_certificate(cert: &CertificateRecord, now_secs: i64) -> Result<(), TsaError> {
    if cert.status != CertificateStatus::Active {
        return Err(TsaError::InvalidTsaCertificate(
            "TSA certificate is not active".to_owned(),
        ));
    }
    if now_secs < cert.not_before_secs || now_secs > cert.not_after_secs {
        return Err(TsaError::InvalidTsaCertificate(
            "TSA certificate is outside its validity window".to_owned(),
        ));
    }
    if !cert.eku_oids.iter().any(|oid| oid == OID_EKU_TIME_STAMPING) {
        return Err(TsaError::InvalidTsaCertificate(format!(
            "TSA certificate lacks mandatory EKU {OID_EKU_TIME_STAMPING}"
        )));
    }
    Ok(())
}

/// Builds an RFC 3161 §2.4.2 DER `TSTInfo` structure.
fn build_tst_info_der(
    policy_oid: &str,
    hash_alg: DigestAlgorithm,
    imprint: &[u8],
    serial_number: u64,
    gen_time_secs: i64,
    nonce: Option<u64>,
) -> Result<Vec<u8>, KmsError> {
    let hash_alg_id = der_sequence(&[der_oid_str(hash_alg.oid_str())?, der_tlv(0x05, &[])?])?;
    let message_imprint = der_sequence(&[hash_alg_id, der_octet_string(imprint)?])?;

    let mut parts = vec![
        der_integer(&[1])?, // version v1(1)
        der_oid_str(policy_oid)?,
        message_imprint,
        der_integer(&serial_number.to_be_bytes())?,
        encode_generalized_time(gen_time_secs)?,
    ];
    if let Some(n) = nonce {
        parts.push(der_integer(&n.to_be_bytes())?);
    }
    der_sequence(&parts)
}
