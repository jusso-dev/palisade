//! Explicit file-signing inputs carried together in the signed effective policy.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const ROOT_COUNT: usize = 8;
const CRL_COUNT: usize = 4;
const ROOT_BYTES: usize = 16 * 1024;
const CRL_BYTES: usize = 128 * 1024;
const ROOT_ENCODED: usize = ROOT_BYTES.div_ceil(3) * 4;
const CRL_ENCODED: usize = CRL_BYTES.div_ceil(3) * 4;

/// Public DER certificates and issuer-signed DER CRLs, in standard padded base64.
/// Roots apply only to their listed purpose. All lists are replaced together.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FileSigningSettings {
    /// Trust anchors for code-signing chains. Up to 8 certificates of 16 KiB each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = ROOT_COUNT), inner(length(max = ROOT_ENCODED)))]
    pub code_roots: Vec<String>,
    /// Trust anchors for timestamp authorities. Up to 8 certificates of 16 KiB each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = ROOT_COUNT), inner(length(max = ROOT_ENCODED)))]
    pub tsa_roots: Vec<String>,
    /// Up to 4 offline CRLs of 128 KiB each. File verification checks their issuer signatures.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = CRL_COUNT), inner(length(max = CRL_ENCODED)))]
    pub crls: Vec<String>,
}

/// Bounded DER inputs. The consumer parses the certificates and signed CRLs with fileid.
#[derive(Debug)]
pub struct FileSigningDer {
    /// Code-signing trust anchors.
    pub code_roots: Vec<Vec<u8>>,
    /// Timestamp authority trust anchors.
    pub tsa_roots: Vec<Vec<u8>>,
    /// Offline certificate revocation lists.
    pub crls: Vec<Vec<u8>>,
}

impl FileSigningSettings {
    /// Decode all entries within the policy's per-role count and size limits.
    pub fn decode(&self) -> Result<FileSigningDer, String> {
        fn list(
            name: &str,
            entries: &[String],
            count: usize,
            bytes: usize,
        ) -> Result<Vec<Vec<u8>>, String> {
            if entries.len() > count {
                return Err(format!("{name} exceeds {count} entries"));
            }
            entries
                .iter()
                .enumerate()
                .map(|(index, entry)| {
                    der(entry, bytes).map_err(|e| format!("{name}[{index}]: {e}"))
                })
                .collect()
        }
        Ok(FileSigningDer {
            code_roots: list("code_roots", &self.code_roots, ROOT_COUNT, ROOT_BYTES)?,
            tsa_roots: list("tsa_roots", &self.tsa_roots, ROOT_COUNT, ROOT_BYTES)?,
            crls: list("crls", &self.crls, CRL_COUNT, CRL_BYTES)?,
        })
    }
}

fn der(encoded: &str, limit: usize) -> Result<Vec<u8>, &'static str> {
    if encoded.len() > limit.div_ceil(3) * 4 {
        return Err("DER exceeds the size limit");
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| "expected standard padded base64")?;
    if bytes.is_empty() {
        return Err("empty DER");
    }
    if bytes.len() > limit {
        return Err("DER exceeds the size limit");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_signing_rejects_malformed_and_oversized_inputs() {
        for settings in [
            FileSigningSettings {
                code_roots: vec![STANDARD.encode(b"x"); ROOT_COUNT + 1],
                ..Default::default()
            },
            FileSigningSettings {
                tsa_roots: vec![STANDARD.encode(vec![0; ROOT_BYTES + 1])],
                ..Default::default()
            },
            FileSigningSettings {
                crls: vec![STANDARD.encode(b"x"); CRL_COUNT + 1],
                ..Default::default()
            },
            FileSigningSettings {
                crls: vec!["A".repeat(CRL_ENCODED + 1)],
                ..Default::default()
            },
            FileSigningSettings {
                code_roots: vec!["not base64".into()],
                ..Default::default()
            },
            FileSigningSettings {
                tsa_roots: vec![String::new()],
                ..Default::default()
            },
        ] {
            assert!(settings.decode().is_err());
        }
    }
}
