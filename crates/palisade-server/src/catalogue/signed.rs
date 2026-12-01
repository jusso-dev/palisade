//! Catalogue releases use their own P-384 content key and PKI signature domain.
use super::{AutoUpdate, Catalogue, CatalogueError, Changelog, State};
use palisade_proto::comms::Base64;
use palisade_proto::pki::{
    Domain, KeyPurpose, Kid, PublicKey, SignatureAlgorithm, Signer, SoftwareSigner,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

const ALG: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;

/// Fixed-algorithm signature of the canonical catalogue JSON, verifiable with a pinned SPKI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSignature {
    /// ID of the release's content key.
    pub kid: String,
    /// Fixed-width P-384 signature.
    pub signature: Base64<96>,
}

/// Signed offline and online release format.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// Complete release including its version and date.
    pub catalogue: Catalogue,
    /// Signature over this catalogue with the PKI catalogue prefix.
    pub proof: ReleaseSignature,
}

fn payload(catalogue: &Catalogue) -> Result<Vec<u8>, String> {
    serde_json::to_vec(catalogue).map_err(|e| e.to_string())
}

impl Release {
    /// Signs a validated catalogue with a dedicated content key.
    ///
    /// # Errors
    ///
    /// Reports an invalid catalogue or signing failure.
    pub fn sign(catalogue: Catalogue, signer: &dyn Signer, kid: &Kid) -> Result<Self, String> {
        catalogue.validate().map_err(|e| e.to_string())?;
        let sig = signer
            .sign(kid, Domain::Catalogue, &payload(&catalogue)?)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            catalogue,
            proof: ReleaseSignature {
                kid: kid.to_string(),
                signature: Base64::new(sig.bytes().to_vec()).map_err(|e| e.to_string())?,
            },
        })
    }

    pub(super) fn verify(&self, trusted: &[PublicKey]) -> Result<(), CatalogueError> {
        let err = |m: String| CatalogueError(vec![m]);
        let key = trusted
            .iter()
            .find(|k| k.kid().to_string() == self.proof.kid)
            .ok_or_else(|| err("untrusted catalogue content key".to_owned()))?;
        if !key.verify(
            ALG,
            Domain::Catalogue,
            &payload(&self.catalogue).map_err(err)?,
            self.proof.signature.as_bytes(),
        ) {
            return Err(err("invalid catalogue signature".to_owned()));
        }
        Ok(())
    }

    /// Verifies against explicitly configured public keys before staging or accepting content.
    ///
    /// # Errors
    ///
    /// An untrusted signer, invalid signature or invalid catalogue leaves the tenant unchanged.
    pub fn stage(
        self,
        state: &mut State,
        trusted: &[PublicKey],
    ) -> Result<Changelog, CatalogueError> {
        self.verify(trusted)?;
        let log = state.stage(self.catalogue)?;
        state.pending_signature = Some(self.proof);
        if state.auto_update == AutoUpdate::AutoAccept {
            state.accept("catalogue.auto_update")?;
        }
        Ok(log)
    }
}

pub(crate) fn sign_file(source: &Path, key: &Path) -> Result<String, String> {
    let catalogue = super::source::load(source)?;
    // A vault client can pipe its PKCS#8 DER directly to the signer without a key file.
    let private = if key == Path::new("-") {
        use std::io::Read as _;
        let mut secret = crate::secret::Secret::new(Vec::with_capacity(4097));
        std::io::stdin()
            .lock()
            .take(4097)
            .read_to_end(secret.expose_mut())
            .map_err(|_| "could not read the content key from standard input")?;
        if secret.expose().len() > 4096 {
            return Err("content key exceeds 4096 bytes".into());
        }
        secret
    } else {
        crate::secret::read_secret_file(key, 4096)?
    };
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .import_pkcs8(KeyPurpose::ContentSigning, ALG, private.expose())
        .map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&Release::sign(catalogue, &signer, &kid)?)
        .map_err(|e| e.to_string())
}
