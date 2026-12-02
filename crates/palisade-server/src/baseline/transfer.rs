//! Operator-run signed transfers using the runtime role's tenant-scoped store.
use std::fs::File;
use std::path::{Path, PathBuf};

use palisade_proto::discovery::{Limits, read_bounded};
use palisade_proto::events::{Sha256Hex, TenantId, Uuid7};
use palisade_proto::pki::{Clock, KeyType, PublicKey, SystemClock};
use sha2::{Digest as _, Sha256};

use super::signed::{self, SIGNED_BASELINE_SCHEMA, SignedBaseline};
use super::store::BaselineStore;
use super::{BaselineSource, MAX_ENTRIES, check_text, digest};
use crate::db::DbError;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Action {
    /// Write a content-signed JSON envelope for a stored capture to stdout.
    Export {
        /// Stored baseline UUID.
        id: Uuid7,
        /// P-384 content key in PKCS#8 DER. Use "-" for stdin.
        #[arg(long)]
        key: PathBuf,
    },
    /// Verify a content-signed envelope and store a review-only imported copy.
    Import {
        /// Signed JSON export.
        file: PathBuf,
        /// Independently pinned P-384 content public key (SPKI DER).
        #[arg(long)]
        public_key: PathBuf,
        /// Local operator recorded as the importer.
        #[arg(long)]
        by: String,
    },
}

fn read(path: &Path, max_bytes: usize) -> Result<Vec<u8>, DbError> {
    let file =
        File::open(path).map_err(|e| DbError(format!("cannot open {}: {e}", path.display())))?;
    read_bounded(
        file,
        &Limits {
            max_bytes,
            ..Limits::default()
        },
    )
    .map_err(|e| DbError(format!("cannot read {}: {e}", path.display())))
}

impl Action {
    pub(crate) async fn run(
        self,
        store: &dyn BaselineStore,
        tenant: TenantId,
    ) -> Result<String, DbError> {
        match self {
            Self::Export { id, key } => {
                let baseline = store
                    .get(tenant, id)
                    .await?
                    .ok_or_else(|| DbError("no such baseline".into()))?;
                let (signer, kid) = crate::secret::content_signer(&key).map_err(DbError)?;
                let signed = signed::sign_baseline(baseline, &signer, &kid, SystemClock.now())
                    .map_err(|e| DbError(e.to_string()))?;
                signed::export_signed_json(&signed).map_err(|e| DbError(e.to_string()))
            }
            Self::Import {
                file,
                public_key,
                by,
            } => {
                let key = PublicKey::from_spki_der(&read(&public_key, 4096)?)
                    .map_err(|e| DbError(e.to_string()))?;
                if key.key_type() != KeyType::P384 {
                    return Err(DbError("expected a P-384 content public key".into()));
                }
                let bytes = read(&file, Limits::default().max_bytes)?;
                let signed: SignedBaseline =
                    serde_json::from_slice(&bytes).map_err(|e| DbError(e.to_string()))?;
                if signed.schema_version != SIGNED_BASELINE_SCHEMA {
                    return Err(DbError(format!("expected {SIGNED_BASELINE_SCHEMA}")));
                }
                signed::verify(&signed, &[(key.kid(), key)].into())
                    .map_err(|e| DbError(e.to_string()))?;
                let mut b = signed.baseline;
                if b.entries.is_empty() || b.entries.len() > MAX_ENTRIES {
                    return Err(DbError(format!(
                        "expected 1 to {MAX_ENTRIES} baseline entries"
                    )));
                }

                // The signature authenticates the sender's evidence. Local device
                // provenance and trusted file publishers cannot travel with it.
                b.created_at = SystemClock.now();
                b.id = super::routes::new_id(b.created_at)
                    .ok_or_else(|| DbError("no baseline ID".into()))?;
                b.created_by =
                    check_text("the importer", &by).map_err(|e| DbError(e.to_string()))?;
                b.source = BaselineSource::OfflineScan;
                b.confidence = b.source.confidence();
                b.source_ref = Sha256Hex::from_bytes(Sha256::digest(&bytes).into()).to_string();
                for entry in &mut b.entries {
                    entry.signer = None;
                    entry.fixed_volume = None;
                    entry.user_writable = None;
                }
                b.digest = digest(&b.entries);
                store.save(tenant, &b).await?;
                serde_json::to_string_pretty(&b.summary()).map_err(|e| DbError(e.to_string()))
            }
        }
    }
}
