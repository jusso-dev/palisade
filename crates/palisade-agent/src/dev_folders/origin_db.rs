//! Signed HMAC-SHA-256-verified local origin database for development folders (#164).
//!
//! Validates NTFS Alternate Data Stream (ADS) origin tags against a local
//! SQLite WAL database signed with a per-endpoint HMAC-SHA-256 key so a
//! user-forged ADS tag without a matching signed database entry is always
//! rejected and triggers a tamper alert.
//!
//! Also handles degraded mode when the kernel minifilter is unavailable
//! ([`OriginTrackingMode::EtwDegraded`]): origin attribution falls back to
//! best-effort ETW and dev-folder evaluations run in audit-only mode while
//! still detecting and alerting on forged ADS tags.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::Path;

use palisade_policy::dev_folders::{
    FileOriginKind, OriginVerificationStatus, ProcessFacts, normalize_path,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Current wire version for [`AdsOriginTag`].
pub const ADS_ORIGIN_TAG_VERSION: u8 = 1;

/// Minimum length in bytes of a [`DevOriginKey`].
pub const MIN_ORIGIN_KEY_LEN: usize = 32;

const HMAC_DOMAIN_SEP: &[u8] = b"palisade.dev_folder.origin.v1\0";
const HMAC_BLOCK_SIZE: usize = 64;

const SCHEMA_SQL: &str = "
    CREATE TABLE IF NOT EXISTS dev_file_origins (
        path_key             TEXT PRIMARY KEY,
        file_path            TEXT NOT NULL,
        dev_folder_id        TEXT NOT NULL,
        file_sha256          BLOB NOT NULL,
        origin_kind          TEXT NOT NULL,
        creator_pid          INTEGER NOT NULL,
        creator_start_secs   INTEGER NOT NULL,
        creator_image_path   TEXT NOT NULL,
        creator_signer       TEXT,
        creator_product      TEXT,
        creator_sha256       TEXT,
        created_at_secs      INTEGER NOT NULL,
        hmac_tag             BLOB NOT NULL
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_dev_origins_folder ON dev_file_origins(dev_folder_id);
";

/// Error returned by [`DevOriginDb`] operations.
#[derive(Debug)]
pub enum OriginDbError {
    /// HMAC key was shorter than [`MIN_ORIGIN_KEY_LEN`].
    KeyTooShort(usize),
    /// SQLite error.
    Sql(rusqlite::Error),
    /// ADS tag serialization or deserialization failed.
    Codec(String),
}

impl fmt::Display for OriginDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyTooShort(n) => {
                write!(
                    f,
                    "origin HMAC key must be at least {MIN_ORIGIN_KEY_LEN} bytes, got {n}"
                )
            }
            Self::Sql(e) => write!(f, "dev origin database SQLite error: {e}"),
            Self::Codec(e) => write!(f, "ADS origin tag codec error: {e}"),
        }
    }
}

impl std::error::Error for OriginDbError {}

impl From<rusqlite::Error> for OriginDbError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}

/// Per-endpoint secret key used to authenticate dev-folder origin records and ADS tags.
///
/// Zeroized automatically on drop.
#[derive(Clone)]
pub struct DevOriginKey {
    bytes: Vec<u8>,
}

impl Drop for DevOriginKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for DevOriginKey {}

impl DevOriginKey {
    /// Creates a new key from `bytes` (must be at least [`MIN_ORIGIN_KEY_LEN`] bytes).
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::KeyTooShort`] if `bytes.len() < MIN_ORIGIN_KEY_LEN`.
    pub fn new(bytes: Vec<u8>) -> Result<Self, OriginDbError> {
        if bytes.len() < MIN_ORIGIN_KEY_LEN {
            return Err(OriginDbError::KeyTooShort(bytes.len()));
        }
        Ok(Self { bytes })
    }
}

impl fmt::Debug for DevOriginKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DevOriginKey([REDACTED])")
    }
}

/// Active kernel/ETW origin-tracking mode on the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginTrackingMode {
    /// Kernel minifilter is active: full atomic file-create attribution.
    Minifilter,
    /// Minifilter is absent: best-effort ETW attribution only; dev folders run in audit-only mode.
    EtwDegraded,
}

/// Input recorded when a process creates or writes a file under a dev folder or `%TEMP%`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileOriginInput {
    /// Matching dev-folder identifier (or `"compiler_temp"` for `%TEMP%` compiler DLLs).
    pub dev_folder_id: String,
    /// Full file path.
    pub file_path: String,
    /// SHA-256 digest of the written file bytes.
    pub file_sha256: [u8; 32],
    /// Classified origin kind.
    pub origin_kind: FileOriginKind,
    /// Creating process facts.
    pub creator: ProcessFacts,
    /// UTC timestamp (seconds) when the file was created.
    pub created_at_secs: i64,
}

/// Signed Alternate Data Stream (`PALISADE.DEV_ORIGIN`) tag attached to a file.
///
/// Must always be verified against [`DevOriginDb`] before trusting — an ADS stream
/// can be written by a standard user, so verification checks both the HMAC-SHA-256
/// tag and the corresponding signed database record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdsOriginTag {
    /// Tag format version ([`ADS_ORIGIN_TAG_VERSION`]).
    pub version: u8,
    /// Development-folder identifier.
    pub dev_folder_id: String,
    /// Normalized file path at creation time.
    pub file_path: String,
    /// SHA-256 digest of the file bytes at creation time.
    pub file_sha256: [u8; 32],
    /// Origin kind recorded for the file.
    pub origin_kind: FileOriginKind,
    /// Creating process ID.
    pub creator_pid: u32,
    /// Creating process start time (whole UTC seconds).
    pub creator_start_time_secs: i64,
    /// Creating process image path.
    pub creator_image_path: String,
    /// Verified signer subject of the creator, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_signer: Option<String>,
    /// PE product name of the creator, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_product: Option<String>,
    /// Creator binary SHA-256 hex digest, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_sha256: Option<String>,
    /// UTC creation timestamp in whole seconds.
    pub created_at_secs: i64,
    /// HMAC-SHA-256 authentication tag over canonical fields.
    pub hmac_tag: [u8; 32],
}

impl AdsOriginTag {
    /// Serializes this tag to JSON bytes suitable for storing in an NTFS ADS stream.
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::Codec`] if JSON serialization fails.
    pub fn to_ads_bytes(&self) -> Result<Vec<u8>, OriginDbError> {
        serde_json::to_vec(self).map_err(|e| OriginDbError::Codec(e.to_string()))
    }

    /// Parses an [`AdsOriginTag`] from raw NTFS ADS bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::Codec`] if the bytes are malformed.
    pub fn from_ads_bytes(bytes: &[u8]) -> Result<Self, OriginDbError> {
        serde_json::from_slice(bytes).map_err(|e| OriginDbError::Codec(e.to_string()))
    }

    /// Converts the tag's creator fields into [`ProcessFacts`].
    #[must_use]
    pub fn creator_facts(&self) -> ProcessFacts {
        ProcessFacts {
            pid: self.creator_pid,
            start_time_secs: self.creator_start_time_secs,
            image_path: self.creator_image_path.clone(),
            signer_subject: self.creator_signer.clone(),
            product_name: self.creator_product.clone(),
            sha256: self.creator_sha256.clone(),
        }
    }
}

/// Verified origin record returned after cryptographic and database authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOriginRecord {
    /// Development-folder identifier recorded for the file.
    pub dev_folder_id: String,
    /// Normalized file path.
    pub file_path: String,
    /// Verified file SHA-256 digest.
    pub file_sha256: [u8; 32],
    /// Verified file origin kind.
    pub origin_kind: FileOriginKind,
    /// Creating process facts.
    pub creator: ProcessFacts,
    /// UTC creation timestamp in whole seconds.
    pub created_at_secs: i64,
}

/// Security alert raised when an ADS origin tag or database row fails HMAC/integrity verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginForgeryAlert {
    /// Event type identifier (`dev_folder.origin_forgery`).
    pub event_type: String,
    /// Target file path.
    pub file_path: String,
    /// Explanation of why verification failed.
    pub reason: String,
}

/// Result of authenticating a file's ADS origin tag against [`DevOriginDb`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginVerifyResult {
    /// Verification status consumed by `DevFolderEvaluator`.
    pub status: OriginVerificationStatus,
    /// Authenticated origin record (present for `Verified` or `DegradedAuditOnly` when DB matched).
    pub record: Option<VerifiedOriginRecord>,
    /// Forgery / tamper alert raised when an ADS tag or DB row failed verification.
    pub forgery_alert: Option<OriginForgeryAlert>,
}

/// Signed local SQLite origin database for development folders (#164).
pub struct DevOriginDb {
    conn: Connection,
    key: DevOriginKey,
    mode: OriginTrackingMode,
}

impl fmt::Debug for DevOriginDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevOriginDb")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl DevOriginDb {
    /// Opens or creates the SQLite WAL-mode origin database at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::Sql`] if SQLite cannot open or initialize the schema.
    pub fn open(
        path: &Path,
        key: DevOriginKey,
        mode: OriginTrackingMode,
    ) -> Result<Self, OriginDbError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        configure_db(&conn, true)?;
        Ok(Self { conn, key, mode })
    }

    /// Opens an in-memory SQLite database for deterministic unit testing.
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::Sql`] if SQLite initialization fails.
    pub fn open_in_memory(
        key: DevOriginKey,
        mode: OriginTrackingMode,
    ) -> Result<Self, OriginDbError> {
        let conn = Connection::open_in_memory()?;
        configure_db(&conn, false)?;
        Ok(Self { conn, key, mode })
    }

    /// Returns the active [`OriginTrackingMode`].
    #[must_use]
    pub const fn mode(&self) -> OriginTrackingMode {
        self.mode
    }

    /// Switches tracking mode (for example when minifilter detaches or recovers).
    pub fn set_mode(&mut self, mode: OriginTrackingMode) {
        self.mode = mode;
    }

    /// Signs and stores a file-creation origin record, returning the authenticated [`AdsOriginTag`].
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::Sql`] on SQLite write failure.
    pub fn record_file_creation(
        &mut self,
        input: &FileOriginInput,
    ) -> Result<AdsOriginTag, OriginDbError> {
        let norm_path = normalize_path(&input.file_path);
        let path_key = norm_path.to_ascii_lowercase();
        let mut tag = AdsOriginTag {
            version: ADS_ORIGIN_TAG_VERSION,
            dev_folder_id: input.dev_folder_id.clone(),
            file_path: norm_path,
            file_sha256: input.file_sha256,
            origin_kind: input.origin_kind,
            creator_pid: input.creator.pid,
            creator_start_time_secs: input.creator.start_time_secs,
            creator_image_path: input.creator.image_path.clone(),
            creator_signer: input.creator.signer_subject.clone(),
            creator_product: input.creator.product_name.clone(),
            creator_sha256: input.creator.sha256.clone(),
            created_at_secs: input.created_at_secs,
            hmac_tag: [0u8; 32],
        };
        tag.hmac_tag = compute_tag_hmac(&self.key, &tag);

        self.conn.execute(
            "INSERT INTO dev_file_origins (
                path_key, file_path, dev_folder_id, file_sha256, origin_kind,
                creator_pid, creator_start_secs, creator_image_path,
                creator_signer, creator_product, creator_sha256,
                created_at_secs, hmac_tag
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT(path_key) DO UPDATE SET
                file_path = excluded.file_path,
                dev_folder_id = excluded.dev_folder_id,
                file_sha256 = excluded.file_sha256,
                origin_kind = excluded.origin_kind,
                creator_pid = excluded.creator_pid,
                creator_start_secs = excluded.creator_start_secs,
                creator_image_path = excluded.creator_image_path,
                creator_signer = excluded.creator_signer,
                creator_product = excluded.creator_product,
                creator_sha256 = excluded.creator_sha256,
                created_at_secs = excluded.created_at_secs,
                hmac_tag = excluded.hmac_tag",
            params![
                path_key,
                tag.file_path,
                tag.dev_folder_id,
                tag.file_sha256.as_slice(),
                tag.origin_kind.as_str(),
                i64::from(tag.creator_pid),
                tag.creator_start_time_secs,
                tag.creator_image_path,
                tag.creator_signer,
                tag.creator_product,
                tag.creator_sha256,
                tag.created_at_secs,
                tag.hmac_tag.as_slice(),
            ],
        )?;

        Ok(tag)
    }

    /// Removes any stored origin record for `file_path` (e.g. after untrusted modification).
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::Sql`] on SQLite failure.
    pub fn invalidate_path(&mut self, file_path: &str) -> Result<bool, OriginDbError> {
        let key = normalize_path(file_path).to_ascii_lowercase();
        let removed = self.conn.execute(
            "DELETE FROM dev_file_origins WHERE path_key = ?1",
            params![key],
        )?;
        Ok(removed > 0)
    }

    /// Verifies a file's ADS tag (if present) and current SHA-256 against the signed local DB.
    ///
    /// A forged ADS tag (bad HMAC, modified file digest, or absent/mismatched DB signature)
    /// is always rejected with [`OriginVerificationStatus::ForgedOrTampered`] and an
    /// [`OriginForgeryAlert`], even when running in degraded ETW mode.
    ///
    /// # Errors
    ///
    /// Returns [`OriginDbError::Sql`] on SQLite query failure.
    pub fn verify_origin(
        &self,
        file_path: &str,
        current_sha256: &[u8; 32],
        ads_tag: Option<&AdsOriginTag>,
    ) -> Result<OriginVerifyResult, OriginDbError> {
        let norm_path = normalize_path(file_path);
        let key = norm_path.to_ascii_lowercase();
        let db_row = self.load_row(&key)?;

        // 1. If an ADS tag was presented, verify its version, HMAC, path, digest, and DB backing.
        if let Some(tag) = ads_tag {
            if tag.version != ADS_ORIGIN_TAG_VERSION {
                return Ok(forged(
                    &norm_path,
                    format!("unsupported ADS origin tag version {}", tag.version),
                ));
            }
            let expected_ads_mac = compute_tag_hmac(&self.key, tag);
            if !ct_eq(&tag.hmac_tag, &expected_ads_mac) {
                return Ok(forged(
                    &norm_path,
                    "forged ADS origin tag: HMAC-SHA-256 verification failed",
                ));
            }
            if !normalize_path(&tag.file_path).eq_ignore_ascii_case(&norm_path) {
                return Ok(forged(
                    &norm_path,
                    "ADS origin tag path does not match target file (relocated/copied stream)",
                ));
            }
            if !ct_eq(&tag.file_sha256, current_sha256) {
                return Ok(forged(
                    &norm_path,
                    "ADS origin tag SHA-256 does not match current file bytes",
                ));
            }
            let Some(db_tag) = db_row else {
                return Ok(forged(
                    &norm_path,
                    "ADS origin tag has no matching signed record in local origin database",
                ));
            };
            let expected_db_mac = compute_tag_hmac(&self.key, &db_tag);
            if !ct_eq(&db_tag.hmac_tag, &expected_db_mac) {
                return Ok(forged(
                    &norm_path,
                    "local origin database record failed HMAC-SHA-256 verification",
                ));
            }
            if !ct_eq(&db_tag.hmac_tag, &tag.hmac_tag)
                || !ct_eq(&db_tag.file_sha256, current_sha256)
            {
                return Ok(forged(
                    &norm_path,
                    "ADS origin tag does not match signed local origin database signature",
                ));
            }
            return Ok(verified_or_degraded(self.mode, &db_tag));
        }

        // 2. No ADS tag supplied: fall back to checking the signed local DB row.
        let Some(db_tag) = db_row else {
            return Ok(OriginVerifyResult {
                status: OriginVerificationStatus::Missing,
                record: None,
                forgery_alert: None,
            });
        };
        let expected_db_mac = compute_tag_hmac(&self.key, &db_tag);
        if !ct_eq(&db_tag.hmac_tag, &expected_db_mac) {
            return Ok(forged(
                &norm_path,
                "local origin database record failed HMAC-SHA-256 verification",
            ));
        }
        if !ct_eq(&db_tag.file_sha256, current_sha256) {
            return Ok(OriginVerifyResult {
                status: OriginVerificationStatus::Missing,
                record: None,
                forgery_alert: None,
            });
        }
        Ok(verified_or_degraded(self.mode, &db_tag))
    }

    fn load_row(&self, path_key: &str) -> Result<Option<AdsOriginTag>, OriginDbError> {
        let row = self
            .conn
            .query_row(
                "SELECT file_path, dev_folder_id, file_sha256, origin_kind,
                        creator_pid, creator_start_secs, creator_image_path,
                        creator_signer, creator_product, creator_sha256,
                        created_at_secs, hmac_tag
                 FROM dev_file_origins WHERE path_key = ?1",
                params![path_key],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, Vec<u8>>(11)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            file_path,
            dev_folder_id,
            sha_vec,
            origin_str,
            pid_i64,
            start_secs,
            creator_image_path,
            creator_signer,
            creator_product,
            creator_sha256,
            created_at_secs,
            mac_vec,
        )) = row
        else {
            return Ok(None);
        };

        let file_sha256: [u8; 32] = sha_vec
            .try_into()
            .map_err(|_| OriginDbError::Codec("stored file_sha256 is not 32 bytes".to_owned()))?;
        let hmac_tag: [u8; 32] = mac_vec
            .try_into()
            .map_err(|_| OriginDbError::Codec("stored hmac_tag is not 32 bytes".to_owned()))?;
        let creator_pid = u32::try_from(pid_i64)
            .map_err(|_| OriginDbError::Codec("stored creator_pid out of u32 range".to_owned()))?;
        let origin_kind = parse_origin_kind(&origin_str);

        Ok(Some(AdsOriginTag {
            version: ADS_ORIGIN_TAG_VERSION,
            dev_folder_id,
            file_path,
            file_sha256,
            origin_kind,
            creator_pid,
            creator_start_time_secs: start_secs,
            creator_image_path,
            creator_signer,
            creator_product,
            creator_sha256,
            created_at_secs,
            hmac_tag,
        }))
    }
}

fn configure_db(conn: &Connection, file_backed: bool) -> Result<(), rusqlite::Error> {
    if file_backed {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(())
}

fn verified_or_degraded(mode: OriginTrackingMode, tag: &AdsOriginTag) -> OriginVerifyResult {
    let record = VerifiedOriginRecord {
        dev_folder_id: tag.dev_folder_id.clone(),
        file_path: tag.file_path.clone(),
        file_sha256: tag.file_sha256,
        origin_kind: tag.origin_kind,
        creator: tag.creator_facts(),
        created_at_secs: tag.created_at_secs,
    };
    let status = match mode {
        OriginTrackingMode::Minifilter => OriginVerificationStatus::Verified,
        OriginTrackingMode::EtwDegraded => OriginVerificationStatus::DegradedAuditOnly,
    };
    OriginVerifyResult {
        status,
        record: Some(record),
        forgery_alert: None,
    }
}

fn forged(file_path: &str, reason: impl Into<String>) -> OriginVerifyResult {
    OriginVerifyResult {
        status: OriginVerificationStatus::ForgedOrTampered,
        record: None,
        forgery_alert: Some(OriginForgeryAlert {
            event_type: "dev_folder.origin_forgery".to_owned(),
            file_path: file_path.to_owned(),
            reason: reason.into(),
        }),
    }
}

fn parse_origin_kind(s: &str) -> FileOriginKind {
    match s {
        "toolchain" => FileOriginKind::Toolchain,
        "compiler_temp" => FileOriginKind::CompilerTemp,
        "browser" => FileOriginKind::Browser,
        "email_client" => FileOriginKind::EmailClient,
        "archive_extractor" => FileOriginKind::ArchiveExtractor,
        "removable" => FileOriginKind::Removable,
        _ => FileOriginKind::Unknown,
    }
}

fn compute_tag_hmac(key: &DevOriginKey, tag: &AdsOriginTag) -> [u8; 32] {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(HMAC_DOMAIN_SEP);
    payload.push(tag.version);
    push_len_prefixed(&mut payload, tag.dev_folder_id.as_bytes());
    push_len_prefixed(&mut payload, tag.file_path.to_ascii_lowercase().as_bytes());
    payload.extend_from_slice(&tag.file_sha256);
    push_len_prefixed(&mut payload, tag.origin_kind.as_str().as_bytes());
    payload.extend_from_slice(&tag.creator_pid.to_le_bytes());
    payload.extend_from_slice(&tag.creator_start_time_secs.to_le_bytes());
    push_len_prefixed(
        &mut payload,
        tag.creator_image_path.to_ascii_lowercase().as_bytes(),
    );
    push_opt_len_prefixed(&mut payload, tag.creator_signer.as_deref());
    push_opt_len_prefixed(&mut payload, tag.creator_product.as_deref());
    push_opt_len_prefixed(&mut payload, tag.creator_sha256.as_deref());
    payload.extend_from_slice(&tag.created_at_secs.to_le_bytes());
    hmac_sha256(&key.bytes, &payload)
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_opt_len_prefixed(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1);
            push_len_prefixed(buf, s.as_bytes());
        }
        None => buf.push(0),
    }
}

/// Pure RFC 2104 HMAC-SHA-256 implemented over `sha2::Sha256`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut opad = [0x5cu8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let result: [u8; 32] = outer.finalize().into();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    result
}

/// Constant-time 32-byte equality check.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
