//! SQLite-backed per-file origin provenance store (`origin.db`, WAL mode, #115).
//!
//! Persists HMAC-SHA-256-authenticated [`OriginRecord`] blobs keyed by
//! `(volume_serial, file_id)` with a secondary path index for non-NTFS,
//! remote, or driver-absent (`index_only`) lookups. Detects EA/row tampering
//! ([`OriginTamperEvent`]) and post-tagging Mark-of-the-Web stripping
//! ([`MotwRemovedEvent`]).

#![forbid(unsafe_code)]

use std::fmt;
use std::path::Path;

use palisade_fileid::fsctx::motw::{Motw, Zone};
use palisade_fileid::fsctx::origin_ea::{
    HostUrlSource, OriginEaError, OriginMacKey, OriginPersistence, OriginRecord,
    decode_and_verify_origin_ea, encode_origin_ea, redact_url_query,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

const SCHEMA_SQL: &str = "
    CREATE TABLE IF NOT EXISTS origins (
        volume_serial   INTEGER NOT NULL,
        file_id         BLOB NOT NULL,
        path            TEXT NOT NULL,
        path_key        TEXT NOT NULL,
        sha256          BLOB NOT NULL,
        source_kind     TEXT NOT NULL,
        source_id       TEXT NOT NULL,
        session_id      TEXT,
        persistence     TEXT NOT NULL,
        motw_present    INTEGER NOT NULL DEFAULT 0,
        motw_zone_id    INTEGER,
        motw_host_url   TEXT,
        motw_referrer   TEXT,
        tagged_at       INTEGER NOT NULL,
        ea_blob         BLOB NOT NULL,
        PRIMARY KEY (volume_serial, file_id)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_origins_path_key ON origins(path_key);
    CREATE INDEX IF NOT EXISTS idx_origins_source_id ON origins(source_id);
";

/// Error returned by [`OriginStore`] operations.
#[derive(Debug)]
pub enum OriginStoreError {
    /// SQLite database failure.
    Sql(rusqlite::Error),
    /// Origin EA encoding or validation failure.
    Ea(OriginEaError),
}

impl fmt::Display for OriginStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sql(e) => write!(f, "origin store SQLite error: {e}"),
            Self::Ea(e) => write!(f, "origin EA error: {e}"),
        }
    }
}

impl std::error::Error for OriginStoreError {}

impl From<rusqlite::Error> for OriginStoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}

impl From<OriginEaError> for OriginStoreError {
    fn from(e: OriginEaError) -> Self {
        Self::Ea(e)
    }
}

/// Security event raised when an origin EA or stored record fails HMAC verification (#115).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginTamperEvent {
    /// Observed path of the file.
    pub path: String,
    /// Volume serial number, if known.
    pub volume_serial: Option<u64>,
    /// NTFS 128-bit file ID, if known.
    pub file_id: Option<[u8; 16]>,
    /// Short explanation of the integrity failure.
    pub reason: String,
}

/// Security event raised when a file's `Zone.Identifier` MOTW stream was stripped
/// or downgraded after tagging (#115).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MotwRemovedEvent {
    /// Path of the file whose MOTW was removed or downgraded.
    pub path: String,
    /// Volume serial number.
    pub volume_serial: u64,
    /// NTFS 128-bit file ID.
    pub file_id: [u8; 16],
    /// Original `ZoneId` captured at download/tagging time.
    pub original_zone_id: u32,
    /// Original `HostUrl` preserved in the Palisade origin record.
    pub original_host_url: Option<String>,
    /// Original `ReferrerUrl` preserved in the Palisade origin record.
    pub original_referrer_url: Option<String>,
}

/// Result of looking up and authenticating a file's origin record (#115).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginLookup {
    /// Authenticated, content-matched origin record.
    Valid(Box<OriginRecord>),
    /// No origin record exists for the file.
    Absent,
    /// Record authenticated cleanly, but the file's SHA-256 changed (stale -> treat as absent).
    Stale {
        /// Digest recorded at tagging time.
        recorded_sha256: [u8; 32],
        /// Current file digest.
        current_sha256: [u8; 32],
    },
    /// HMAC-SHA-256 verification failed (tampered -> treat as absent and alert).
    Tampered(OriginTamperEvent),
}

impl OriginLookup {
    /// Returns the verified record only when [`Self::Valid`]; tampered and stale
    /// records are treated as absent per #115.
    #[must_use]
    pub fn into_valid(self) -> Option<OriginRecord> {
        match self {
            Self::Valid(rec) => Some(*rec),
            Self::Absent | Self::Stale { .. } | Self::Tampered(_) => None,
        }
    }
}

/// SQLite-backed store (`origin.db`) holding HMAC-authenticated [`OriginRecord`]s (#115).
pub struct OriginStore {
    conn: Connection,
    mac_key: OriginMacKey,
}

impl fmt::Debug for OriginStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginStore").finish_non_exhaustive()
    }
}

impl OriginStore {
    /// Opens or creates `origin.db` at `path` in SQLite WAL mode.
    pub fn open(path: &Path, mac_key: OriginMacKey) -> Result<Self, OriginStoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        configure_connection(&conn, true)?;
        Ok(Self { conn, mac_key })
    }

    /// Opens an in-memory SQLite store for unit tests.
    pub fn open_in_memory(mac_key: OriginMacKey) -> Result<Self, OriginStoreError> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        Ok(Self { conn, mac_key })
    }

    /// Encodes `record` with HMAC-SHA-256 and persists it in `origin.db`, returning
    /// the authenticated `PALISADE.ORIGIN` EA bytes.
    pub fn put(&mut self, path: &str, record: &OriginRecord) -> Result<Vec<u8>, OriginStoreError> {
        let ea_blob = encode_origin_ea(record, &self.mac_key)?;
        let path_key = canonical_path_key(path);
        let vol_i64 = u64_to_i64_bits(record.volume_serial);
        let motw_present = i64::from(record.zone_id.is_some() || record.url.is_some());
        let motw_zone: Option<i64> = record.zone_id.map(i64::from);

        self.conn.execute(
            "INSERT INTO origins (
                volume_serial, file_id, path, path_key, sha256, source_kind,
                source_id, session_id, persistence, motw_present, motw_zone_id,
                motw_host_url, motw_referrer, tagged_at, ea_blob
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(volume_serial, file_id) DO UPDATE SET
                path = excluded.path,
                path_key = excluded.path_key,
                sha256 = excluded.sha256,
                source_kind = excluded.source_kind,
                source_id = excluded.source_id,
                session_id = excluded.session_id,
                persistence = excluded.persistence,
                motw_present = excluded.motw_present,
                motw_zone_id = excluded.motw_zone_id,
                motw_host_url = excluded.motw_host_url,
                motw_referrer = excluded.motw_referrer,
                tagged_at = excluded.tagged_at,
                ea_blob = excluded.ea_blob",
            params![
                vol_i64,
                record.file_id.as_slice(),
                path,
                path_key,
                record.sha256.as_slice(),
                record.source_kind.as_str(),
                record.source_id,
                record.session_id,
                record.persistence.as_str(),
                motw_present,
                motw_zone,
                record.url,
                record.referrer_url,
                record.tagged_at_unix_secs,
                ea_blob,
            ],
        )?;
        Ok(ea_blob)
    }

    /// Captures Mark-of-the-Web fields from `motw` into `record` (with query-string
    /// redaction) so download provenance survives later MOTW stripping, then stores it.
    pub fn put_with_motw(
        &mut self,
        path: &str,
        record: &mut OriginRecord,
        motw: Option<&Motw>,
    ) -> Result<Vec<u8>, OriginStoreError> {
        if let Some(m) = motw {
            if let Some(z) = m.strictest_zone.or(m.zone) {
                record.zone_id = Some(z.id());
            }
            if let Some(host) = m.host_url.as_deref() {
                record.url = Some(redact_url_query(host));
                record.host_url_source = Some(HostUrlSource::Motw);
            }
            if let Some(referrer) = m.referrer_url.as_deref() {
                record.referrer_url = Some(redact_url_query(referrer));
            }
        }
        self.put(path, record)
    }

    /// Looks up and verifies an origin record by `(volume_serial, file_id)` and checks
    /// that its SHA-256 matches `current_sha256`.
    pub fn get_by_file_id(
        &self,
        volume_serial: u64,
        file_id: [u8; 16],
        current_sha256: &[u8; 32],
    ) -> Result<OriginLookup, OriginStoreError> {
        let vol_i64 = u64_to_i64_bits(volume_serial);
        let row: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT path, ea_blob FROM origins WHERE volume_serial = ?1 AND file_id = ?2",
                params![vol_i64, file_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((path, blob)) = row else {
            return Ok(OriginLookup::Absent);
        };
        Ok(self.verify_blob(
            &path,
            Some(volume_serial),
            Some(file_id),
            &blob,
            current_sha256,
        ))
    }

    /// Looks up and verifies an origin record by path (used for `index_only` fallback
    /// on FAT/exFAT/network volumes or when the kernel driver is absent).
    pub fn get_by_path(
        &self,
        path: &str,
        current_sha256: &[u8; 32],
    ) -> Result<OriginLookup, OriginStoreError> {
        let key = canonical_path_key(path);
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT volume_serial, file_id, ea_blob FROM origins WHERE path_key = ?1 ORDER BY tagged_at DESC LIMIT 1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((vol_i64, fid_vec, blob)) = row else {
            return Ok(OriginLookup::Absent);
        };
        let fid: Option<[u8; 16]> = fid_vec.try_into().ok();
        Ok(self.verify_blob(
            path,
            Some(i64_to_u64_bits(vol_i64)),
            fid,
            &blob,
            current_sha256,
        ))
    }

    /// Authenticates raw `PALISADE.ORIGIN` EA bytes read directly from NTFS and
    /// verifies content freshness against `current_sha256`.
    #[must_use]
    pub fn verify_ea_bytes(
        &self,
        path: &str,
        ea_bytes: &[u8],
        current_sha256: &[u8; 32],
    ) -> OriginLookup {
        self.verify_blob(path, None, None, ea_bytes, current_sha256)
    }

    /// Detects Mark-of-the-Web removal or zone downgrade after tagging (#115).
    ///
    /// If the stored record captured an external MOTW zone (e.g. Internet = 3 or
    /// Untrusted = 4) and `current_motw` is now absent or downgraded to a less strict
    /// zone, emits [`MotwRemovedEvent`] while leaving the Palisade origin record intact.
    pub fn check_motw_strip(
        &self,
        volume_serial: u64,
        file_id: [u8; 16],
        path: &str,
        current_motw: Option<&Motw>,
    ) -> Result<Option<MotwRemovedEvent>, OriginStoreError> {
        struct MotwRow {
            present: i64,
            zone_id: Option<i64>,
            host_url: Option<String>,
            referrer: Option<String>,
        }
        let vol_i64 = u64_to_i64_bits(volume_serial);
        let row: Option<MotwRow> = self
            .conn
            .query_row(
                "SELECT motw_present, motw_zone_id, motw_host_url, motw_referrer
                 FROM origins WHERE volume_serial = ?1 AND file_id = ?2",
                params![vol_i64, file_id.as_slice()],
                |r| {
                    Ok(MotwRow {
                        present: r.get(0)?,
                        zone_id: r.get(1)?,
                        host_url: r.get(2)?,
                        referrer: r.get(3)?,
                    })
                },
            )
            .optional()?;

        let Some(MotwRow {
            present: motw_present,
            zone_id: Some(orig_zone_i64),
            host_url: orig_host,
            referrer: orig_ref,
        }) = row
        else {
            return Ok(None);
        };
        if motw_present == 0 {
            return Ok(None);
        }
        let Ok(orig_zone_u32) = u32::try_from(orig_zone_i64) else {
            return Ok(None);
        };
        let orig_zone = Zone::from_id(orig_zone_u32);
        if !orig_zone.is_external() {
            return Ok(None);
        }

        let current_strictness = current_motw
            .and_then(|m| m.strictest_zone.or(m.zone))
            .map(Zone::strictness);
        let stripped_or_downgraded = match current_strictness {
            None => true,
            Some(cur) => cur < orig_zone.strictness(),
        };

        if stripped_or_downgraded {
            Ok(Some(MotwRemovedEvent {
                path: path.to_owned(),
                volume_serial,
                file_id,
                original_zone_id: orig_zone_u32,
                original_host_url: orig_host,
                original_referrer_url: orig_ref,
            }))
        } else {
            Ok(None)
        }
    }

    /// Updates the stored path when a file is renamed or moved on the same volume (#115).
    pub fn on_rename(
        &mut self,
        volume_serial: u64,
        file_id: [u8; 16],
        new_path: &str,
    ) -> Result<bool, OriginStoreError> {
        let vol_i64 = u64_to_i64_bits(volume_serial);
        let key = canonical_path_key(new_path);
        let changed = self.conn.execute(
            "UPDATE origins SET path = ?1, path_key = ?2 WHERE volume_serial = ?3 AND file_id = ?4",
            params![new_path, key, vol_i64, file_id.as_slice()],
        )?;
        Ok(changed > 0)
    }

    /// Invalidates (removes) the stored origin when an untrusted writer modifies the file (#115).
    pub fn invalidate_on_untrusted_write(
        &mut self,
        volume_serial: u64,
        file_id: [u8; 16],
    ) -> Result<bool, OriginStoreError> {
        self.delete(volume_serial, file_id)
    }

    /// Invalidates all origin entries attributed to a revoked or removed `source_id` (#114, #118).
    pub fn invalidate_by_source_id(&mut self, source_id: &str) -> Result<usize, OriginStoreError> {
        let removed = self.conn.execute(
            "DELETE FROM origins WHERE source_id = ?1",
            params![source_id],
        )?;
        Ok(removed)
    }

    /// Removes the origin row for a deleted file (#115).
    pub fn delete(
        &mut self,
        volume_serial: u64,
        file_id: [u8; 16],
    ) -> Result<bool, OriginStoreError> {
        let vol_i64 = u64_to_i64_bits(volume_serial);
        let removed = self.conn.execute(
            "DELETE FROM origins WHERE volume_serial = ?1 AND file_id = ?2",
            params![vol_i64, file_id.as_slice()],
        )?;
        Ok(removed > 0)
    }

    /// Returns whether the underlying SQLite connection is using WAL journal mode.
    pub fn journal_mode(&self) -> Result<String, OriginStoreError> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        Ok(mode)
    }

    /// Returns the number of stored origin records.
    pub fn count(&self) -> Result<u64, OriginStoreError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM origins", [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Returns the persistence tier stored for `(volume_serial, file_id)`, if present.
    pub fn persistence_of(
        &self,
        volume_serial: u64,
        file_id: [u8; 16],
    ) -> Result<Option<OriginPersistence>, OriginStoreError> {
        let vol_i64 = u64_to_i64_bits(volume_serial);
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT persistence FROM origins WHERE volume_serial = ?1 AND file_id = ?2",
                params![vol_i64, file_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.as_deref().and_then(OriginPersistence::parse))
    }

    fn verify_blob(
        &self,
        path: &str,
        volume_serial: Option<u64>,
        file_id: Option<[u8; 16]>,
        blob: &[u8],
        current_sha256: &[u8; 32],
    ) -> OriginLookup {
        match decode_and_verify_origin_ea(blob, &self.mac_key) {
            Ok(rec) => {
                if &rec.sha256 != current_sha256 {
                    OriginLookup::Stale {
                        recorded_sha256: rec.sha256,
                        current_sha256: *current_sha256,
                    }
                } else {
                    OriginLookup::Valid(Box::new(rec))
                }
            }
            Err(err) => OriginLookup::Tampered(OriginTamperEvent {
                path: path.to_owned(),
                volume_serial,
                file_id,
                reason: err.to_string(),
            }),
        }
    }
}

fn configure_connection(conn: &Connection, enable_wal: bool) -> Result<(), OriginStoreError> {
    if enable_wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(())
}

fn canonical_path_key(path: &str) -> String {
    path.trim().replace('/', "\\").to_ascii_lowercase()
}

const fn u64_to_i64_bits(v: u64) -> i64 {
    i64::from_ne_bytes(v.to_ne_bytes())
}

const fn i64_to_u64_bits(v: i64) -> u64 {
    u64::from_ne_bytes(v.to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_fileid::fsctx::motw::parse_zone_identifier;
    use palisade_fileid::fsctx::origin_ea::{ORIGIN_RECORD_SCHEMA_VERSION, OriginSourceKind};

    fn test_key() -> OriginMacKey {
        OriginMacKey::new(&[0x55u8; 32]).unwrap()
    }

    fn make_record(sha256: [u8; 32], source_id: &str) -> OriginRecord {
        OriginRecord {
            version: ORIGIN_RECORD_SCHEMA_VERSION,
            file_id: [0x22; 16],
            volume_serial: 0x1122_3344_5566_7788,
            sha256,
            size: 4096,
            tagged_at_unix_secs: 1_760_000_000,
            source_kind: OriginSourceKind::TrustedInstaller,
            source_id: source_id.to_owned(),
            session_id: Some("sess-1".to_owned()),
            writer: None,
            writer_parent: None,
            user_sid: Some("S-1-5-18".to_owned()),
            url: None,
            referrer_url: None,
            zone_id: None,
            host_url_source: None,
            policy_version: 3,
            persistence: OriginPersistence::Ea,
            truncated: false,
        }
    }

    #[test]
    fn put_get_rename_stale_and_tamper_detection() {
        let mut store = OriginStore::open_in_memory(test_key()).unwrap();
        let sha = [0xAB; 32];
        let rec = make_record(sha, "inst-a");

        let ea = store.put(r"C:\Program Files\App\app.exe", &rec).unwrap();
        assert_eq!(store.count().unwrap(), 1);

        // Valid lookup by file ID and by path
        let got = store
            .get_by_file_id(rec.volume_serial, rec.file_id, &sha)
            .unwrap();
        assert_eq!(got.into_valid(), Some(rec.clone()));
        assert!(
            store
                .get_by_path(r"c:\program files\app\app.exe", &sha)
                .unwrap()
                .into_valid()
                .is_some()
        );

        // Rename preserves origin
        assert!(
            store
                .on_rename(
                    rec.volume_serial,
                    rec.file_id,
                    r"C:\Program Files\App\app2.exe"
                )
                .unwrap()
        );
        assert!(
            store
                .get_by_path(r"C:\Program Files\App\app2.exe", &sha)
                .unwrap()
                .into_valid()
                .is_some()
        );

        // Single-byte content modification -> Stale (treated as absent)
        let lookup = store
            .get_by_file_id(rec.volume_serial, rec.file_id, &[0xCD; 32])
            .unwrap();
        assert!(matches!(lookup, OriginLookup::Stale { .. }));
        assert!(lookup.into_valid().is_none());

        // Tampered EA bytes -> Tampered event (treated as absent)
        let mut bad_ea = ea;
        let last = bad_ea.len() - 1;
        bad_ea[last] ^= 0xFF;
        let tampered = store.verify_ea_bytes(r"C:\Program Files\App\app2.exe", &bad_ea, &sha);
        assert!(matches!(
            tampered,
            OriginLookup::Tampered(OriginTamperEvent { .. })
        ));

        // Direct SQLite blob tampering also detected on read
        store
            .conn
            .execute(
                "UPDATE origins SET ea_blob = ?1 WHERE volume_serial = ?2 AND file_id = ?3",
                params![
                    bad_ea,
                    u64_to_i64_bits(rec.volume_serial),
                    rec.file_id.as_slice()
                ],
            )
            .unwrap();
        let db_tampered = store
            .get_by_file_id(rec.volume_serial, rec.file_id, &sha)
            .unwrap();
        assert!(matches!(db_tampered, OriginLookup::Tampered(_)));
    }

    #[test]
    fn motw_capture_and_strip_detection_preserves_origin() {
        let mut store = OriginStore::open_in_memory(test_key()).unwrap();
        let sha = [0x33; 32];
        let mut rec = make_record(sha, "url-downloads");
        rec.source_kind = OriginSourceKind::UrlDownload;
        let motw = parse_zone_identifier(
            b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://portal.example.internal/dl?secret=1\r\nHostUrl=https://files.example.internal/setup.exe?tok=abc\r\n",
        );

        store
            .put_with_motw(r"C:\Users\alice\Downloads\setup.exe", &mut rec, Some(&motw))
            .unwrap();

        // While MOTW is still present at Zone 3, no removal event
        assert_eq!(
            store
                .check_motw_strip(
                    rec.volume_serial,
                    rec.file_id,
                    r"C:\Users\alice\Downloads\setup.exe",
                    Some(&motw)
                )
                .unwrap(),
            None
        );

        // User strips Zone.Identifier ADS -> MotwRemovedEvent raised, origin preserved!
        let evt = store
            .check_motw_strip(
                rec.volume_serial,
                rec.file_id,
                r"C:\Users\alice\Downloads\setup.exe",
                None,
            )
            .unwrap()
            .expect("expected MotwRemovedEvent when MOTW stripped");
        assert_eq!(evt.original_zone_id, 3);
        assert_eq!(
            evt.original_host_url.as_deref(),
            Some("https://files.example.internal/setup.exe")
        );
        assert_eq!(
            evt.original_referrer_url.as_deref(),
            Some("https://portal.example.internal/dl")
        );

        // Palisade origin record survives MOTW stripping
        let survived = store
            .get_by_file_id(rec.volume_serial, rec.file_id, &sha)
            .unwrap()
            .into_valid()
            .expect("origin must survive MOTW strip");
        assert_eq!(survived.zone_id, Some(3));
        assert_eq!(
            survived.url.as_deref(),
            Some("https://files.example.internal/setup.exe")
        );
    }

    #[test]
    fn on_disk_store_enables_wal_mode() {
        let dir =
            std::env::temp_dir().join(format!("palisade-origin-wal-test-{}", std::process::id()));
        let db_path = dir.join("origin.db");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let store = OriginStore::open(&db_path, test_key()).unwrap();
            assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
