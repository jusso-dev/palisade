//! File repository sync (#64): file identities uploaded once per content
//! hash, and file contents retrieved on demand.
//!
//! # Identities
//!
//! ```text
//! agent                                              server
//!   | POST /v1/repo/have  HaveIdentities { lib_version, hashes ≤ 1,000 }
//!   |   <------ HaveReply { lacking }   the hashes it has not got, or has
//!   |                                   only from an older fileid library
//!   | POST /v1/repo/identities  UploadIdentities { identities ≤ 100 }
//!   |   <------ UploadReply { stored, already_known, rejected }
//! ```
//!
//! The repository is keyed by content. Each [`IdentityUpload`] carries the
//! content-derived part of a `fileid.v1` record ([`IdentityContent`]) and,
//! apart from it, what this device saw ([`Observation`]): the path, the
//! owner and whether the location is user-writable. The content refuses
//! the per-device groups ([`PER_DEVICE_KEYS`]), so a path never lands in
//! the shared record, and must name the SHA-256 it is uploaded under.
//!
//! # File retrieval
//!
//! The server asks with a [`Command::UploadFile`] in the check-in reply.
//! The agent decides locally whether policy allows it, finds the file,
//! checks its SHA-256, and sends it in [`FileChunk`]s of at most
//! [`CHUNK_LEN`] bytes to `POST /v1/repo/file`. The reply's
//! [`ChunkReply::next_offset`] is what the server holds, so an upload cut
//! off mid-way resumes there: an empty chunk at offset 0 asks for it. When
//! the last byte arrives the server hashes the whole file itself and keeps
//! it only if the digest matches ([`UploadState::Verified`]). A file the
//! agent will not or cannot send is answered with a [`FileRefused`] on
//! `POST /v1/repo/file/refused`, with a [`RefusalReason`]. Contents travel
//! inside TLS only; nothing here encrypts them again.
//!
//! The server accepts chunks only for a request it made to that device,
//! and never more than the request's `max_size`.
//!
//! Commands are trusted because they arrive over the mutually
//! authenticated channel. End-to-end signed commands are #62's; until
//! then the agent's own policy is the gate ([`FileRequest`] asks, the
//! agent decides).

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::Base64;
use crate::events::{BoundedVec, Sha256Hex, Text, Timestamp, Uuid7};

/// Known-hash negotiation (POST, mTLS).
pub const PATH_REPO_HAVE: &str = "/v1/repo/have";
/// Identity upload (POST, mTLS).
pub const PATH_REPO_IDENTITIES: &str = "/v1/repo/identities";
/// File content upload, one chunk per request (POST, mTLS).
pub const PATH_REPO_FILE: &str = "/v1/repo/file";
/// A refused file request (POST, mTLS).
pub const PATH_REPO_FILE_REFUSED: &str = "/v1/repo/file/refused";
/// An unavailable requested identity (POST, mTLS).
pub const PATH_REPO_IDENTITY_UNAVAILABLE: &str = "/v1/repo/identities/unavailable";

/// Most hashes in one [`HaveIdentities`].
pub const MAX_HAVE: usize = 1_000;
/// Most identities in one [`UploadIdentities`].
pub const MAX_UPLOAD: usize = 100;
/// The largest [`IdentityContent`], as JSON, in bytes.
pub const MAX_IDENTITY_BYTES: usize = 256 * 1024;
/// The largest identity request or reply body, in bytes.
pub const MAX_REPO_BODY: usize = 4 * 1024 * 1024;
/// The most file bytes in one [`FileChunk`]. Smaller than the issue's
/// 4 MB so one chunk crosses a slow link within the agent's per-request
/// timeout; resumption makes the size otherwise unimportant.
pub const CHUNK_LEN: usize = 1024 * 1024;
/// The largest chunk request body, in bytes: the base64 of a full chunk
/// and the fields around it.
pub const MAX_CHUNK_BODY: usize = CHUNK_LEN.div_ceil(3) * 4 + 4096;
/// The largest reply to a chunk or a refusal, in bytes.
pub const MAX_CHUNK_REPLY: usize = 4096;
/// The default file size limit of a request, in bytes (32 MiB).
pub const DEFAULT_MAX_FILE: u64 = 32 * 1024 * 1024;
/// The largest file size limit a request may set, in bytes (512 MiB).
pub const MAX_FILE: u64 = 512 * 1024 * 1024;
/// Most commands in one check-in reply.
pub const MAX_COMMANDS: usize = 16;
/// The longest path, in characters (the Windows extended-length limit).
pub const MAX_PATH: usize = 32_767;

/// The top-level members of a `fileid.v1` record that describe one device's
/// copy rather than the content: they go in the [`Observation`] or nowhere,
/// never in the shared [`IdentityContent`].
pub const PER_DEVICE_KEYS: &[&str] = &["path", "name_hint", "name", "timestamps", "fs"];

/// The SHA-256 of file contents, as the repository keys them. The server
/// hashes every uploaded file with this before keeping it.
#[must_use]
pub fn content_sha256(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(crate::pki::crypto::sha256(bytes))
}

/// A `palisade-fileid` library version, `major.minor.patch`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LibVersion(Text<64>);

impl LibVersion {
    /// Wraps a version.
    ///
    /// # Errors
    ///
    /// [`super::WireError::Malformed`] unless it is three dot-separated
    /// decimal numbers, optionally followed by `-` and a pre-release label.
    pub fn new(version: &str) -> Result<Self, super::WireError> {
        if Self::numbers(version).is_none() {
            return Err(super::WireError::Malformed);
        }
        Text::new(version)
            .map(Self)
            .map_err(|_| super::WireError::Malformed)
    }

    fn numbers(version: &str) -> Option<[u64; 3]> {
        let core = version.split_once('-').map_or(version, |(c, _)| c);
        let mut parts = core.split('.');
        let mut out = [0u64; 3];
        for slot in &mut out {
            let p = parts.next()?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = p.parse().ok()?;
        }
        parts.next().is_none().then_some(out)
    }

    /// The version text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Compares by the three numbers only; pre-release labels are ignored.
    #[must_use]
    pub fn cmp_numbers(&self, other: &Self) -> Ordering {
        // Both parsed at construction, so the fallbacks are unreachable.
        let a = Self::numbers(self.as_str()).unwrap_or_default();
        let b = Self::numbers(other.as_str()).unwrap_or_default();
        a.cmp(&b)
    }
}

impl Serialize for LibVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LibVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Self::new(&text).map_err(|_| D::Error::custom("a major.minor.patch version expected"))
    }
}

/// `POST /v1/repo/have`: which of these does the server lack?
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaveIdentities {
    /// The library version the agent would upload with.
    pub lib_version: LibVersion,
    /// The content hashes.
    pub hashes: BoundedVec<Sha256Hex, MAX_HAVE>,
}

/// The reply to [`HaveIdentities`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaveReply {
    /// The hashes the server has no identity for, or has only from an older
    /// library version. Always a subset of the request.
    pub lacking: BoundedVec<Sha256Hex, MAX_HAVE>,
}

/// Why an identity is being uploaded (#64 triggers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// The server asked for it ([`Command::RequestIdentity`]).
    ServerRequest,
    /// The first execution of this content on the device.
    FirstExecution,
    /// An OS code-integrity decision about a file still present.
    OsDecision,
    /// The inventory found it (batched, lowest priority).
    Inventory,
}

/// The content-derived part of a `fileid.v1` record, as JSON: an object
/// whose `schema` is `fileid.v1`, without any of [`PER_DEVICE_KEYS`], at
/// most [`MAX_IDENTITY_BYTES`] long. Other members are kept as they are:
/// `fileid.v1` only ever adds fields, and consumers ignore unknown ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityContent(serde_json::Map<String, serde_json::Value>);

impl IdentityContent {
    /// The content part of a full record's JSON: the per-device members
    /// are removed.
    ///
    /// # Errors
    ///
    /// [`super::WireError::Malformed`] if it is not a `fileid.v1` object,
    /// [`super::WireError::TooLarge`] if what is left is too long.
    pub fn from_record(record: serde_json::Value) -> Result<Self, super::WireError> {
        let serde_json::Value::Object(mut map) = record else {
            return Err(super::WireError::Malformed);
        };
        for key in PER_DEVICE_KEYS {
            map.remove(*key);
        }
        Self::check(map)
    }

    fn check(map: serde_json::Map<String, serde_json::Value>) -> Result<Self, super::WireError> {
        if map.get("schema").and_then(serde_json::Value::as_str) != Some("fileid.v1") {
            return Err(super::WireError::Malformed);
        }
        if PER_DEVICE_KEYS.iter().any(|k| map.contains_key(*k)) {
            return Err(super::WireError::Malformed);
        }
        let len = serde_json::to_vec(&map)
            .map_err(|_| super::WireError::Encode)?
            .len();
        if len > MAX_IDENTITY_BYTES {
            return Err(super::WireError::TooLarge);
        }
        Ok(Self(map))
    }

    /// The SHA-256 the record says the content has: `content_sha256`, or
    /// else the computed flat hash. `None` if it names neither.
    #[must_use]
    pub fn sha256(&self) -> Option<Sha256Hex> {
        let direct = self.0.get("content_sha256").and_then(|v| v.as_str());
        let hashed = self
            .0
            .get("hashes")
            .filter(|h| h.get("status").and_then(|s| s.as_str()) == Some("computed"))
            .and_then(|h| h.get("value"))
            .and_then(|v| v.get("sha256"))
            .and_then(|v| v.as_str());
        direct.or(hashed).and_then(|s| s.parse().ok())
    }

    /// The `library_version` member, if it is a valid version.
    #[must_use]
    pub fn lib_version(&self) -> Option<LibVersion> {
        self.0
            .get("library_version")
            .and_then(|v| v.as_str())
            .and_then(|v| LibVersion::new(v).ok())
    }

    /// The JSON object.
    #[must_use]
    pub fn as_map(&self) -> &serde_json::Map<String, serde_json::Value> {
        &self.0
    }
}

impl Serialize for IdentityContent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for IdentityContent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let map = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        Self::check(map).map_err(|_| {
            D::Error::custom(
                "a fileid.v1 object without per-device members, within the size limit, expected",
            )
        })
    }
}

/// What one device saw of the content: kept per device, never in the
/// shared record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// The path on the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Text<MAX_PATH>>,
    /// The owner's SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_sid: Option<Text<184>>,
    /// Whether a non-administrator can write the file or a folder above it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_writable: Option<bool>,
    /// When the device first saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<Timestamp>,
}

/// One identity to store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityUpload {
    /// The content hash it is stored under. Must match what the content
    /// names ([`IdentityContent::sha256`]).
    pub sha256: Sha256Hex,
    /// Why it is uploaded.
    pub trigger: Trigger,
    /// The content-derived record.
    pub content: IdentityContent,
    /// What this device saw.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<Observation>,
    /// Recomputed because the server asked ([`Command::RequestIdentity`]
    /// with `recompute`): it replaces a stored record from the same library
    /// version, never one from a newer library. The server honours it only
    /// for a recomputation it asked this device for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refresh: bool,
}

/// `POST /v1/repo/identities`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadIdentities {
    /// The identities.
    pub identities: BoundedVec<IdentityUpload, MAX_UPLOAD>,
}

/// Why the server did not store an uploaded identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityRejection {
    /// The content names another hash, or none.
    HashMismatch,
    /// The content has no valid `library_version`.
    Malformed,
}

/// One identity the server did not store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectedIdentity {
    /// Its hash.
    pub sha256: Sha256Hex,
    /// Why.
    pub reason: IdentityRejection,
}

/// The reply to [`UploadIdentities`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadReply {
    /// Identities newly stored or replacing an older library's.
    pub stored: u32,
    /// Identities the server already held at that version or newer.
    pub already_known: u32,
    /// Identities refused, with the reason. Sending them again will not
    /// help.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub rejected: BoundedVec<RejectedIdentity, MAX_UPLOAD>,
}

/// A request for one file's contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRequest {
    /// The request's ID, which every chunk and refusal names.
    pub id: Uuid7,
    /// The content wanted.
    pub sha256: Sha256Hex,
    /// Where the server last saw it on this device, a hint only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_hint: Option<Text<MAX_PATH>>,
    /// Why, for the audit records.
    pub reason: Text<256>,
    /// The largest file to send, in bytes, at most [`MAX_FILE`].
    pub max_size: u64,
    /// The administrator who asked, for the audit records.
    pub requested_by: Text<256>,
}

impl FileRequest {
    /// [`Self::max_size`] within [`MAX_FILE`].
    #[must_use]
    pub fn size_limit(&self) -> u64 {
        self.max_size.min(MAX_FILE)
    }
}

/// Default ETL capture duration in seconds for [`DiagnosticsRequest`].
pub const DEFAULT_DIAG_ETL_DURATION_S: u32 = 60;
/// Maximum ETL capture duration in seconds for [`DiagnosticsRequest`] (10 minutes, #67).
pub const MAX_DIAG_ETL_DURATION_S: u32 = 600;
/// Maximum support bundle upload size in bytes (200 MB decimal, #67).
pub const MAX_DIAG_BUNDLE_BYTES: u64 = 200_000_000;

const fn default_true() -> bool {
    true
}

const fn default_diag_etl_duration_s() -> u32 {
    DEFAULT_DIAG_ETL_DURATION_S
}

/// A server request to collect a redacted (and optionally encrypted) support
/// bundle and upload it through the `#64` chunked upload seam (#67).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticsRequest {
    /// The request's ID, which every uploaded chunk and refusal names.
    pub id: Uuid7,
    /// Include policy rule bodies in addition to policy version metadata.
    #[serde(default)]
    pub include_policy: bool,
    /// Pseudonymise user names and command lines (defaults to `true`).
    #[serde(default = "default_true")]
    pub redact_pii: bool,
    /// Include an ETL trace capture of the agent's own provider.
    #[serde(default)]
    pub include_etl: bool,
    /// ETL capture duration in seconds (default 60, capped at 600).
    #[serde(default = "default_diag_etl_duration_s")]
    pub etl_duration_s: u32,
    /// Tenant's 32-byte X25519 support public key to encrypt the bundle to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_public_key: Option<Base64<32>>,
    /// Maximum bundle size in bytes, capped at [`MAX_DIAG_BUNDLE_BYTES`].
    pub max_size: u64,
    /// Why diagnostics were requested, for audit records.
    pub reason: Text<256>,
    /// The administrator who asked, for audit records.
    pub requested_by: Text<256>,
}

impl DiagnosticsRequest {
    /// [`Self::max_size`] clamped to [`MAX_DIAG_BUNDLE_BYTES`].
    #[must_use]
    pub fn size_limit(&self) -> u64 {
        self.max_size.min(MAX_DIAG_BUNDLE_BYTES)
    }

    /// [`Self::etl_duration_s`] clamped to `1..=MAX_DIAG_ETL_DURATION_S`.
    #[must_use]
    pub fn etl_duration_secs(&self) -> u32 {
        self.etl_duration_s.clamp(1, MAX_DIAG_ETL_DURATION_S)
    }
}

/// Something the server asks the agent to do, delivered with check-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    /// Upload the identity of this content, recomputing it first when
    /// `recompute` is set (a newer library, or changed trust inputs).
    RequestIdentity {
        /// The command's ID.
        id: Uuid7,
        /// The content hash.
        sha256: Sha256Hex,
        /// Compute it again rather than sending a cached record.
        #[serde(default)]
        recompute: bool,
    },
    /// Upload this file's contents, if policy allows.
    UploadFile(FileRequest),
    /// Forget which identities were uploaded, so the next ones negotiate
    /// again (the server's repository was reset).
    ResetUploaded {
        /// The command's ID.
        id: Uuid7,
    },
    /// Pull the complete inventory, or a filtered path-prefix subset, on demand (#60).
    PullInventory {
        /// The command's ID.
        id: Uuid7,
        /// Optional path prefix filter. When `None`, pulls the full inventory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_prefix: Option<Text<MAX_PATH>>,
    },
    /// Collect a redacted support bundle and upload it via chunked upload (#67).
    CollectDiagnostics(DiagnosticsRequest),
}

impl Command {
    /// The command's ID.
    #[must_use]
    pub fn id(&self) -> Uuid7 {
        match self {
            Self::RequestIdentity { id, .. }
            | Self::ResetUploaded { id }
            | Self::PullInventory { id, .. } => *id,
            Self::UploadFile(r) => r.id,
            Self::CollectDiagnostics(r) => r.id,
        }
    }
}

/// `POST /v1/repo/file`: one piece of a requested file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileChunk {
    /// The request this answers.
    pub request_id: Uuid7,
    /// The content's SHA-256, as the agent checked it.
    pub sha256: Sha256Hex,
    /// The file's whole size, in bytes.
    pub total_size: u64,
    /// Where `data` starts.
    pub offset: u64,
    /// The bytes. Empty to ask where to resume.
    pub data: Base64<CHUNK_LEN>,
}

/// Where an upload stands on the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadState {
    /// More bytes are wanted, from `next_offset`.
    Partial,
    /// Every byte arrived and the server's SHA-256 matches.
    Verified,
    /// Every byte arrived but the digest differs: the server discarded the
    /// bytes, and the request is closed.
    HashMismatch,
}

/// The reply to a [`FileChunk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkReply {
    /// How many bytes the server holds: the next chunk starts here.
    pub next_offset: u64,
    /// Where the upload stands.
    pub state: UploadState,
}

/// Why the agent will not send a requested file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// No file on the device has this content.
    NotFound,
    /// The file found has another SHA-256 now.
    HashMismatch,
    /// It is larger than the request's or the policy's limit.
    TooLarge,
    /// It is under a location policy excludes from upload.
    Excluded,
    /// Policy does not allow uploading this kind of file.
    NotAllowed,
    /// Policy requires a user notice and the agent could not deliver it.
    NoticeUnavailable,
    /// The agent's upload rate limit is reached.
    RateLimited,
    /// The file could not be read.
    Unreadable,
}

/// `POST /v1/repo/file/refused`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRefused {
    /// The request.
    pub request_id: Uuid7,
    /// Why.
    pub reason: RefusalReason,
}

/// `POST /v1/repo/identities/unavailable`: the agent gave up computing a
/// requested identity after retrying, so the server may retire any
/// outstanding recomputation authorisation for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityUnavailable {
    /// The content hash the device could not compute an identity for.
    pub sha256: Sha256Hex,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::str::FromStr;

    use serde_json::json;

    use super::*;

    const SHA: &str = "aa00000000000000000000000000000000000000000000000000000000000001";

    fn record() -> serde_json::Value {
        json!({
            "schema": "fileid.v1",
            "library_version": "0.1.0",
            "path": "C:\\Users\\a\\x.exe",
            "name_hint": null,
            "name": {"file_name": "x.exe"},
            "timestamps": {"status": "computed", "value": {}},
            "fs": {"path": {"status": "not_requested"}},
            "content_sha256": SHA,
            "hashes": {"status": "computed", "value": {"sha256": SHA}},
        })
    }

    #[test]
    fn content_drops_per_device_members_and_names_its_hash() {
        let c = IdentityContent::from_record(record()).unwrap();
        for k in PER_DEVICE_KEYS {
            assert!(!c.as_map().contains_key(*k), "{k}");
        }
        assert_eq!(c.sha256().unwrap().to_string(), SHA);
        assert_eq!(c.lib_version().unwrap().as_str(), "0.1.0");

        // Only the computed flat hash.
        let mut r = record();
        r.as_object_mut().unwrap().remove("content_sha256");
        let c = IdentityContent::from_record(r).unwrap();
        assert_eq!(c.sha256().unwrap().to_string(), SHA);
        // Neither, or a hash not computed.
        let mut r = record();
        r.as_object_mut().unwrap().remove("content_sha256");
        r["hashes"] = json!({"status": "not_requested"});
        assert_eq!(IdentityContent::from_record(r).unwrap().sha256(), None);
    }

    #[test]
    fn content_refuses_other_schemas_device_members_and_oversize() {
        assert_eq!(
            IdentityContent::from_record(json!([1])).unwrap_err(),
            crate::comms::WireError::Malformed
        );
        let mut r = record();
        r["schema"] = json!("fileid.v2");
        assert!(IdentityContent::from_record(r).is_err());
        // Over the wire, a per-device member is refused, not dropped.
        let wire = json!({"schema": "fileid.v1", "path": "C:\\a"});
        assert!(serde_json::from_value::<IdentityContent>(wire).is_err());
        let ok = json!({"schema": "fileid.v1", "x": 1});
        let c: IdentityContent = serde_json::from_value(ok.clone()).unwrap();
        assert_eq!(serde_json::to_value(&c).unwrap(), ok);
        let mut big = record();
        big["blob"] = json!("a".repeat(MAX_IDENTITY_BYTES));
        assert_eq!(
            IdentityContent::from_record(big).unwrap_err(),
            crate::comms::WireError::TooLarge
        );
        // A bad library version is not a version.
        let mut r = record();
        r["library_version"] = json!("one");
        assert_eq!(IdentityContent::from_record(r).unwrap().lib_version(), None);
    }

    #[test]
    fn lib_versions_parse_and_compare_by_number() {
        let v = |s: &str| LibVersion::new(s).unwrap();
        assert_eq!(v("0.10.0").cmp_numbers(&v("0.9.9")), Ordering::Greater);
        assert_eq!(v("1.2.3-rc.1").cmp_numbers(&v("1.2.3")), Ordering::Equal);
        assert_eq!(v("1.0.0").cmp_numbers(&v("1.0.1")), Ordering::Less);
        for bad in [
            "", "1", "1.2", "1.2.3.4", "a.b.c", "1..2", "1.2.x", "+1.2.3",
        ] {
            assert!(LibVersion::new(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<LibVersion>(r#""1.2""#).is_err());
        assert_eq!(
            serde_json::from_str::<LibVersion>(r#""1.2.3""#).unwrap(),
            v("1.2.3")
        );
    }

    #[test]
    fn messages_round_trip_strictly() {
        let sha = Sha256Hex::from_str(SHA).unwrap();
        let id = Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap();
        let have = HaveIdentities {
            lib_version: LibVersion::new("0.1.0").unwrap(),
            hashes: BoundedVec::new(vec![sha]).unwrap(),
        };
        let text = serde_json::to_string(&have).unwrap();
        assert_eq!(serde_json::from_str::<HaveIdentities>(&text).unwrap(), have);
        assert!(
            serde_json::from_str::<HaveIdentities>(
                r#"{"lib_version":"0.1.0","hashes":[],"extra":1}"#
            )
            .is_err()
        );
        let too_many = json!({"lib_version": "0.1.0", "hashes": vec![SHA; MAX_HAVE + 1]});
        assert!(serde_json::from_value::<HaveIdentities>(too_many).is_err());

        let upload = UploadIdentities {
            identities: BoundedVec::new(vec![IdentityUpload {
                sha256: sha,
                trigger: Trigger::Inventory,
                content: IdentityContent::from_record(record()).unwrap(),
                observation: Some(Observation {
                    path: Some(Text::new("C:\\x.exe").unwrap()),
                    ..Observation::default()
                }),
                refresh: true,
            }])
            .unwrap(),
        };
        let text = serde_json::to_string(&upload).unwrap();
        assert_eq!(
            serde_json::from_str::<UploadIdentities>(&text).unwrap(),
            upload
        );
        // An ordinary upload leaves the marker out, and reads back without it.
        let mut plain = upload.identities.as_slice()[0].clone();
        plain.refresh = false;
        let text = serde_json::to_string(&plain).unwrap();
        assert!(!text.contains("refresh"));
        assert_eq!(
            serde_json::from_str::<IdentityUpload>(&text).unwrap(),
            plain
        );

        let commands = vec![
            Command::RequestIdentity {
                id,
                sha256: sha,
                recompute: true,
            },
            Command::UploadFile(FileRequest {
                id,
                sha256: sha,
                path_hint: None,
                reason: Text::new("triage").unwrap(),
                max_size: u64::MAX,
                requested_by: Text::new("admin@example").unwrap(),
            }),
            Command::ResetUploaded { id },
            Command::PullInventory {
                id,
                path_prefix: None,
            },
            Command::PullInventory {
                id,
                path_prefix: Some(Text::new(r"C:\Program Files").unwrap()),
            },
        ];
        for c in &commands {
            let text = serde_json::to_string(c).unwrap();
            assert_eq!(&serde_json::from_str::<Command>(&text).unwrap(), c);
            assert_eq!(c.id(), id);
        }
        let Command::UploadFile(r) = &commands[1] else {
            unreachable!()
        };
        assert_eq!(r.size_limit(), MAX_FILE);
        assert!(
            serde_json::from_value::<Command>(
                json!({"type": "reset_uploaded", "id": id.to_string(), "x": 1})
            )
            .is_err()
        );
        assert!(serde_json::from_value::<Command>(json!({"type": "format_disk"})).is_err());

        let chunk = FileChunk {
            request_id: id,
            sha256: sha,
            total_size: 3,
            offset: 0,
            data: Base64::new(vec![1, 2, 3]).unwrap(),
        };
        let text = serde_json::to_string(&chunk).unwrap();
        assert_eq!(serde_json::from_str::<FileChunk>(&text).unwrap(), chunk);
        assert!(Base64::<CHUNK_LEN>::new(vec![0; CHUNK_LEN + 1]).is_err());
        let reply = ChunkReply {
            next_offset: 3,
            state: UploadState::Verified,
        };
        let text = serde_json::to_string(&reply).unwrap();
        assert_eq!(serde_json::from_str::<ChunkReply>(&text).unwrap(), reply);
        let refused = FileRefused {
            request_id: id,
            reason: RefusalReason::NoticeUnavailable,
        };
        let text = serde_json::to_string(&refused).unwrap();
        assert!(text.contains("notice_unavailable"));
        assert_eq!(serde_json::from_str::<FileRefused>(&text).unwrap(), refused);
        let unavailable = IdentityUnavailable { sha256: sha };
        let text = serde_json::to_string(&unavailable).unwrap();
        assert_eq!(
            serde_json::from_str::<IdentityUnavailable>(&text).unwrap(),
            unavailable
        );
        assert!(
            serde_json::from_value::<IdentityUnavailable>(json!({"sha256": SHA, "extra": 1}))
                .is_err()
        );
    }
}
