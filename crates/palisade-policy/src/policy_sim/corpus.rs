//! Streaming event-corpus parsers, synthetic inventory generation, and
//! deduplication (#192).
//!
//! Supported input formats (pure Rust, zero additional dependencies):
//! 1. **Palisade native NDJSON** (`pal events pull` / `/exports`).
//! 2. **OS-native CodeIntegrity Operational XML** (`3076` audit block, `3077`
//!    enforced block, `3089` signer info correlated by `ActivityID`,
//!    `3033`/`3034`, `8028`/`8029` script events).
//! 3. **OS-native legacy rule-collection XML** (`8001`–`8040`
//!    EXE/DLL/MSI/Script/PackagedApp).
//! 4. **Mapped CSV** (`--map`) where unmapped or blank columns are recorded as
//!    [`FactValue::Unknown`] so dependent rules evaluate as `Indeterminate`.
//! 5. **Synthetic inventory corpus** ("would every known file on every host
//!    run?").
//!
//! [`deduplicate_corpus`] collapses identical `(host, file, user, parent)`
//! tuples while summing `execution_count`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::BufRead;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::ProcessAncestor;
use crate::facts::SignerStatus;
use crate::model::{Field, Mode, ObjectType, ScriptKind};
use crate::unknown::VolumeKind;

use super::{
    BuiltEvalInput, EvalInputBuilder, FactValue, infer_object_type_from_path, make_signer_fact,
    parse_event_type, parse_rfc3339_time, parse_signer_status, parse_volume_kind,
};

/// Serializable volume kind for corpus events and synthetic inventory records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusVolume {
    /// Fixed local disk.
    Fixed,
    /// Removable storage (USB, SD card).
    Removable,
    /// Optical disc.
    Optical,
    /// Network share or mapped drive.
    Network,
}

impl From<CorpusVolume> for VolumeKind {
    fn from(v: CorpusVolume) -> Self {
        match v {
            CorpusVolume::Fixed => Self::Fixed,
            CorpusVolume::Removable => Self::Removable,
            CorpusVolume::Optical => Self::Optical,
            CorpusVolume::Network => Self::Network,
        }
    }
}

impl From<VolumeKind> for CorpusVolume {
    fn from(v: VolumeKind) -> Self {
        match v {
            VolumeKind::Fixed => Self::Fixed,
            VolumeKind::Removable => Self::Removable,
            VolumeKind::Optical => Self::Optical,
            VolumeKind::Network => Self::Network,
        }
    }
}

/// Source format of a [`CorpusEvent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusFormat {
    /// Palisade native newline-delimited JSON (`pal events pull` / `/exports`).
    NativeNdjson,
    /// OS-native CodeIntegrity Operational event log XML.
    CodeIntegrityXml,
    /// OS-native legacy rule-collection event log XML (`8001`–`8040`).
    LegacyRuleCollectionXml,
    /// Delimited CSV mapped via [`CsvColumnMap`].
    Csv,
    /// Generated from host + file inventory records.
    SyntheticInventory,
}

/// Error returned while parsing a corpus stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CorpusError {
    /// Underlying I/O failure while reading the stream.
    Io(String),
    /// Malformed JSON, XML, or CSV at a specific 1-based record/line index.
    Parse {
        /// 1-based line or record number.
        line: usize,
        /// Human-readable reason.
        message: String,
    },
    /// Invalid column mapping or configuration.
    InvalidMapping(String),
}

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "corpus I/O error: {msg}"),
            Self::Parse { line, message } => {
                write!(f, "corpus parse error at line {line}: {message}")
            }
            Self::InvalidMapping(msg) => write!(f, "invalid CSV column mapping: {msg}"),
        }
    }
}

impl std::error::Error for CorpusError {}

/// One normalized execution event in a simulation corpus.
///
/// Missing or unrecorded facts are explicitly [`FactValue::Unknown`] so the
/// simulator can distinguish "known unsigned" from "signature telemetry absent"
/// and track [`super::simulate::SimVerdict::Indeterminate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusEvent {
    /// Stable event identifier within the corpus.
    pub event_id: String,
    /// Which parser or generator produced this event.
    pub source_format: CorpusFormat,
    /// Optional RFC 3339 timestamp string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Hostname or computer identifier.
    #[serde(default)]
    pub host: FactValue<String>,
    /// Optional computer group name for per-group impact breakdown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Account name (`DOMAIN\user` or UPN).
    #[serde(default)]
    pub user: FactValue<String>,
    /// Security identifier (`S-1-...`).
    #[serde(default)]
    pub user_sid: FactValue<String>,
    /// Parent process image path.
    #[serde(default)]
    pub parent_path: FactValue<String>,
    /// Parent process SHA-256 digest.
    #[serde(default)]
    pub parent_sha256: FactValue<String>,
    /// Classified object type.
    pub object_type: ObjectType,
    /// Normalized or raw file path.
    #[serde(default)]
    pub file_path: FactValue<String>,
    /// Whole-file SHA-256 hex digest.
    #[serde(default)]
    pub file_sha256: FactValue<String>,
    /// Whole-file SHA-1 hex digest.
    #[serde(default)]
    pub file_sha1: FactValue<String>,
    /// Authenticode SHA-256 image digest.
    #[serde(default)]
    pub authenticode_sha256: FactValue<String>,
    /// Leaf certificate publisher common name.
    #[serde(default)]
    pub publisher: FactValue<String>,
    /// Leaf certificate issuer common name.
    #[serde(default)]
    pub issuer: FactValue<String>,
    /// Leaf certificate TBS hash.
    #[serde(default)]
    pub leaf_tbs_hash: FactValue<String>,
    /// Signature verification status; [`FactValue::Unknown`] when signatures
    /// were not inspected, or [`Self::unsigned`] = `true` when known unsigned.
    #[serde(default)]
    pub signer_status: FactValue<SignerStatus>,
    /// Explicitly known to be unsigned (distinct from unknown signature state).
    #[serde(default)]
    pub unsigned: bool,
    /// Version-resource product name.
    #[serde(default)]
    pub product_name: FactValue<String>,
    /// Version-resource original file name.
    #[serde(default)]
    pub original_filename: FactValue<String>,
    /// Version-resource file version.
    #[serde(default)]
    pub file_version: FactValue<String>,
    /// Process command line.
    #[serde(default)]
    pub command_line: FactValue<String>,
    /// Whether non-administrators can write the file or parent directories.
    #[serde(default)]
    pub user_writable: FactValue<bool>,
    /// Volume kind (`fixed`, `removable`, `optical`, `network`).
    #[serde(default)]
    pub volume: FactValue<CorpusVolume>,
    /// Original recorded outcome from the telemetry source, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_outcome: Option<String>,
    /// Execution count represented by this event (incremented by deduplication).
    #[serde(default = "default_one")]
    pub execution_count: u64,
    /// Canonical field names explicitly missing/unknown in the source record.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub missing_fields: BTreeSet<String>,
}

const fn default_one() -> u64 {
    1
}

impl CorpusEvent {
    /// Creates an empty event with all optional facts marked [`FactValue::Unknown`].
    #[must_use]
    pub fn empty(
        event_id: impl Into<String>,
        source_format: CorpusFormat,
        object_type: ObjectType,
    ) -> Self {
        Self {
            event_id: event_id.into(),
            source_format,
            timestamp: None,
            host: FactValue::Unknown,
            group: None,
            user: FactValue::Unknown,
            user_sid: FactValue::Unknown,
            parent_path: FactValue::Unknown,
            parent_sha256: FactValue::Unknown,
            object_type,
            file_path: FactValue::Unknown,
            file_sha256: FactValue::Unknown,
            file_sha1: FactValue::Unknown,
            authenticode_sha256: FactValue::Unknown,
            publisher: FactValue::Unknown,
            issuer: FactValue::Unknown,
            leaf_tbs_hash: FactValue::Unknown,
            signer_status: FactValue::Unknown,
            unsigned: false,
            product_name: FactValue::Unknown,
            original_filename: FactValue::Unknown,
            file_version: FactValue::Unknown,
            command_line: FactValue::Unknown,
            user_writable: FactValue::Unknown,
            volume: FactValue::Unknown,
            recorded_outcome: None,
            execution_count: 1,
            missing_fields: BTreeSet::new(),
        }
    }

    /// Returns a concise identifier for the file (`sha256`, `path`, or `event_id`).
    #[must_use]
    pub fn file_identity_key(&self) -> String {
        if let Some(h) = self.file_sha256.as_str() {
            return h.to_ascii_lowercase();
        }
        if let Some(p) = self.file_path.as_str() {
            return p.to_ascii_lowercase();
        }
        self.event_id.clone()
    }

    /// Returns `true` if this event represents an unsigned or untrusted-signature
    /// object (used for `--fail-on-newly-allowed-unsigned`).
    #[must_use]
    pub const fn is_unsigned_or_untrusted(&self) -> bool {
        if self.unsigned {
            return true;
        }
        match self.signer_status {
            FactValue::Known(status) => !status.is_trusted(),
            FactValue::Unknown => true,
        }
    }

    /// Converts this corpus event into a [`BuiltEvalInput`] for policy evaluation.
    #[must_use]
    pub fn to_eval_input(&self, mode: Mode) -> BuiltEvalInput {
        let mut b = EvalInputBuilder {
            object_type: Some(self.object_type),
            path: self.file_path.as_str().map(str::to_owned),
            user_writable: self.user_writable.as_known().copied(),
            volume: self.volume.as_known().copied().map(VolumeKind::from),
            mode,
            ..EvalInputBuilder::default()
        };

        if let Some(h) = self.file_sha256.as_str() {
            b.hashes.insert(Field::HashSha256, h.to_ascii_lowercase());
        }
        if let Some(h) = self.file_sha1.as_str() {
            b.hashes.insert(Field::HashSha1, h.to_ascii_lowercase());
        }
        if let Some(h) = self.authenticode_sha256.as_str() {
            b.hashes
                .insert(Field::HashAuthenticodeSha256, h.to_ascii_lowercase());
        }
        if let Some(p) = self.product_name.as_str() {
            b.meta.insert(Field::MetaProductName, p.to_owned());
        }
        if let Some(o) = self.original_filename.as_str() {
            b.meta.insert(Field::MetaOriginalFilename, o.to_owned());
        }
        if let Some(v) = self.file_version.as_str() {
            b.meta.insert(Field::MetaFileVersion, v.to_owned());
        }

        if self.unsigned {
            b.signers = Some(Vec::new());
        } else if let FactValue::Known(status) = self.signer_status {
            b.signers = Some(vec![make_signer_fact(
                status,
                status == SignerStatus::CatalogSigned,
                self.publisher.as_str().map(str::to_owned),
                self.issuer.as_str().map(str::to_owned),
                None,
                self.leaf_tbs_hash.as_str().map(str::to_owned),
            )]);
        } else if self.publisher.as_str().is_some()
            || self.issuer.as_str().is_some()
            || self.leaf_tbs_hash.as_str().is_some()
        {
            b.signers = Some(vec![make_signer_fact(
                SignerStatus::Valid,
                false,
                self.publisher.as_str().map(str::to_owned),
                self.issuer.as_str().map(str::to_owned),
                None,
                self.leaf_tbs_hash.as_str().map(str::to_owned),
            )]);
        }

        b.command_line = self.command_line.as_str().map(str::to_owned);
        if self.parent_path.as_str().is_some() || self.parent_sha256.as_str().is_some() {
            let parent_path = self.parent_path.as_str().map(str::to_owned);
            let parent_file_name = parent_path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            b.parent = ProcessAncestor {
                path: parent_path,
                file_name: parent_file_name,
                sha256: self.parent_sha256.as_str().map(str::to_ascii_lowercase),
                publisher: None,
            };
        }
        b.user.account_name = self.user.as_str().map(str::to_owned);
        b.user.sid = self.user_sid.as_str().map(str::to_owned);
        b.device.hostname = self.host.as_str().map(str::to_owned);
        if let Some(group) = &self.group {
            b.device.groups = Some(vec![group.clone()]);
        }
        if let Some(ts) = &self.timestamp
            && let Ok((secs, tc)) = parse_rfc3339_time(ts)
        {
            b.unix_secs = Some(secs);
            b.time = tc;
        }
        b.build()
    }
}

/// Statistics returned by [`deduplicate_corpus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeduplicationSummary {
    /// Number of input events before deduplication.
    pub original_events: usize,
    /// Number of unique `(host, file, user, parent)` tuples retained.
    pub unique_tuples: usize,
    /// Number of duplicate events collapsed.
    pub collapsed_count: usize,
    /// Sum of `execution_count` across all retained tuples.
    pub total_executions: u64,
}

/// Collapses identical `(host, file, user, parent)` tuples while preserving
/// cumulative `execution_count`.
///
/// Order is deterministic: first-seen order of unique tuples is preserved.
#[must_use]
pub fn deduplicate_corpus(events: Vec<CorpusEvent>) -> (Vec<CorpusEvent>, DeduplicationSummary) {
    let original_events = events.len();
    let mut index_by_key: BTreeMap<(String, String, String, String), usize> = BTreeMap::new();
    let mut out: Vec<CorpusEvent> = Vec::new();

    for ev in events {
        let key = (
            ev.host.as_str().unwrap_or("").to_ascii_lowercase(),
            ev.file_identity_key(),
            ev.user
                .as_str()
                .or_else(|| ev.user_sid.as_str())
                .unwrap_or("")
                .to_ascii_lowercase(),
            ev.parent_path
                .as_str()
                .or_else(|| ev.parent_sha256.as_str())
                .unwrap_or("")
                .to_ascii_lowercase(),
        );
        if let Some(&idx) = index_by_key.get(&key) {
            out[idx].execution_count = out[idx].execution_count.saturating_add(ev.execution_count);
        } else {
            index_by_key.insert(key, out.len());
            out.push(ev);
        }
    }

    let unique_tuples = out.len();
    let total_executions = out.iter().map(|e| e.execution_count).sum();
    let summary = DeduplicationSummary {
        original_events,
        unique_tuples,
        collapsed_count: original_events.saturating_sub(unique_tuples),
        total_executions,
    };
    (out, summary)
}

// ---------------------------------------------------------------------------
// 1. Palisade native NDJSON parser (`pal events pull` / `/exports`)
// ---------------------------------------------------------------------------

/// Streams Palisade native NDJSON events from `reader`.
///
/// Supports both flat exported fields (`host`, `file_path`, `sha256`,
/// `publisher`, `user`, `parent_path`, `group`) and nested objects (`file`,
/// `device`, `user`, `process`).
///
/// # Errors
///
/// Returns [`CorpusError`] on I/O failure or malformed JSON line.
pub fn parse_native_ndjson<R: BufRead>(mut reader: R) -> Result<Vec<CorpusEvent>, CorpusError> {
    let mut events = Vec::new();
    let mut line = String::new();
    let mut line_no = 0usize;

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| CorpusError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| CorpusError::Parse {
            line: line_no,
            message: e.to_string(),
        })?;
        let obj = val.as_object().ok_or_else(|| CorpusError::Parse {
            line: line_no,
            message: "expected JSON object per NDJSON line".to_owned(),
        })?;
        events.push(ndjson_object_to_event(obj, line_no)?);
    }

    Ok(events)
}

/// Converts a single Palisade native JSON event object into a [`CorpusEvent`].
///
/// # Errors
///
/// Returns [`CorpusError::Parse`] if an explicit `event_type`, `signer_status`,
/// or `volume` field is invalid.
pub fn ndjson_object_to_event(
    obj: &serde_json::Map<String, Value>,
    line: usize,
) -> Result<CorpusEvent, CorpusError> {
    let file_obj = obj.get("file").and_then(Value::as_object);
    let device_obj = obj.get("device").and_then(Value::as_object);
    let user_obj = obj.get("user").and_then(Value::as_object);
    let proc_obj = obj.get("process").and_then(Value::as_object);

    let str_in = |map: Option<&serde_json::Map<String, Value>>, keys: &[&str]| -> Option<String> {
        let m = map?;
        for k in keys {
            if let Some(s) = m.get(*k).and_then(Value::as_str).map(str::trim)
                && !s.is_empty()
            {
                return Some(s.to_owned());
            }
        }
        None
    };

    let event_id =
        str_in(Some(obj), &["event_id", "id"]).unwrap_or_else(|| format!("ndjson-{line}"));
    let file_path = str_in(file_obj, &["path", "file_path", "full_path"])
        .or_else(|| str_in(Some(obj), &["file_path", "path", "target_path"]));

    let raw_type = str_in(Some(obj), &["event_type", "object_type"])
        .or_else(|| str_in(file_obj, &["object_type", "type"]));
    let object_type = match raw_type {
        Some(t) => parse_event_type(&t).map_err(|message| CorpusError::Parse { line, message })?,
        None => file_path
            .as_deref()
            .map_or(ObjectType::Executable, infer_object_type_from_path),
    };

    let mut ev = CorpusEvent::empty(event_id, CorpusFormat::NativeNdjson, object_type);
    ev.timestamp = str_in(Some(obj), &["timestamp", "occurred_at", "time"]);
    ev.host = FactValue::from_option(str_in(device_obj, &["hostname", "host", "name"]).or_else(
        || {
            str_in(
                Some(obj),
                &["host", "hostname", "device_hostname", "computer"],
            )
        },
    ));
    ev.group = str_in(device_obj, &["group", "group_name"])
        .or_else(|| str_in(Some(obj), &["group", "group_name", "computer_group"]));
    ev.user = FactValue::from_option(
        str_in(user_obj, &["account_name", "name", "upn"])
            .or_else(|| str_in(Some(obj), &["user", "user_name", "account_name"])),
    );
    ev.user_sid = FactValue::from_option(
        str_in(user_obj, &["sid"]).or_else(|| str_in(Some(obj), &["user_sid", "sid"])),
    );
    ev.parent_path = FactValue::from_option(
        str_in(proc_obj, &["parent_path", "parent"])
            .or_else(|| str_in(Some(obj), &["parent_path", "parent_image"])),
    );
    ev.parent_sha256 = FactValue::from_option(
        str_in(proc_obj, &["parent_sha256"]).or_else(|| str_in(Some(obj), &["parent_sha256"])),
    );
    ev.command_line = FactValue::from_option(
        str_in(proc_obj, &["command_line", "cmdline"])
            .or_else(|| str_in(Some(obj), &["command_line", "cmdline"])),
    );
    ev.file_path = FactValue::from_option(file_path);
    ev.file_sha256 = FactValue::from_option(
        str_in(file_obj, &["sha256", "hash_sha256"])
            .or_else(|| str_in(Some(obj), &["file_sha256", "sha256", "hash_sha256"])),
    );
    ev.file_sha1 = FactValue::from_option(
        str_in(file_obj, &["sha1", "hash_sha1"])
            .or_else(|| str_in(Some(obj), &["file_sha1", "sha1"])),
    );
    ev.authenticode_sha256 = FactValue::from_option(
        str_in(file_obj, &["authenticode_sha256"])
            .or_else(|| str_in(Some(obj), &["authenticode_sha256"])),
    );
    ev.publisher = FactValue::from_option(
        str_in(file_obj, &["publisher", "signer_publisher"])
            .or_else(|| str_in(Some(obj), &["publisher", "signer_publisher"])),
    );
    ev.issuer = FactValue::from_option(
        str_in(file_obj, &["issuer", "signer_issuer"])
            .or_else(|| str_in(Some(obj), &["issuer", "signer_issuer"])),
    );
    ev.leaf_tbs_hash = FactValue::from_option(
        str_in(file_obj, &["leaf_tbs_hash"]).or_else(|| str_in(Some(obj), &["leaf_tbs_hash"])),
    );
    ev.product_name = FactValue::from_option(
        str_in(file_obj, &["product_name"]).or_else(|| str_in(Some(obj), &["product_name"])),
    );
    ev.original_filename = FactValue::from_option(
        str_in(file_obj, &["original_filename"])
            .or_else(|| str_in(Some(obj), &["original_filename"])),
    );
    ev.file_version = FactValue::from_option(
        str_in(file_obj, &["file_version"]).or_else(|| str_in(Some(obj), &["file_version"])),
    );
    ev.recorded_outcome = str_in(Some(obj), &["outcome", "decision", "recorded_outcome"]);

    if let Some(raw_status) =
        str_in(file_obj, &["signer_status"]).or_else(|| str_in(Some(obj), &["signer_status"]))
    {
        if raw_status.eq_ignore_ascii_case("unsigned") {
            ev.unsigned = true;
        } else {
            let status = parse_signer_status(&raw_status)
                .map_err(|message| CorpusError::Parse { line, message })?;
            ev.signer_status = FactValue::Known(status);
        }
    }
    if obj.get("unsigned").and_then(Value::as_bool) == Some(true)
        || file_obj
            .and_then(|f| f.get("unsigned"))
            .and_then(Value::as_bool)
            == Some(true)
    {
        ev.unsigned = true;
    }
    if let Some(uw) = file_obj
        .and_then(|f| f.get("user_writable"))
        .and_then(Value::as_bool)
        .or_else(|| obj.get("user_writable").and_then(Value::as_bool))
    {
        ev.user_writable = FactValue::Known(uw);
    }
    if let Some(vol) = str_in(file_obj, &["volume"]).or_else(|| str_in(Some(obj), &["volume"])) {
        let vk = parse_volume_kind(&vol).map_err(|message| CorpusError::Parse { line, message })?;
        ev.volume = FactValue::Known(CorpusVolume::from(vk));
    }
    if let Some(count) = obj.get("execution_count").and_then(Value::as_u64) {
        ev.execution_count = count.max(1);
    }

    Ok(ev)
}

// ---------------------------------------------------------------------------
// 2 & 3. Streaming OS-native XML event parsers (CodeIntegrity & Legacy RuleColl)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RawXmlEvent {
    event_id: Option<u32>,
    computer: Option<String>,
    time_created: Option<String>,
    activity_id: Option<String>,
    user_sid: Option<String>,
    record_id: Option<String>,
    data: BTreeMap<String, String>,
}

fn read_xml_attr(
    e: &BytesStart<'_>,
    target: &str,
    line_num: usize,
) -> Result<Option<String>, CorpusError> {
    for a in e.attributes().flatten() {
        if a.key.as_ref().eq_ignore_ascii_case(target) {
            let val = a
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|err| CorpusError::Parse {
                    line: line_num.max(1),
                    message: err.to_string(),
                })?
                .into_owned();
            return Ok(Some(val));
        }
    }
    Ok(None)
}

fn apply_xml_system_attrs(
    name: &str,
    e: &BytesStart<'_>,
    ev: &mut RawXmlEvent,
    idx: usize,
) -> Result<(), CorpusError> {
    match name {
        "TimeCreated" => ev.time_created = read_xml_attr(e, "SystemTime", idx)?,
        "Correlation" => ev.activity_id = read_xml_attr(e, "ActivityID", idx)?,
        "Security" => ev.user_sid = read_xml_attr(e, "UserID", idx)?,
        _ => {}
    }
    Ok(())
}

fn read_xml_events<R: BufRead>(reader: R) -> Result<Vec<RawXmlEvent>, CorpusError> {
    let mut xml = Reader::from_reader(reader);
    let mut buf = Vec::new();
    let mut events = Vec::new();
    let mut current: Option<RawXmlEvent> = None;
    let mut active_tag: Option<String> = None;
    let mut active_data_name: Option<String> = None;
    let mut text_buf = String::new();
    let mut idx = 0usize;

    loop {
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_owned();
                if name == "Event" {
                    idx += 1;
                    current = Some(RawXmlEvent::default());
                } else if let Some(ev) = current.as_mut() {
                    if name == "Data" {
                        active_data_name = read_xml_attr(&e, "Name", idx)?;
                    } else {
                        apply_xml_system_attrs(&name, &e, ev, idx)?;
                    }
                    active_tag = Some(name);
                    text_buf.clear();
                }
            }
            Ok(Event::Empty(e)) => {
                let name = e.local_name().as_ref().to_owned();
                if let Some(ev) = current.as_mut() {
                    apply_xml_system_attrs(&name, &e, ev, idx)?;
                }
            }
            Ok(Event::Text(e)) => {
                if active_tag.is_some() {
                    text_buf.push_str(&e.xml10_content());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if active_tag.is_some()
                    && let Some(resolved) =
                        quick_xml::escape::resolve_xml_entity(&e.xml10_content())
                {
                    text_buf.push_str(resolved);
                }
            }
            Ok(Event::End(e)) => {
                let name = e.local_name().as_ref().to_owned();
                if name == "Event" {
                    events.extend(current.take());
                } else if let Some(ev) = current.as_mut() {
                    let val = text_buf.trim().to_owned();
                    match name.as_str() {
                        "EventID" if !val.is_empty() => {
                            ev.event_id =
                                Some(val.parse::<u32>().map_err(|_| CorpusError::Parse {
                                    line: idx.max(1),
                                    message: format!("invalid EventID: {val:?}"),
                                })?);
                        }
                        "Computer" if !val.is_empty() => ev.computer = Some(val),
                        "EventRecordID" if !val.is_empty() => ev.record_id = Some(val),
                        "Data" => {
                            if let Some(k) = active_data_name.take()
                                && !val.is_empty()
                            {
                                ev.data.insert(k, val);
                            }
                        }
                        other
                            if !val.is_empty()
                                && !matches!(
                                    other,
                                    "System" | "EventData" | "UserData" | "RuleAndFileData"
                                ) =>
                        {
                            ev.data.entry(other.to_owned()).or_insert(val);
                        }
                        _ => {}
                    }
                    active_tag = None;
                    text_buf.clear();
                }
            }
            Ok(Event::Eof) => {
                if current.is_some() {
                    return Err(CorpusError::Parse {
                        line: idx.max(1),
                        message: "unexpected EOF inside <Event>".to_owned(),
                    });
                }
                break;
            }
            Err(err) => {
                return Err(CorpusError::Parse {
                    line: idx.max(1),
                    message: format!("XML error: {err}"),
                });
            }
            _ => {}
        }
    }

    Ok(events)
}

/// Converts NT device paths (`\Device\HarddiskVolume3\...`) into `C:\...` form.
#[must_use]
pub fn normalize_nt_device_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("\\device\\harddiskvolume")
        && let Some(slash_pos) = rest.find('\\')
    {
        let prefix_len = "\\device\\harddiskvolume".len() + slash_pos;
        return format!("C:{}", &trimmed[prefix_len..]);
    }
    trimmed.to_owned()
}

fn strip_hex_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

type SignerTuple = (Option<String>, Option<String>, Option<String>);

/// Streams OS-native CodeIntegrity Operational XML events from `reader`.
///
/// Handles:
/// - `3076`: audit block
/// - `3077`: enforced block
/// - `3089`: signature information correlated to `3076`/`3077`/`3033`/`3034`/
///   `8028`/`8029` by `Correlation/@ActivityID`
/// - `3033` / `3034`: signing-level verification failures
/// - `8028` / `8029`: script enforcement audit / block events
///
/// # Errors
///
/// Returns [`CorpusError`] if the XML is malformed.
pub fn parse_code_integrity_xml<R: BufRead>(reader: R) -> Result<Vec<CorpusEvent>, CorpusError> {
    let raw_events = read_xml_events(reader)?;
    let mut signer_by_activity: BTreeMap<String, SignerTuple> = BTreeMap::new();

    for ev in &raw_events {
        if ev.event_id == Some(3089)
            && let Some(aid) = &ev.activity_id
        {
            let pub_name = ev.data.get("PublisherName").cloned();
            let iss_name = ev.data.get("IssuerName").cloned();
            let tbs = ev.data.get("PublisherTBSHash").map(|s| strip_hex_prefix(s));
            signer_by_activity
                .entry(aid.to_ascii_lowercase())
                .or_insert((pub_name, iss_name, tbs));
        }
    }

    let mut out = Vec::new();
    for (seq, ev) in raw_events.into_iter().enumerate() {
        let Some(eid) = ev.event_id else {
            continue;
        };
        if !matches!(eid, 3076 | 3077 | 3033 | 3034 | 8028 | 8029) {
            continue;
        }
        let raw_path = ev
            .data
            .get("File Name")
            .or_else(|| ev.data.get("FileNameBuffer"))
            .or_else(|| ev.data.get("ScriptPath"))
            .map(|p| normalize_nt_device_path(p));

        let object_type = match eid {
            8028 | 8029 => raw_path
                .as_deref()
                .map(infer_object_type_from_path)
                .filter(|t| matches!(t, ObjectType::Script(_)))
                .unwrap_or(ObjectType::Script(ScriptKind::Powershell)),
            3033 | 3034 => raw_path
                .as_deref()
                .map(infer_object_type_from_path)
                .unwrap_or(ObjectType::Library),
            _ => raw_path
                .as_deref()
                .map_or(ObjectType::Executable, infer_object_type_from_path),
        };

        let id = ev.record_id.map_or_else(
            || format!("ci-{eid}-{}", seq + 1),
            |r| format!("ci-{eid}-{r}"),
        );
        let mut item = CorpusEvent::empty(id, CorpusFormat::CodeIntegrityXml, object_type);
        item.timestamp = ev.time_created;
        item.host = FactValue::from_option(ev.computer);
        item.user_sid = FactValue::from_option(ev.user_sid);
        item.file_path = FactValue::from_option(raw_path);
        item.parent_path = FactValue::from_option(
            ev.data
                .get("Process Name")
                .map(|p| normalize_nt_device_path(p)),
        );
        item.file_sha256 = FactValue::from_option(
            ev.data
                .get("SHA256 Flat Hash")
                .or_else(|| ev.data.get("SHA256 Hash"))
                .map(|s| strip_hex_prefix(s)),
        );
        item.authenticode_sha256 =
            FactValue::from_option(ev.data.get("SHA256 Hash").map(|s| strip_hex_prefix(s)));
        item.file_sha1 = FactValue::from_option(
            ev.data
                .get("SHA1 Flat Hash")
                .or_else(|| ev.data.get("SHA1 Hash"))
                .map(|s| strip_hex_prefix(s)),
        );
        item.product_name = FactValue::from_option(ev.data.get("ProductName").cloned());
        item.original_filename = FactValue::from_option(ev.data.get("OriginalFileName").cloned());
        item.file_version = FactValue::from_option(ev.data.get("FileVersion").cloned());
        if let Some(uw) = ev.data.get("UserWriteable") {
            item.user_writable = FactValue::Known(uw.eq_ignore_ascii_case("true") || uw == "1");
        }
        item.recorded_outcome = Some(match eid {
            3076 | 8028 => "allowed_audit".to_owned(),
            _ => "blocked".to_owned(),
        });

        if let Some(aid) = ev.activity_id.as_deref()
            && let Some((pub_name, iss_name, tbs)) =
                signer_by_activity.get(&aid.to_ascii_lowercase())
        {
            item.publisher = FactValue::from_option(pub_name.clone());
            item.issuer = FactValue::from_option(iss_name.clone());
            item.leaf_tbs_hash = FactValue::from_option(tbs.clone());
            item.signer_status = FactValue::Known(SignerStatus::Valid);
        } else if matches!(eid, 3076 | 3077) {
            item.unsigned = true;
        }
        out.push(item);
    }

    Ok(out)
}

/// Extracts `(publisher_cn, product, version)` from a legacy rule-collection
/// FQBN string such as `O=ACME SOFTWARE LTD, L=SYDNEY, C=AU\PRODUCT\APP.EXE\1.2.3.4`.
fn parse_fqbn(fqbn: &str) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = fqbn.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return (None, None, None);
    }
    let parts: Vec<&str> = trimmed.split('\\').collect();
    let publisher = parts.first().and_then(|dn| {
        dn.split(',').find_map(|seg| {
            let seg = seg.trim();
            seg.strip_prefix("CN=")
                .or_else(|| seg.strip_prefix("O="))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
    });
    let product = parts
        .get(1)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "*")
        .map(str::to_owned);
    let version = parts
        .get(3)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "*")
        .map(str::to_owned);
    (publisher, product, version)
}

/// Streams OS-native legacy rule-collection XML events (`8001`–`8040`) from `reader`.
///
/// Supports EXE/DLL (`8002`–`8004`), MSI/Script (`8005`–`8007`), PackagedApp
/// (`8020`–`8025`), and script/library/packaged-app events through `8040`.
/// Policy-load informational event `8001` is skipped.
///
/// # Errors
///
/// Returns [`CorpusError`] if the XML is malformed.
pub fn parse_legacy_rule_collection_xml<R: BufRead>(
    reader: R,
) -> Result<Vec<CorpusEvent>, CorpusError> {
    let raw_events = read_xml_events(reader)?;
    let mut out = Vec::new();

    for (seq, ev) in raw_events.into_iter().enumerate() {
        let Some(eid) = ev.event_id else {
            continue;
        };
        if !(8002..=8040).contains(&eid) {
            continue;
        }
        let raw_path = ev
            .data
            .get("FilePath")
            .or_else(|| ev.data.get("PackageName"))
            .map(|p| normalize_nt_device_path(p));

        let object_type = match eid {
            8020..=8025 | 8027 => ObjectType::PackagedApp,
            8005..=8007 => raw_path
                .as_deref()
                .map(infer_object_type_from_path)
                .filter(|t| matches!(t, ObjectType::Installer | ObjectType::Script(_)))
                .unwrap_or(ObjectType::Installer),
            8028 | 8029 | 8037..=8040 => raw_path
                .as_deref()
                .map(infer_object_type_from_path)
                .unwrap_or(ObjectType::Script(ScriptKind::Powershell)),
            _ => raw_path
                .as_deref()
                .map_or(ObjectType::Executable, infer_object_type_from_path),
        };

        let id = ev.record_id.map_or_else(
            || format!("rc-{eid}-{}", seq + 1),
            |r| format!("rc-{eid}-{r}"),
        );
        let mut item = CorpusEvent::empty(id, CorpusFormat::LegacyRuleCollectionXml, object_type);
        item.timestamp = ev.time_created;
        item.host = FactValue::from_option(ev.computer);
        item.user_sid = FactValue::from_option(ev.data.get("TargetUser").cloned().or(ev.user_sid));
        item.file_path = FactValue::from_option(raw_path);
        item.file_sha256 =
            FactValue::from_option(ev.data.get("FileHash").map(|s| strip_hex_prefix(s)));
        if let Some(fqbn) = ev.data.get("Fqbn") {
            let (publisher, product, version) = parse_fqbn(fqbn);
            if publisher.is_some() {
                item.publisher = FactValue::from_option(publisher);
                item.signer_status = FactValue::Known(SignerStatus::Valid);
            } else {
                item.unsigned = true;
            }
            item.product_name = FactValue::from_option(product);
            item.file_version = FactValue::from_option(version);
        }
        item.recorded_outcome = Some(match eid {
            8002 | 8005 | 8020 | 8023 => "allowed".to_owned(),
            8003 | 8006 | 8021 | 8024 | 8028 => "allowed_audit".to_owned(),
            _ => "blocked".to_owned(),
        });
        out.push(item);
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// 4. Pure-Rust RFC 4180 CSV parser with `--map` column mapping
// ---------------------------------------------------------------------------

/// Maps canonical corpus fields (`host`, `file_path`, `file_sha256`,
/// `publisher`, `user`, `parent_path`, `group`, `object_type`, `command_line`,
/// `timestamp`, `user_writable`, `signer_status`) to CSV header column names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvColumnMap {
    /// `canonical_field -> csv_header_name`.
    pub columns: BTreeMap<String, String>,
}

impl CsvColumnMap {
    /// Parses CLI-style `--map` specifications (`field=ColumnName`).
    ///
    /// # Errors
    ///
    /// Returns [`CorpusError::InvalidMapping`] if an entry lacks `=` or names
    /// an unknown canonical field.
    pub fn from_specs<'a>(specs: impl IntoIterator<Item = &'a str>) -> Result<Self, CorpusError> {
        let mut columns = BTreeMap::new();
        for spec in specs {
            let (field, col) = spec.split_once('=').ok_or_else(|| {
                CorpusError::InvalidMapping(format!(
                    "expected canonical_field=CsvColumn, got {spec:?}"
                ))
            })?;
            let field = field.trim().to_ascii_lowercase();
            let col = col.trim();
            if col.is_empty() {
                return Err(CorpusError::InvalidMapping(format!(
                    "empty CSV column name for field {field:?}"
                )));
            }
            if !matches!(
                field.as_str(),
                "event_id"
                    | "host"
                    | "group"
                    | "user"
                    | "user_sid"
                    | "parent_path"
                    | "parent_sha256"
                    | "object_type"
                    | "file_path"
                    | "file_sha256"
                    | "file_sha1"
                    | "publisher"
                    | "issuer"
                    | "signer_status"
                    | "product_name"
                    | "file_version"
                    | "command_line"
                    | "user_writable"
                    | "volume"
                    | "timestamp"
            ) {
                return Err(CorpusError::InvalidMapping(format!(
                    "unsupported canonical CSV field: {field:?}"
                )));
            }
            columns.insert(field, col.to_owned());
        }
        Ok(Self { columns })
    }
}

/// Parses one RFC 4180 CSV logical record from `reader`, returning `Ok(None)`
/// at EOF.
fn read_csv_record<R: BufRead>(
    reader: &mut R,
    line_no: &mut usize,
) -> Result<Option<Vec<String>>, CorpusError> {
    let mut record = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut started = false;

    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| CorpusError::Io(e.to_string()))?;
        if n == 0 {
            if in_quotes {
                return Err(CorpusError::Parse {
                    line: *line_no,
                    message: "unterminated quoted CSV field".to_owned(),
                });
            }
            return Ok(None);
        }
        *line_no += 1;
        let trimmed_eol = line.trim_end_matches(['\r', '\n']);
        if !started && trimmed_eol.trim().is_empty() {
            continue;
        }
        started = true;

        let mut chars = trimmed_eol.chars().peekable();
        while let Some(c) = chars.next() {
            if in_quotes {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    field.push(c);
                }
            } else if c == '"' && field.is_empty() {
                in_quotes = true;
            } else if c == ',' {
                record.push(std::mem::take(&mut field));
            } else {
                field.push(c);
            }
        }

        if in_quotes {
            field.push('\n');
        } else {
            record.push(field);
            return Ok(Some(record));
        }
    }
}

/// Streams CSV rows from `reader` using `mapping`.
///
/// Any unmapped or blank canonical field is explicitly stored as
/// [`FactValue::Unknown`] and recorded in [`CorpusEvent::missing_fields`] so
/// the simulation engine treats dependent rules as `Indeterminate`.
///
/// # Errors
///
/// Returns [`CorpusError`] on I/O failure, malformed CSV, or invalid typed
/// cell values.
pub fn parse_csv<R: BufRead>(
    mut reader: R,
    mapping: &CsvColumnMap,
) -> Result<Vec<CorpusEvent>, CorpusError> {
    let mut line_no = 0usize;
    let Some(headers) = read_csv_record(&mut reader, &mut line_no)? else {
        return Ok(Vec::new());
    };
    let header_idx: BTreeMap<String, usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
        .collect();

    let mut field_col: BTreeMap<String, usize> = BTreeMap::new();
    for (canonical, col_name) in &mapping.columns {
        if let Some(&idx) = header_idx.get(&col_name.to_ascii_lowercase()) {
            field_col.insert(canonical.clone(), idx);
        }
    }
    // Also auto-bind exact canonical header matches if not explicitly overridden.
    for (hdr, &idx) in &header_idx {
        field_col.entry(hdr.clone()).or_insert(idx);
    }

    let mut events = Vec::new();
    let mut row_num = 0usize;
    while let Some(row) = read_csv_record(&mut reader, &mut line_no)? {
        row_num += 1;
        let get = |name: &str| -> Option<&str> {
            field_col
                .get(name)
                .and_then(|&i| row.get(i))
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };

        let event_id = get("event_id")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("csv-{row_num}"));
        let file_path = get("file_path").map(str::to_owned);
        let object_type = match get("object_type") {
            Some(t) => parse_event_type(t).map_err(|message| CorpusError::Parse {
                line: line_no,
                message,
            })?,
            None => file_path
                .as_deref()
                .map_or(ObjectType::Executable, infer_object_type_from_path),
        };

        let mut ev = CorpusEvent::empty(event_id, CorpusFormat::Csv, object_type);
        ev.timestamp = get("timestamp").map(str::to_owned);
        ev.host = FactValue::from_non_empty(get("host"));
        ev.group = get("group").map(str::to_owned);
        ev.user = FactValue::from_non_empty(get("user"));
        ev.user_sid = FactValue::from_non_empty(get("user_sid"));
        ev.parent_path = FactValue::from_non_empty(get("parent_path"));
        ev.parent_sha256 = FactValue::from_non_empty(get("parent_sha256"));
        ev.file_path = FactValue::from_option(file_path);
        ev.file_sha256 = FactValue::from_non_empty(get("file_sha256"));
        ev.file_sha1 = FactValue::from_non_empty(get("file_sha1"));
        ev.publisher = FactValue::from_non_empty(get("publisher"));
        ev.issuer = FactValue::from_non_empty(get("issuer"));
        ev.product_name = FactValue::from_non_empty(get("product_name"));
        ev.file_version = FactValue::from_non_empty(get("file_version"));
        ev.command_line = FactValue::from_non_empty(get("command_line"));

        if let Some(status) = get("signer_status") {
            if status.eq_ignore_ascii_case("unsigned") {
                ev.unsigned = true;
            } else {
                let parsed = parse_signer_status(status).map_err(|message| CorpusError::Parse {
                    line: line_no,
                    message,
                })?;
                ev.signer_status = FactValue::Known(parsed);
            }
        }
        if let Some(uw) = get("user_writable") {
            ev.user_writable = FactValue::Known(uw.eq_ignore_ascii_case("true") || uw == "1");
        }
        if let Some(vol) = get("volume") {
            let parsed = parse_volume_kind(vol).map_err(|message| CorpusError::Parse {
                line: line_no,
                message,
            })?;
            ev.volume = FactValue::Known(CorpusVolume::from(parsed));
        }

        let checks: [(&str, bool); 6] = [
            ("host", ev.host.is_unknown()),
            ("user", ev.user.is_unknown() && ev.user_sid.is_unknown()),
            ("file_path", ev.file_path.is_unknown()),
            ("file_sha256", ev.file_sha256.is_unknown()),
            ("publisher", ev.publisher.is_unknown() && !ev.unsigned),
            ("parent_path", ev.parent_path.is_unknown()),
        ];
        for (name, missing) in checks {
            if missing {
                ev.missing_fields.insert(name.to_owned());
            }
        }
        events.push(ev);
    }

    Ok(events)
}

// ---------------------------------------------------------------------------
// 5. Synthetic inventory corpus generator
// ---------------------------------------------------------------------------

/// A host in a fleet inventory snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryHost {
    /// Hostname.
    pub hostname: String,
    /// Optional computer group name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Optional default user account for synthetic execution context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// A known executable/library/script file in a fleet inventory snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryFile {
    /// Full on-disk path.
    pub path: String,
    /// Optional SHA-256 hex digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Optional leaf publisher common name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Optional signer verification status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_status: Option<SignerStatus>,
    /// Explicitly unsigned.
    #[serde(default)]
    pub unsigned: bool,
    /// Optional explicit object type (inferred from extension if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_type: Option<ObjectType>,
    /// Optional version-resource product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Optional whether non-admins can write the file or parent folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_writable: Option<bool>,
    /// Optional volume kind (`fixed`, `removable`, `optical`, `network`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<CorpusVolume>,
}

/// Generates a synthetic corpus answering *"would every known file on every
/// host run?"* by crossing every host in `hosts` with every file in `files`.
#[must_use]
pub fn generate_synthetic_inventory_corpus(
    hosts: &[InventoryHost],
    files: &[InventoryFile],
) -> Vec<CorpusEvent> {
    let mut out = Vec::with_capacity(hosts.len().saturating_mul(files.len()));
    let mut seq = 0usize;
    for host in hosts {
        for file in files {
            seq += 1;
            let object_type = file
                .object_type
                .unwrap_or_else(|| infer_object_type_from_path(&file.path));
            let mut ev = CorpusEvent::empty(
                format!("inv-{seq}"),
                CorpusFormat::SyntheticInventory,
                object_type,
            );
            ev.host = FactValue::Known(host.hostname.clone());
            ev.group = host.group.clone();
            ev.user = FactValue::from_option(host.user.clone());
            ev.file_path = FactValue::Known(file.path.clone());
            ev.file_sha256 = FactValue::from_option(file.sha256.clone());
            ev.publisher = FactValue::from_option(file.publisher.clone());
            ev.signer_status = FactValue::from_option(file.signer_status);
            ev.unsigned = file.unsigned;
            ev.product_name = FactValue::from_option(file.product_name.clone());
            ev.user_writable = FactValue::from_option(file.user_writable);
            ev.volume = FactValue::from_option(file.volume);
            out.push(ev);
        }
    }
    out
}
