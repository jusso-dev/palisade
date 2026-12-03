//! Data-driven mapping of OS-native log records to canonical events (#196).

mod targets;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::events::{
    CURRENT, Description, Event, EventError, EventMode, EventType, FieldSet, Guid, Host, Labels,
    Outcome, SchemaVersion, Severity, Sha256Hex, SourceKind, TenantId, Timestamp, Token, Uuid7,
};
use targets::{Kind, SIGNERS_POINTER};

/// The shipped mapping files, by name.
pub const BUILTIN: &[(&str, &str)] = &[
    (
        "os_code_integrity.yaml",
        include_str!("../../mappings/os_code_integrity.yaml"),
    ),
    (
        "os_legacy_rule_collection.yaml",
        include_str!("../../mappings/os_legacy_rule_collection.yaml"),
    ),
    (
        "os_security.yaml",
        include_str!("../../mappings/os_security.yaml"),
    ),
    (
        "os_powershell.yaml",
        include_str!("../../mappings/os_powershell.yaml"),
    ),
    (
        "os_system.yaml",
        include_str!("../../mappings/os_system.yaml"),
    ),
];

/// The generic third-party import formats, by format name: the format, the file name and the file.
pub const THIRD_PARTY: &[(&str, &str, &str)] = &[(
    "generic",
    "third_party_generic.yaml",
    include_str!("../../mappings/third_party_generic.yaml"),
)];

/// Most entries in one mapping file.
pub const MAX_ENTRIES: usize = 1024;
/// Most fields in one record.
pub const MAX_RECORD_FIELDS: usize = 256;
/// Most `absent_values` in one file.
pub const MAX_ABSENT_VALUES: usize = 16;
/// Most entries in one value table.
pub const MAX_VALUE_MAP_ENTRIES: usize = 256;

/// One decoded source log record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The source's event ID.
    pub event_id: u32,
    /// When the source recorded it.
    pub time_created: Timestamp,
    /// The source's record number.
    pub record_id: Option<u64>,
    /// The log channel the record was read from.
    pub channel: Option<String>,
    /// The correlation activity ID.
    pub activity_id: Option<Guid>,
    /// The event data, by field name, as text.
    pub fields: BTreeMap<String, String>,
}

/// The envelope values that the producing agent owns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The new event's ID.
    pub event_id: Uuid7,
    /// The tenant.
    pub tenant_id: TenantId,
    /// The device.
    pub host: Host,
    /// The producer's next sequence number.
    pub seq: u64,
    /// The chain value of the producer's previous event.
    pub prev_hash: Option<Sha256Hex>,
    /// Whether the producer's clock is synchronised.
    pub clock_synced: bool,
    /// The producer's monotonic clock, in microseconds.
    pub ts_agent_monotonic: Option<u64>,
    /// The producer's measured clock offset.
    pub clock_skew_ms: Option<i64>,
    /// Labels from policy tags.
    pub labels: Labels,
}

/// A source field that was present but could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dropped {
    /// The source field, or `<field>[<index>]` for the signature record with that (0-based) index.
    pub field: String,
    /// Why it was dropped.
    pub reason: &'static str,
}

/// A mapped event, with any source fields that had to be dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    /// The canonical event. It has passed [`Event::validate`].
    pub event: Event,
    /// Source fields that were present but unusable.
    pub dropped: Vec<Dropped>,
    /// Signature records that the record announced but that did not arrive, as `(received, announced)`.
    pub signatures_incomplete: Option<(usize, u64)>,
}

/// A record could not be mapped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MapError {
    /// No mapping for this source event ID.
    Unmapped {
        /// The source.
        source: SourceKind,
        /// The source event ID.
        event_id: u32,
    },
    /// The record has too many fields.
    TooManyFields,
    /// A signature record is not the kind the entry expects, or the records disagree.
    BadSignatures(String),
    /// The mapped event breaks a schema rule.
    Invalid(Vec<EventError>),
    /// The mapped event does not deserialise.
    Build(String),
}

crate::impl_display_error!(MapError, |s, f| match s {
    Self::Unmapped { source, event_id } =>
        write!(f, "no mapping for {} event {event_id}", source.as_str()),
    Self::TooManyFields => write!(f, "the record has more than {MAX_RECORD_FIELDS} fields"),
    Self::BadSignatures(why) => write!(f, "signature records: {why}"),
    Self::Invalid(errors) => {
        f.write_str("the mapped event is invalid:")?;
        for e in errors {
            write!(f, " {e};")?;
        }
        Ok(())
    }
    Self::Build(why) => write!(f, "the mapped event could not be built: {why}"),
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDoc {
    schema_version: SchemaVersion,
    source: SourceDoc,
    #[serde(default)]
    absent_values: Vec<String>,
    #[serde(default)]
    value_maps: BTreeMap<String, BTreeMap<String, String>>,
    entries: Vec<EntryDoc>,
}

struct SourceDoc {
    kind: SourceKind,
    format: Option<Token>,
}

impl<'de> Deserialize<'de> for SourceDoc {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let text = String::deserialize(d)?;
        if let Some(format) = text.strip_prefix("third_party:") {
            let format: Token = format.parse().map_err(|_| {
                D::Error::custom("`third_party:` needs a format name such as `generic`")
            })?;
            return Ok(Self {
                kind: SourceKind::ThirdParty,
                format: Some(format),
            });
        }
        let kind: SourceKind = serde_json::from_value(Value::String(text))
            .map_err(|e| D::Error::custom(e.to_string()))?;
        if kind == SourceKind::ThirdParty {
            return Err(D::Error::custom(
                "write `third_party:<format>`, naming the import format",
            ));
        }
        Ok(Self { kind, format: None })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryDoc {
    source_event_id: u32,
    #[serde(default)]
    when: Option<When>,
    canonical_type: EventType,
    action: Token,
    outcome: Outcome,
    #[serde(default)]
    mode: Option<EventMode>,
    #[serde(default)]
    severity: Option<Severity>,
    description: Description,
    #[serde(default)]
    field_map: BTreeMap<String, FieldDoc>,
    #[serde(default)]
    set: BTreeMap<String, String>,
    #[serde(default)]
    signatures: Option<SignaturesDoc>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FieldDoc {
    One(String),
    Many(Vec<String>),
    Spec(FieldSpecDoc),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldSpecDoc {
    to: Targets,
    #[serde(default)]
    values: Option<String>,
    #[serde(default)]
    split: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Targets {
    One(String),
    Many(Vec<String>),
}

impl FieldDoc {
    fn into_parts(self) -> (Vec<String>, Option<String>, Option<String>) {
        match self {
            Self::One(t) => (vec![t], None, None),
            Self::Many(t) => (t, None, None),
            Self::Spec(s) => (
                match s.to {
                    Targets::One(t) => vec![t],
                    Targets::Many(t) => t,
                },
                s.values,
                s.split,
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct When {
    field: String,
    #[serde(default)]
    equals: Vec<String>,
    #[serde(default)]
    ends_with: Vec<String>,
    #[serde(default)]
    present: bool,
}

impl When {
    fn holds(&self, source: SourceKind, record: &Record, absent: &[String]) -> bool {
        let Some(value) = mapped_field(source, record, &self.field, absent) else {
            return false;
        };
        if self.present {
            return true;
        }
        let value = value.to_ascii_lowercase();
        self.equals.contains(&value) || self.ends_with.iter().any(|v| value.ends_with(v.as_str()))
    }

    fn normalise(&mut self) -> Result<(), String> {
        let has_values = !self.equals.is_empty() || !self.ends_with.is_empty();
        if self.field.is_empty() || has_values == self.present {
            return Err("needs a `field` and either `present: true` or at least one `equals` or `ends_with` value".to_owned());
        }
        for list in [&mut self.equals, &mut self.ends_with] {
            let mut seen = BTreeSet::new();
            for v in list.iter_mut() {
                if v.is_empty() {
                    return Err(
                        "an empty value matches nothing, because empty fields count as absent"
                            .to_owned(),
                    );
                }
                *v = v.to_ascii_lowercase();
                if !seen.insert(v.clone()) {
                    return Err(format!("`{v}` is listed twice"));
                }
            }
        }
        Ok(())
    }

    fn shadowed_by(&self, before: &Self) -> Option<String> {
        if self.field != before.field {
            return None;
        }
        if before.present {
            return Some(format!("every value of `{}`", self.field));
        }
        if self.present {
            return None;
        }
        let suffix_before = |v: &str| before.ends_with.iter().any(|b| v.ends_with(b.as_str()));
        self.equals
            .iter()
            .find(|v| before.equals.iter().any(|b| b == *v) || suffix_before(v))
            .map(|v| format!("equals `{v}`"))
            .or_else(|| {
                self.ends_with
                    .iter()
                    .find(|v| suffix_before(v))
                    .map(|v| format!("ends_with `{v}`"))
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignaturesDoc {
    source_event_id: u32,
    count_field: String,
    index_field: String,
    field_map: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
struct FieldRule {
    source: String,
    pointer: String,
    kind: Kind,
    values: Option<BTreeMap<String, String>>,
    split: Option<String>,
}

#[derive(Clone, Debug)]
struct Entry {
    when: Option<When>,
    event_type: EventType,
    action: Token,
    outcome: Outcome,
    mode: Option<EventMode>,
    severity: Severity,
    description: Description,
    fields: Vec<FieldRule>,
    constants: Vec<(String, Value)>,
    signatures: Option<Signatures>,
    absent: Vec<String>,
}

#[derive(Clone, Debug)]
struct Signatures {
    event_id: u32,
    count_field: String,
    index_field: String,
    fields: Vec<(String, String, Kind)>,
}

/// A loaded, checked set of mappings.
#[derive(Clone, Debug, Default)]
pub struct MappingSet {
    entries: BTreeMap<(SourceKind, u32), Vec<Entry>>,
    format: Option<Token>,
}

/// A mapping file was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadError {
    /// The file name.
    pub file: String,
    /// Where in the file, for example `entries[3].field_map.FileName`.
    pub location: String,
    /// What is wrong.
    pub message: String,
}

crate::impl_display_error!(LoadError, |s, f| {
    if s.location.is_empty() {
        write!(f, "{}: {}", s.file, s.message)
    } else {
        write!(f, "{}: {}: {}", s.file, s.location, s.message)
    }
});

const SUBJECT_TARGETS: &[&str] = &[
    "/user/sid",
    "/user/name",
    "/process/pid",
    "/process/image_path",
];
const OBJECT_NAME_TARGETS: &[&str] = &[
    "/file/path",
    "/file/package_name",
    "/script/path",
    "/script/inline",
    "/native/clsid",
    "/network/url",
    "/network/unc",
    "/network/remote_hostname",
    "/network/remote_ip",
    "/device/instance_id",
    "/device/friendly_name",
    "/device/serial",
    "/registry/key",
];

impl MappingSet {
    /// The shipped mappings.
    pub fn builtin() -> Result<Self, LoadError> {
        let mut set = Self::default();
        for (name, text) in BUILTIN {
            set.add_yaml(name, text)?;
        }
        Ok(set)
    }
    /// The shipped mapping for a generic third-party import format, by its name.
    pub fn third_party(format: &str) -> Result<Option<Self>, LoadError> {
        THIRD_PARTY
            .iter()
            .find(|(f, _, _)| *f == format)
            .map(|(_, name, text)| Self::from_yaml(name, text))
            .transpose()
    }
    /// Loads one mapping file.
    pub fn from_yaml(name: &str, text: &str) -> Result<Self, LoadError> {
        let mut set = Self::default();
        set.add_yaml(name, text)?;
        Ok(set)
    }

    /// Adds one mapping file to the set.
    pub fn add_yaml(&mut self, name: &str, text: &str) -> Result<(), LoadError> {
        let err = |location: String, message: String| LoadError {
            file: name.to_owned(),
            location,
            message,
        };
        let value =
            palisade_policy::dsl::to_json_value(text, &palisade_policy::dsl::Limits::DEFAULT)
                .map_err(|e| err(String::new(), e.to_string()))?;
        let doc: FileDoc =
            serde_json::from_value(value).map_err(|e| err(String::new(), e.to_string()))?;
        let version = doc.schema_version;
        if version.major != CURRENT.major || version.minor > CURRENT.minor {
            return Err(err(
                "schema_version".into(),
                format!("targets event schema {version}, but this crate implements {CURRENT}"),
            ));
        }
        if doc.source.kind.since() > version {
            return Err(err(
                "source".into(),
                format!(
                    "`{}` sources need schema version {} or newer",
                    doc.source.kind.as_str(),
                    doc.source.kind.since()
                ),
            ));
        }
        if doc.entries.len() > MAX_ENTRIES {
            return Err(err(
                "entries".into(),
                format!("more than {MAX_ENTRIES} entries"),
            ));
        }
        if doc.absent_values.len() > MAX_ABSENT_VALUES {
            return Err(err(
                "absent_values".into(),
                format!("more than {MAX_ABSENT_VALUES} values"),
            ));
        }
        for (i, v) in doc.absent_values.iter().enumerate() {
            if v.is_empty() || doc.absent_values.iter().take(i).any(|w| w == v) {
                return Err(err(
                    format!("absent_values[{i}]"),
                    "values must be non-empty and listed once".into(),
                ));
            }
        }
        for (table, map) in &doc.value_maps {
            if map.is_empty() || map.len() > MAX_VALUE_MAP_ENTRIES {
                return Err(err(
                    format!("value_maps.{table}"),
                    format!("needs 1 to {MAX_VALUE_MAP_ENTRIES} entries"),
                ));
            }
        }
        if let (Some(have), Some(new)) = (&self.format, &doc.source.format)
            && have != new
        {
            return Err(err(
                "source".into(),
                format!("the set already translates `third_party:{have}`"),
            ));
        }
        let ctx = FileContext {
            version,
            value_maps: &doc.value_maps,
            absent: &doc.absent_values,
        };
        let (mut loaded, mut used_tables): (BTreeMap<u32, Vec<Entry>>, BTreeSet<String>) =
            (BTreeMap::new(), BTreeSet::new());
        for (i, entry) in doc.entries.into_iter().enumerate() {
            let at = |f: &str| format!("entries[{i}]{f}");
            let id = entry.source_event_id;
            let list = loaded.entry(id).or_default();
            if list.last().is_some_and(|e| e.when.is_none()) {
                return Err(err(
                    at(""),
                    format!(
                        "event {id} already has a fallback entry (one without `when`), so this entry is unreachable"
                    ),
                ));
            }
            let built =
                build_entry(entry, &ctx, &mut used_tables).map_err(|(f, m)| err(at(&f), m))?;
            if let Some(when) = &built.when
                && let Some(val) = list
                    .iter()
                    .filter_map(|e| e.when.as_ref())
                    .find_map(|e| when.shadowed_by(e))
            {
                return Err(err(
                    at(".when"),
                    format!(
                        "{val} is already matched by an earlier entry for event {id}, so it can never apply here"
                    ),
                ));
            }
            list.push(built);
        }
        if let Some(unused) = ctx.value_maps.keys().find(|t| !used_tables.contains(*t)) {
            return Err(err(
                format!("value_maps.{unused}"),
                "is not used by any entry".into(),
            ));
        }
        let source = doc.source.kind;
        if let Some(id) = loaded
            .keys()
            .find(|id| self.entries.contains_key(&(source, **id)))
        {
            return Err(err(
                "entries".into(),
                format!(
                    "{} event {id} is already mapped by another file",
                    source.as_str()
                ),
            ));
        }
        for (id, list) in loaded {
            self.entries.insert((source, id), list);
        }
        if doc.source.format.is_some() {
            self.format = doc.source.format;
        }
        Ok(())
    }

    /// The source event IDs mapped for a source, in order.
    #[must_use]
    pub fn event_ids(&self, source: SourceKind) -> Vec<u32> {
        self.entries
            .keys()
            .filter(|(s, _)| *s == source)
            .map(|(_, id)| *id)
            .collect()
    }
    /// The canonical types a source event ID can map to, in entry order.
    #[must_use]
    pub fn canonical_types(&self, source: SourceKind, event_id: u32) -> Vec<EventType> {
        self.entries
            .get(&(source, event_id))
            .map(|l| l.iter().map(|e| e.event_type).collect())
            .unwrap_or_default()
    }

    /// Maps one record, with its correlated signature records, to an event.
    pub fn map(
        &self,
        source: SourceKind,
        record: &Record,
        signatures: &[Record],
        envelope: &Envelope,
    ) -> Result<Mapped, MapError> {
        if record.fields.len() > MAX_RECORD_FIELDS {
            return Err(MapError::TooManyFields);
        }
        let entry = self
            .entries
            .get(&(source, record.event_id))
            .and_then(|l| {
                l.iter().find(|e| {
                    e.when
                        .as_ref()
                        .is_none_or(|w| w.holds(source, record, &e.absent))
                })
            })
            .ok_or(MapError::Unmapped {
                source,
                event_id: record.event_id,
            })?;
        let absent = entry.absent.as_slice();
        let format = (source == SourceKind::ThirdParty)
            .then_some(self.format.as_ref())
            .flatten();
        let (mut dropped, mut event) = (Vec::new(), envelope_value(envelope)?);
        for (k, v) in [
            ("schema_version", Value::String(CURRENT.to_string())),
            (
                "event_type",
                Value::String(entry.event_type.as_str().to_owned()),
            ),
            ("category", to_value(&entry.event_type.category())?),
            ("action", Value::String(entry.action.as_str().to_owned())),
            ("outcome", to_value(&entry.outcome)?),
            ("severity", Value::from(entry.severity.get())),
            (
                "description",
                Value::String(entry.description.as_str().to_owned()),
            ),
            ("ts", Value::String(record.time_created.to_string())),
            ("source", source_value(source, format, record)?),
        ] {
            event.insert(k.to_owned(), v);
        }
        if let Some(mode) = entry.mode {
            event.insert("mode".to_owned(), to_value(&mode)?);
        }
        for (ptr, val) in &entry.constants {
            insert_at(&mut event, ptr, val.clone());
        }
        for rule in &entry.fields {
            let Some(raw) = mapped_field(source, record, &rule.source, absent) else {
                continue;
            };
            match rule.read(raw) {
                Ok(Some(v)) => insert_at(&mut event, &rule.pointer, v),
                Ok(None) => {}
                Err(reason) => dropped.push(Dropped {
                    field: rule.source.clone(),
                    reason,
                }),
            }
        }
        let mut signatures_incomplete = None;
        if let Some(spec) = &entry.signatures {
            let (signers, incomplete) =
                map_signers(spec, record, signatures, absent, &mut dropped)?;
            if !signers.is_empty() {
                insert_at(&mut event, SIGNERS_POINTER, Value::Array(signers));
            }
            signatures_incomplete = incomplete;
        }
        let event: Event = serde_json::from_value(Value::Object(event))
            .map_err(|e| MapError::Build(e.to_string()))?;
        event.validate().map_err(MapError::Invalid)?;
        Ok(Mapped {
            event,
            dropped,
            signatures_incomplete,
        })
    }
}

fn present_value<'a>(record: &'a Record, field: &str, absent: &[String]) -> Option<&'a str> {
    record
        .fields
        .get(field)
        .map(String::as_str)
        .filter(|v| !v.is_empty() && !absent.iter().any(|a| a == v))
}

fn mapped_field<'a>(
    source: SourceKind,
    record: &'a Record,
    field: &str,
    absent: &[String],
) -> Option<&'a str> {
    present_value(record, field, absent).or_else(|| {
        let alias = match (source, field) {
            (SourceKind::OsCodeIntegrity, "ReputationEnabled") => {
                crate::eventlog::os_ids::REPUTATION_ENABLED
            }
            (SourceKind::OsCodeIntegrity, "PassesReputation") => {
                crate::eventlog::os_ids::PASSES_REPUTATION
            }
            (SourceKind::OsCodeIntegrity, "FileNameBuffer") => "FileName",
            (SourceKind::OsCodeIntegrity, "ProcessNameBuffer") => "ProcessName",
            (
                SourceKind::OsCodeIntegrity | SourceKind::OsLegacyRuleCollection,
                "PolicyNameBuffer",
            ) => "PolicyName",
            (SourceKind::OsLegacyRuleCollection, "RuleNameBuffer") => "RuleName",
            (SourceKind::OsLegacyRuleCollection, "PackageBuffer") => "Package",
            (SourceKind::OsLegacyRuleCollection, "RuleSddlBuffer") => "RuleSddl",
            (SourceKind::OsLegacyRuleCollection, "FilePathBuffer") => "FilePath",
            (SourceKind::OsLegacyRuleCollection, "FullFilePathBuffer") => "FullFilePath",
            _ => return None,
        };
        present_value(record, alias, absent)
    })
}

impl FieldRule {
    fn read(&self, raw: &str) -> Result<Option<Value>, &'static str> {
        let translate = |v: &str| match &self.values {
            None => Ok(v.to_owned()),
            Some(t) => t
                .get(v)
                .cloned()
                .ok_or("not a value the mapping's table knows"),
        };
        let Some(sep) = &self.split else {
            return self.kind.read(&translate(raw)?);
        };
        let mut members: Vec<(usize, String)> = Vec::new();
        for part in raw
            .split(sep.as_str())
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let value = translate(part)?;
            let rank = self
                .kind
                .set_rank(&value)
                .ok_or("not one of the field's values")?;
            if !members.iter().any(|(r, _)| *r == rank) {
                members.push((rank, value));
            }
        }
        if members.is_empty() {
            return Ok(None);
        }
        members.sort();
        Ok(Some(Value::Array(
            members.into_iter().map(|(_, v)| Value::String(v)).collect(),
        )))
    }
}

fn to_value<T: serde::Serialize>(value: &T) -> Result<Value, MapError> {
    serde_json::to_value(value).map_err(|e| MapError::Build(e.to_string()))
}

fn envelope_value(e: &Envelope) -> Result<Map<String, Value>, MapError> {
    let mut map = Map::new();
    map.insert("event_id".into(), to_value(&e.event_id)?);
    map.insert("tenant_id".into(), to_value(&e.tenant_id)?);
    map.insert("host".into(), to_value(&e.host)?);
    map.insert("seq".into(), Value::from(e.seq));
    if let Some(prev) = &e.prev_hash {
        map.insert("prev_hash".into(), to_value(prev)?);
    }
    map.insert("clock_synced".into(), Value::Bool(e.clock_synced));
    if let Some(m) = e.ts_agent_monotonic {
        map.insert("ts_agent_monotonic".into(), Value::from(m));
    }
    if let Some(skew) = e.clock_skew_ms {
        map.insert("clock_skew_ms".into(), Value::from(skew));
    }
    if !e.labels.is_empty() {
        map.insert("labels".into(), to_value(&e.labels)?);
    }
    Ok(map)
}

fn source_value(source: SourceKind, format: Option<&Token>, r: &Record) -> Result<Value, MapError> {
    let mut map = Map::new();
    map.insert("kind".into(), to_value(&source)?);
    if let Some(f) = format {
        map.insert("format".into(), Value::String(f.as_str().to_owned()));
    }
    map.insert("event_id".into(), Value::from(r.event_id));
    if let Some(id) = r.record_id {
        map.insert("record_id".into(), Value::from(id));
    }
    if let Some(ch) = r
        .channel
        .as_deref()
        .filter(|c| !c.is_empty() && c.chars().count() <= 256)
    {
        map.insert("channel".into(), Value::String(ch.to_owned()));
    }
    if let Some(a) = r.activity_id {
        map.insert("activity_id".into(), to_value(&a)?);
    }
    Ok(Value::Object(map))
}

fn insert_at(root: &mut Map<String, Value>, pointer: &str, value: Value) {
    let mut keys = pointer.trim_start_matches('/').split('/').peekable();
    let mut node = root;
    while let Some(key) = keys.next() {
        if keys.peek().is_none() {
            node.insert(key.to_owned(), value);
            return;
        }
        let child = node
            .entry(key.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if keys.peek() == Some(&"0") {
            keys.next();
            if !child.is_array() {
                *child = Value::Array(Vec::new());
            }
            let Value::Array(items) = child else { return };
            if items.is_empty() {
                items.push(Value::Object(Map::new()));
            }
            let Some(first) = items.first_mut() else {
                return;
            };
            if keys.peek().is_none() {
                *first = value;
                return;
            }
            if !first.is_object() {
                *first = Value::Object(Map::new());
            }
            let Value::Object(next) = first else { return };
            node = next;
            continue;
        }
        if !child.is_object() {
            *child = Value::Object(Map::new());
        }
        let Value::Object(next) = child else { return };
        node = next;
    }
}

type Incomplete = Option<(usize, u64)>;

fn map_signers(
    spec: &Signatures,
    record: &Record,
    children: &[Record],
    absent: &[String],
    dropped: &mut Vec<Dropped>,
) -> Result<(Vec<Value>, Incomplete), MapError> {
    let bad = MapError::BadSignatures;
    let max = u64::try_from(crate::events::MAX_SIGNERS).unwrap_or(u64::MAX);
    if children.len() > crate::events::MAX_SIGNERS {
        return Err(bad(format!(
            "{} records, more than the {max} signatures an event can hold",
            children.len()
        )));
    }
    let (mut indexed, mut announced): (BTreeMap<u64, &Record>, Option<u64>) =
        (BTreeMap::new(), None);
    for child in children {
        if child.fields.len() > MAX_RECORD_FIELDS {
            return Err(bad(format!(
                "a record has more than {MAX_RECORD_FIELDS} fields"
            )));
        }
        if child.event_id != spec.event_id {
            return Err(bad(format!(
                "expected event {}, got event {}",
                spec.event_id, child.event_id
            )));
        }
        if child.activity_id != record.activity_id || record.activity_id.is_none() {
            return Err(bad("the activity ID does not match the record's".into()));
        }
        let number = |field: &str| match Kind::Unsigned(u64::from(u32::MAX))
            .read(child.fields.get(field).map_or("", String::as_str))
        {
            Ok(Some(Value::Number(n))) => n
                .as_u64()
                .ok_or_else(|| bad(format!("`{field}` is not a number"))),
            _ => Err(bad(format!("`{field}` is missing or not a number"))),
        };
        let count = number(&spec.count_field)?;
        if announced.is_some_and(|a| a != count) {
            return Err(bad("the records disagree on the signature count".into()));
        }
        announced = Some(count);
        if count > max {
            return Err(bad(format!(
                "{count} announced signatures, more than {max}"
            )));
        }
        if count == 0 {
            if children.len() > 1 {
                return Err(bad(
                    "an unsigned file is reported by exactly one record".into()
                ));
            }
            continue;
        }
        let index = number(&spec.index_field)?;
        if index >= count {
            return Err(bad(format!(
                "signature index {index} is not below the count {count}"
            )));
        }
        if indexed.insert(index, child).is_some() {
            return Err(bad(format!("signature index {index} appears twice")));
        }
    }
    let announced = announced.unwrap_or(0);
    let mut signers = Vec::new();
    for (&index, child) in &indexed {
        let mut signer = Map::new();
        for (field, target, kind) in &spec.fields {
            let Some(raw) = present_value(child, field, absent) else {
                continue;
            };
            match kind.read(raw) {
                Ok(Some(v)) => {
                    signer.insert(target.clone(), v);
                }
                Ok(None) => {}
                Err(reason) => dropped.push(Dropped {
                    field: format!("{field}[{index}]"),
                    reason,
                }),
            }
        }
        if !signer.is_empty() {
            signers.push(Value::Object(signer));
        }
    }
    let received = indexed.len();
    let incomplete =
        (u64::try_from(received).unwrap_or(u64::MAX) < announced).then_some((received, announced));
    Ok((signers, incomplete))
}

struct FileContext<'a> {
    version: SchemaVersion,
    value_maps: &'a BTreeMap<String, BTreeMap<String, String>>,
    absent: &'a [String],
}

fn resolve_target(target: &str, version: SchemaVersion) -> Result<Kind, String> {
    let kind = targets::event_target(target)
        .ok_or_else(|| format!("`{target}` is not a writable canonical field"))?;
    let since = crate::events::pointer_since(target);
    if since > version {
        return Err(format!(
            "`{target}` is new in schema version {since}, but the file targets {version}"
        ));
    }
    Ok(kind)
}

fn build_entry(
    doc: EntryDoc,
    ctx: &FileContext<'_>,
    used_tables: &mut BTreeSet<String>,
) -> Result<Entry, (String, String)> {
    let EntryDoc {
        source_event_id: _,
        mut when,
        canonical_type,
        action,
        outcome,
        mode,
        severity,
        description,
        field_map,
        set,
        signatures,
    } = doc;
    if let Some(w) = &mut when {
        w.normalise().map_err(|m| (".when".into(), m))?;
        if let Some(v) = w
            .equals
            .iter()
            .find(|v| ctx.absent.iter().any(|a| a.eq_ignore_ascii_case(v)))
        {
            return Err((
                ".when".into(),
                format!("`{v}` is one of the file's absent values, so it never matches"),
            ));
        }
    }
    if canonical_type.since() > ctx.version {
        return Err((
            ".canonical_type".into(),
            format!(
                "`{}` is new in schema version {}, but the file targets {}",
                canonical_type.as_str(),
                canonical_type.since(),
                ctx.version
            ),
        ));
    }
    let (mut fields, mut targets_seen) = (Vec::new(), BTreeSet::new());
    for (source, doc) in field_map {
        let at = format!(".field_map.{source}");
        if source.is_empty() {
            return Err((".field_map".into(), "a source field name is empty".into()));
        }
        let (targets, table, split) = doc.into_parts();
        if targets.is_empty() {
            return Err((at, "names no target".into()));
        }
        let values = match &table {
            None => None,
            Some(name) => {
                let map = ctx
                    .value_maps
                    .get(name)
                    .ok_or_else(|| (at.clone(), format!("no value table `{name}`")))?;
                used_tables.insert(name.clone());
                Some(map.clone())
            }
        };
        if split.as_deref() == Some("") {
            return Err((at, "`split` needs a separator".into()));
        }
        for target in targets {
            let kind = resolve_target(&target, ctx.version).map_err(|m| (at.clone(), m))?;
            if matches!(kind, Kind::EnumSet(_)) != split.is_some() {
                return Err((
                    at,
                    format!("`{target}` is a set exactly when the field has a `split` separator"),
                ));
            }
            if let Some(map) = &values {
                for (from, to) in map {
                    let fits = match kind {
                        Kind::EnumSet(_) => kind.set_rank(to).is_some(),
                        _ => matches!(kind.read(to), Ok(Some(_))),
                    };
                    if !fits {
                        return Err((
                            at,
                            format!(
                                "table `{}` maps `{from}` to `{to}`, which `{target}` cannot hold",
                                table.as_deref().unwrap_or_default()
                            ),
                        ));
                    }
                }
            }
            if !targets_seen.insert(target.clone()) {
                return Err((
                    at,
                    format!("`{target}` is filled by more than one source field"),
                ));
            }
            fields.push(FieldRule {
                source: source.clone(),
                pointer: target,
                kind,
                values: values.clone(),
                split: split.clone(),
            });
        }
    }
    let mut constants = Vec::new();
    for (target, text) in set {
        let at = format!(".set.{target}");
        let kind = resolve_target(&target, ctx.version).map_err(|m| (at.clone(), m))?;
        let value = match kind {
            Kind::EnumSet(_) => None,
            _ => kind.read(&text).ok().flatten(),
        }
        .ok_or_else(|| {
            (
                at.clone(),
                format!("`{text}` is not a value `{target}` can hold"),
            )
        })?;
        if ctx.absent.contains(&text) {
            return Err((at, format!("`{text}` is one of the file's absent values")));
        }
        if !targets_seen.insert(target.clone()) {
            return Err((at, format!("`{target}` is filled more than once")));
        }
        constants.push((target, value));
    }
    let signatures = match signatures {
        None => None,
        Some(sig) => {
            if sig.count_field.is_empty() || sig.index_field.is_empty() {
                return Err((
                    ".signatures".into(),
                    "needs `count_field` and `index_field`".into(),
                ));
            }
            if targets_seen
                .iter()
                .any(|t| t.starts_with(&format!("{SIGNERS_POINTER}/")))
            {
                return Err((
                    ".signatures".into(),
                    format!("an entry with signature records cannot also fill `{SIGNERS_POINTER}`"),
                ));
            }
            let (mut sig_fields, mut seen) = (Vec::new(), BTreeSet::new());
            for (source, target) in sig.field_map {
                let kind = targets::signer_target(&target).ok_or_else(|| {
                    (
                        format!(".signatures.field_map.{source}"),
                        format!("`{target}` is not a writable signer field"),
                    )
                })?;
                if !seen.insert(target.clone()) {
                    return Err((
                        format!(".signatures.field_map.{source}"),
                        format!("`{target}` is filled by more than one source field"),
                    ));
                }
                sig_fields.push((source, target, kind));
            }
            if sig_fields.is_empty() {
                return Err((".signatures.field_map".into(), "maps no field".into()));
            }
            Some(Signatures {
                event_id: sig.source_event_id,
                count_field: sig.count_field,
                index_field: sig.index_field,
                fields: sig_fields,
            })
        }
    };
    let fills = |s: FieldSet| {
        targets_seen.iter().any(|t| {
            t.strip_prefix(s.pointer())
                .is_some_and(|r| r.starts_with('/'))
        })
    };
    for &set in canonical_type.required() {
        if !fills(set) {
            return Err((
                ".field_map".into(),
                format!(
                    "`{}` requires the `{}` field set, and no target fills it",
                    canonical_type.as_str(),
                    set.as_str()
                ),
            ));
        }
    }
    if canonical_type.as_str().ends_with(".decision") {
        if !SUBJECT_TARGETS.iter().any(|t| targets_seen.contains(*t)) {
            return Err((".field_map".into(), "a decision must map its subject: a user SID or name, or a process ID or image path (ISM-0585)".into()));
        }
        if !OBJECT_NAME_TARGETS
            .iter()
            .any(|t| targets_seen.contains(*t))
        {
            return Err((".field_map".into(), "a decision must map the name of its object: a file, script, class, network destination, device or registry key (ISM-0585)".into()));
        }
    }
    Ok(Entry {
        when,
        event_type: canonical_type,
        action,
        outcome,
        mode,
        severity: severity.unwrap_or_else(|| canonical_type.default_severity()),
        description,
        fields,
        constants,
        signatures,
        absent: ctx.absent.to_vec(),
    })
}
