//! Deterministic Windows Event Log Instrumentation Manifest (`.man`) generator and validator (#200).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

use palisade_proto::eventlog::os_ids::EVENT_NS;
use palisade_proto::events::EventType;

use super::channel::{ChannelDefinition, default_channels};
use super::{
    CHANNEL_ADMIN, CHANNEL_DEBUG, CHANNEL_OPERATIONAL, PROVIDER_GUID, PROVIDER_NAME,
    WindowsEventLevel, all_event_id_mappings, keywords,
};

/// XML Schema namespace (`xmlns:xs`).
const XML_SCHEMA_NS: &str = "http://www.w3.org/2001/XMLSchema";

/// Named EventData template fields emitted in `T_PalisadeEvent`.
pub const TEMPLATE_FIELDS: &[&str] = &[
    "EventUuid",
    "EventType",
    "Category",
    "Action",
    "Outcome",
    "Severity",
    "Mode",
    "TenantId",
    "HostId",
    "HostName",
    "UserName",
    "UserSid",
    "ProcessPid",
    "ProcessPath",
    "FilePath",
    "RuleId",
    "PolicyVersion",
    "Description",
    "PayloadTruncated",
    "Payload",
];

/// Derives the OS instrumentation manifest default namespace (`.../win/2004/08/events`)
/// from the single allowlisted `EVENT_NS` constant in `palisade-proto`.
#[must_use]
pub fn manifest_events_namespace() -> String {
    EVENT_NS
        .strip_suffix("/event")
        .unwrap_or(EVENT_NS)
        .to_owned()
}

/// Derives the OS instrumentation manifest `xmlns:win` namespace
/// (`.../win/2004/08/windows/events`) from `EVENT_NS`.
#[must_use]
pub fn manifest_win_namespace() -> String {
    EVENT_NS
        .replacen("schemas.", "manifests.", 1)
        .replacen("/events/event", "/windows/events", 1)
}

/// Configuration for generating a Palisade Windows Instrumentation Manifest (`.man`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestConfig {
    /// Provider name (default `"Palisade"`).
    pub provider_name: String,
    /// Provider GUID (default [`PROVIDER_GUID`]).
    pub provider_guid: String,
    /// Resource binary path installed on the endpoint.
    pub resource_file_name: String,
    /// Message binary path installed on the endpoint.
    pub message_file_name: String,
    /// Channels declared in `<channels>`.
    pub channels: Vec<ChannelDefinition>,
}

impl Default for ManifestConfig {
    fn default() -> Self {
        Self {
            provider_name: PROVIDER_NAME.to_owned(),
            provider_guid: PROVIDER_GUID.to_owned(),
            resource_file_name: r"%ProgramFiles%\Palisade\palisade-agent.exe".to_owned(),
            message_file_name: r"%ProgramFiles%\Palisade\palisade-agent.exe".to_owned(),
            channels: default_channels(),
        }
    }
}

/// Generates a deterministic Windows Event Log Instrumentation Manifest (`.man`) XML
/// document declaring the `Palisade` provider, all three channels, ACLs, logging
/// defaults, keyword table, `T_PalisadeEvent` template, and every canonical event ID.
#[must_use]
pub fn generate_manifest_xml(config: &ManifestConfig) -> String {
    let events_ns = manifest_events_namespace();
    let win_ns = manifest_win_namespace();
    let mappings = all_event_id_mappings();

    let mut xml = String::with_capacity(24 * 1024);
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let _ = writeln!(xml, "<instrumentationManifest");
    let _ = writeln!(xml, "    xmlns=\"{events_ns}\"");
    let _ = writeln!(xml, "    xmlns:win=\"{win_ns}\"");
    let _ = writeln!(xml, "    xmlns:xs=\"{XML_SCHEMA_NS}\">");
    xml.push_str("  <instrumentation>\n");
    xml.push_str("    <events>\n");
    let _ = writeln!(
        xml,
        "      <provider name=\"{}\" guid=\"{}\" symbol=\"PALISADE_PROVIDER\" resourceFileName=\"{}\" messageFileName=\"{}\">",
        xml_escape(&config.provider_name),
        xml_escape(&config.provider_guid),
        xml_escape(&config.resource_file_name),
        xml_escape(&config.message_file_name),
    );

    // Channels
    xml.push_str("        <channels>\n");
    for ch in &config.channels {
        let symbol = format!(
            "PALISADE_CHANNEL_{}",
            ch.kind.manifest_chid().to_ascii_uppercase()
        );
        let _ = writeln!(
            xml,
            "          <channel name=\"{}\" chid=\"{}\" symbol=\"{}\" type=\"{}\" enabled=\"{}\" access=\"{}\">",
            xml_escape(&ch.name),
            ch.kind.manifest_chid(),
            symbol,
            ch.kind.manifest_type(),
            ch.enabled,
            xml_escape(&ch.acl.sddl),
        );
        xml.push_str("            <logging>\n");
        let _ = writeln!(
            xml,
            "              <maxSize>{}</maxSize>",
            ch.max_size_bytes
        );
        let _ = writeln!(
            xml,
            "              <retention>{}</retention>",
            ch.retention.manifest_retention_flag()
        );
        let _ = writeln!(
            xml,
            "              <autoBackup>{}</autoBackup>",
            ch.auto_backup
        );
        xml.push_str("            </logging>\n");
        xml.push_str("          </channel>\n");
    }
    xml.push_str("        </channels>\n");

    // Keywords
    xml.push_str("        <keywords>\n");
    let kw_table = [
        ("Decisions", keywords::DECISIONS, "KW_DECISIONS"),
        ("Approvals", keywords::APPROVALS, "KW_APPROVALS"),
        ("Elevation", keywords::ELEVATION, "KW_ELEVATION"),
        ("Containment", keywords::CONTAINMENT, "KW_CONTAINMENT"),
        ("Agent", keywords::AGENT, "KW_AGENT"),
        ("Policy", keywords::POLICY, "KW_POLICY"),
        ("Tamper", keywords::TAMPER, "KW_TAMPER"),
        ("Debug", keywords::DEBUG, "KW_DEBUG"),
    ];
    for (name, mask, symbol) in kw_table {
        let _ = writeln!(
            xml,
            "          <keyword name=\"{name}\" mask=\"0x{mask:x}\" symbol=\"{symbol}\" />"
        );
    }
    xml.push_str("        </keywords>\n");

    // Template
    xml.push_str("        <templates>\n");
    xml.push_str("          <template tid=\"T_PalisadeEvent\">\n");
    for field in TEMPLATE_FIELDS {
        let _ = writeln!(
            xml,
            "            <data name=\"{field}\" inType=\"win:UnicodeString\" />"
        );
    }
    xml.push_str("          </template>\n");
    xml.push_str("        </templates>\n");

    // Events
    xml.push_str("        <events>\n");
    for m in &mappings {
        let symbol = event_symbol(m.event_type);
        let level = WindowsEventLevel::from_severity(m.event_type.default_severity());
        let string_id = format!("ev.{}", m.event_type.as_str());
        let _ = writeln!(
            xml,
            "          <event value=\"{}\" symbol=\"{}\" version=\"1\" channel=\"{}\" level=\"{}\" keywords=\"{}\" template=\"T_PalisadeEvent\" message=\"$(string.{})\" />",
            m.event_id,
            symbol,
            m.default_channel.manifest_chid(),
            level.manifest_name(),
            m.keyword_name,
            string_id,
        );
    }
    xml.push_str("        </events>\n");
    xml.push_str("      </provider>\n");
    xml.push_str("    </events>\n");
    xml.push_str("  </instrumentation>\n");

    // Localization stringTable
    xml.push_str("  <localization>\n");
    xml.push_str("    <resources culture=\"en-US\">\n");
    xml.push_str("      <stringTable>\n");
    for m in &mappings {
        let string_id = format!("ev.{}", m.event_type.as_str());
        let msg = format!(
            "[{}] %18 (outcome=%5, host=%10, user=%11, rule=%16).",
            m.event_type.as_str()
        );
        let _ = writeln!(
            xml,
            "        <string id=\"{}\" value=\"{}\" />",
            xml_escape(&string_id),
            xml_escape(&msg),
        );
    }
    xml.push_str("      </stringTable>\n");
    xml.push_str("    </resources>\n");
    xml.push_str("  </localization>\n");
    xml.push_str("</instrumentationManifest>\n");
    xml
}

/// Summary returned by [`validate_manifest_xml`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestValidationReport {
    /// Number of declared channels.
    pub channel_count: usize,
    /// Number of declared events.
    pub event_count: usize,
    /// Number of declared localized string table entries.
    pub string_count: usize,
}

/// Errors reported by [`validate_manifest_xml`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestValidationError {
    /// Required XML declaration or root element is missing.
    MissingRoot,
    /// Required XML namespace is missing.
    MissingNamespace(&'static str),
    /// Provider declaration is missing or mismatched.
    MissingProvider,
    /// Required channel is missing.
    MissingChannel(&'static str),
    /// `Palisade/Debug` must be declared with `enabled="false"`.
    DebugChannelEnabledByDefault,
    /// Duplicate numeric Event ID found in `<events>`.
    DuplicateEventId(u16),
    /// A canonical [`EventType`] ID is missing from `<events>`.
    MissingEventId(u16),
    /// An event references a `$(string.xxx)` key that does not exist in `<stringTable>`.
    MissingLocalizedString(String),
    /// Template `T_PalisadeEvent` is missing a required `<data>` field.
    MissingTemplateField(&'static str),
    /// A channel declaration is missing a hardened `access="..."` SDDL attribute.
    MissingChannelAcl,
}

impl fmt::Display for ManifestValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRoot => {
                f.write_str("manifest missing XML declaration or <instrumentationManifest> root")
            }
            Self::MissingNamespace(ns) => {
                write!(f, "manifest missing required XML namespace: {ns}")
            }
            Self::MissingProvider => {
                f.write_str("manifest missing <provider name=\"Palisade\" ...>")
            }
            Self::MissingChannel(ch) => write!(f, "manifest missing required channel `{ch}`"),
            Self::DebugChannelEnabledByDefault => {
                f.write_str("Palisade/Debug analytic channel must be disabled by default")
            }
            Self::DuplicateEventId(id) => write!(f, "duplicate Event ID {id} in manifest"),
            Self::MissingEventId(id) => write!(f, "canonical Event ID {id} missing from manifest"),
            Self::MissingLocalizedString(id) => {
                write!(
                    f,
                    "referenced localization string `{id}` missing from <stringTable>"
                )
            }
            Self::MissingTemplateField(field) => {
                write!(f, "template T_PalisadeEvent missing data field `{field}`")
            }
            Self::MissingChannelAcl => {
                f.write_str("manifest channel missing SDDL access attribute")
            }
        }
    }
}

impl std::error::Error for ManifestValidationError {}

/// Validates a generated or externally supplied Palisade `.man` XML manifest.
///
/// # Errors
///
/// Returns [`ManifestValidationError`] describing the first structural or schema
/// violation detected.
pub fn validate_manifest_xml(
    xml: &str,
) -> Result<ManifestValidationReport, ManifestValidationError> {
    if !xml.starts_with("<?xml ")
        || !xml.contains("<instrumentationManifest")
        || !xml.contains("</instrumentationManifest>")
    {
        return Err(ManifestValidationError::MissingRoot);
    }

    let expected_events_ns = manifest_events_namespace();
    let expected_win_ns = manifest_win_namespace();
    if !xml.contains(&format!("xmlns=\"{expected_events_ns}\"")) {
        return Err(ManifestValidationError::MissingNamespace("events"));
    }
    if !xml.contains(&format!("xmlns:win=\"{expected_win_ns}\"")) {
        return Err(ManifestValidationError::MissingNamespace("win"));
    }
    if !xml.contains(&format!("xmlns:xs=\"{XML_SCHEMA_NS}\"")) {
        return Err(ManifestValidationError::MissingNamespace("xs"));
    }

    if !xml.contains(&format!("<provider name=\"{PROVIDER_NAME}\"")) {
        return Err(ManifestValidationError::MissingProvider);
    }

    for required_ch in [CHANNEL_OPERATIONAL, CHANNEL_ADMIN, CHANNEL_DEBUG] {
        if !xml.contains(&format!("name=\"{required_ch}\"")) {
            return Err(ManifestValidationError::MissingChannel(required_ch));
        }
    }

    // Verify channels carry access="..." SDDL and Debug is disabled by default.
    let mut channel_count = 0usize;
    for line in xml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<channel ") {
            channel_count += 1;
            if !trimmed.contains("access=\"") {
                return Err(ManifestValidationError::MissingChannelAcl);
            }
            if trimmed.contains(&format!("name=\"{CHANNEL_DEBUG}\""))
                && !trimmed.contains("enabled=\"false\"")
            {
                return Err(ManifestValidationError::DebugChannelEnabledByDefault);
            }
        }
    }

    for &field in TEMPLATE_FIELDS {
        if !xml.contains(&format!("<data name=\"{field}\"")) {
            return Err(ManifestValidationError::MissingTemplateField(field));
        }
    }

    // Collect localized string IDs.
    let mut string_ids = BTreeSet::new();
    for line in xml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<string ")
            && let Some(id) = extract_attr(trimmed, "id")
        {
            string_ids.insert(id.to_owned());
        }
    }

    // Collect declared event IDs and verify localized string references.
    let mut declared_ids = BTreeSet::new();
    for line in xml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<event ") {
            if let Some(val_str) = extract_attr(trimmed, "value")
                && let Ok(id) = val_str.parse::<u16>()
                && !declared_ids.insert(id)
            {
                return Err(ManifestValidationError::DuplicateEventId(id));
            }
            if let Some(msg_attr) = extract_attr(trimmed, "message")
                && let Some(inner) = msg_attr
                    .strip_prefix("$(string.")
                    .and_then(|s| s.strip_suffix(')'))
                && !string_ids.contains(inner)
            {
                return Err(ManifestValidationError::MissingLocalizedString(
                    inner.to_owned(),
                ));
            }
        }
    }

    for m in all_event_id_mappings() {
        if !declared_ids.contains(&m.event_id) {
            return Err(ManifestValidationError::MissingEventId(m.event_id));
        }
    }

    Ok(ManifestValidationReport {
        channel_count,
        event_count: declared_ids.len(),
        string_count: string_ids.len(),
    })
}

fn event_symbol(event_type: EventType) -> String {
    let mut sym = String::from("EV_");
    for ch in event_type.as_str().chars() {
        if ch.is_ascii_alphanumeric() {
            sym.push(ch.to_ascii_uppercase());
        } else {
            sym.push('_');
        }
    }
    sym
}

fn extract_attr<'a>(line: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let start = line.find(&needle)? + needle.len();
    let rest = line.get(start..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

pub(crate) fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}
