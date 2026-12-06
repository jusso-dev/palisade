//! Deterministic XML emitter for legacy rule-collection policies and
//! per-collection MDM CSP fragments (#86).

#![forbid(unsafe_code)]

use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, Event};

use crate::native::os_ids::RULECOLL_ROOT_ELEMENT;
use crate::native::rulecoll::ir::{
    RuleCollError, RuleCollection, RuleCollectionPolicy, RuleCollectionRule, RuleCondition,
};

/// Emits a full legacy rule-collection XML document (`Version="1"`).
pub fn emit_xml(policy: &RuleCollectionPolicy) -> Result<String, RuleCollError> {
    let mut buf = Vec::new();
    let mut w = Writer::new_with_indent(&mut buf, b' ', 2);

    let mut root = BytesStart::new(RULECOLL_ROOT_ELEMENT);
    let ver = policy.version.to_string();
    root.push_attribute(("Version", ver.as_str()));
    w.write_event(Event::Start(root))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;

    for col in &policy.collections {
        write_collection(&mut w, col)?;
    }

    w.write_event(Event::End(BytesEnd::new(RULECOLL_ROOT_ELEMENT)))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;

    let mut out = String::from_utf8(buf).map_err(|e| RuleCollError::Xml(e.to_string()))?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Emits a single `<RuleCollection>` XML fragment suitable for an MDM CSP
/// node (#86, #89).
pub fn emit_fragment(collection: &RuleCollection) -> Result<String, RuleCollError> {
    let mut buf = Vec::new();
    let mut w = Writer::new_with_indent(&mut buf, b' ', 2);
    write_collection(&mut w, collection)?;
    let mut out = String::from_utf8(buf).map_err(|e| RuleCollError::Xml(e.to_string()))?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn write_collection(
    w: &mut Writer<&mut Vec<u8>>,
    col: &RuleCollection,
) -> Result<(), RuleCollError> {
    let mut el = BytesStart::new("RuleCollection");
    el.push_attribute(("Type", col.collection_type.as_xml()));
    el.push_attribute(("EnforcementMode", col.enforcement_mode.as_xml()));
    w.write_event(Event::Start(el))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;

    for rule in &col.rules {
        write_rule(w, rule)?;
    }

    // Always emit BOTH ThresholdExtensions and RedstoneExtensions on Exe/Dll (#86).
    if let Some(ext) = col.extensions {
        if !col.collection_type.supports_extensions() {
            return Err(RuleCollError::InvalidValue(format!(
                "RuleCollectionExtensions is only valid on Exe and Dll collections (found on {})",
                col.collection_type.as_xml()
            )));
        }
        w.write_event(Event::Start(BytesStart::new("RuleCollectionExtensions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;

        w.write_event(Event::Start(BytesStart::new("ThresholdExtensions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        let mut svc = BytesStart::new("Services");
        svc.push_attribute(("EnforcementMode", ext.services.as_xml()));
        w.write_event(Event::Empty(svc))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        w.write_event(Event::End(BytesEnd::new("ThresholdExtensions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;

        w.write_event(Event::Start(BytesStart::new("RedstoneExtensions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        let mut sys = BytesStart::new("SystemApps");
        sys.push_attribute(("Allow", ext.system_apps.as_xml()));
        w.write_event(Event::Empty(sys))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        w.write_event(Event::End(BytesEnd::new("RedstoneExtensions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;

        w.write_event(Event::End(BytesEnd::new("RuleCollectionExtensions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;
    }

    w.write_event(Event::End(BytesEnd::new("RuleCollection")))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;
    Ok(())
}

fn write_rule(
    w: &mut Writer<&mut Vec<u8>>,
    rule: &RuleCollectionRule,
) -> Result<(), RuleCollError> {
    let tag = match &rule.condition {
        RuleCondition::Publisher { .. } => "FilePublisherRule",
        RuleCondition::Path { .. } => "FilePathRule",
        RuleCondition::Hash { .. } => "FileHashRule",
    };
    let id_str = rule.id.to_string();
    let mut el = BytesStart::new(tag);
    el.push_attribute(("Id", id_str.as_str()));
    el.push_attribute(("Name", rule.name.as_str()));
    el.push_attribute(("Description", rule.description.as_str()));
    el.push_attribute(("UserOrGroupSid", rule.user_or_group_sid.as_str()));
    el.push_attribute(("Action", rule.action.as_xml()));
    w.write_event(Event::Start(el))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;

    w.write_event(Event::Start(BytesStart::new("Conditions")))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;
    write_condition(w, &rule.condition)?;
    w.write_event(Event::End(BytesEnd::new("Conditions")))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;

    if !rule.exceptions.is_empty() {
        w.write_event(Event::Start(BytesStart::new("Exceptions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        for ex in &rule.exceptions {
            write_condition(w, ex)?;
        }
        w.write_event(Event::End(BytesEnd::new("Exceptions")))
            .map_err(|e| RuleCollError::Xml(e.to_string()))?;
    }

    w.write_event(Event::End(BytesEnd::new(tag)))
        .map_err(|e| RuleCollError::Xml(e.to_string()))?;
    Ok(())
}

fn write_condition(
    w: &mut Writer<&mut Vec<u8>>,
    cond: &RuleCondition,
) -> Result<(), RuleCollError> {
    match cond {
        RuleCondition::Publisher {
            publisher_name,
            product_name,
            binary_name,
            low_section,
            high_section,
        } => {
            let mut el = BytesStart::new("FilePublisherCondition");
            el.push_attribute(("PublisherName", publisher_name.as_str()));
            el.push_attribute(("ProductName", product_name.as_str()));
            el.push_attribute(("BinaryName", binary_name.as_str()));
            w.write_event(Event::Start(el))
                .map_err(|e| RuleCollError::Xml(e.to_string()))?;

            let mut ver = BytesStart::new("BinaryVersionRange");
            ver.push_attribute(("LowSection", low_section.as_str()));
            ver.push_attribute(("HighSection", high_section.as_str()));
            w.write_event(Event::Empty(ver))
                .map_err(|e| RuleCollError::Xml(e.to_string()))?;

            w.write_event(Event::End(BytesEnd::new("FilePublisherCondition")))
                .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        }
        RuleCondition::Path { path } => {
            let mut el = BytesStart::new("FilePathCondition");
            el.push_attribute(("Path", path.as_str()));
            w.write_event(Event::Empty(el))
                .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        }
        RuleCondition::Hash { hashes } => {
            w.write_event(Event::Start(BytesStart::new("FileHashCondition")))
                .map_err(|e| RuleCollError::Xml(e.to_string()))?;
            for h in hashes {
                let mut el = BytesStart::new("FileHash");
                el.push_attribute(("Type", h.algorithm.as_xml()));
                el.push_attribute(("Data", h.data.as_str()));
                if let Some(name) = &h.source_file_name {
                    el.push_attribute(("SourceFileName", name.as_str()));
                }
                let len_s = h.source_file_length.map(|n| n.to_string());
                if let Some(len_str) = len_s.as_deref() {
                    el.push_attribute(("SourceFileLength", len_str));
                }
                w.write_event(Event::Empty(el))
                    .map_err(|e| RuleCollError::Xml(e.to_string()))?;
            }
            w.write_event(Event::End(BytesEnd::new("FileHashCondition")))
                .map_err(|e| RuleCollError::Xml(e.to_string()))?;
        }
    }
    Ok(())
}
