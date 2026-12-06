//! Parser for legacy rule-collection policy XML documents (#86).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::Guid;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::native::ci::xml::decode_xml_bytes;
use crate::native::os_ids::RULECOLL_ROOT_ELEMENT;
use crate::native::rulecoll::ir::{
    CollectionType, EnforcementMode, FileHashEntry, HashAlgorithm, RuleAction, RuleCollError,
    RuleCollection, RuleCollectionExtensions, RuleCollectionPolicy, RuleCollectionRule,
    RuleCondition, ServicesEnforcementMode, SystemAppsAllow,
};

/// Parses a legacy rule-collection policy XML document (or single
/// `<RuleCollection>` fragment) into a [`RuleCollectionPolicy`] (#86).
pub fn parse_xml(input: &[u8]) -> Result<RuleCollectionPolicy, RuleCollError> {
    let text = decode_xml_bytes(input).map_err(|e| RuleCollError::Xml(e.to_string()))?;
    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(true);

    let mut policy = RuleCollectionPolicy::default();
    let mut stack: Vec<String> = Vec::new();
    let mut cur_col: Option<RuleCollection> = None;
    let mut cur_rule: Option<RuleCollectionRule> = None;
    let mut in_exceptions = false;
    let mut cur_pub: Option<(String, String, String, String, String)> = None;
    let mut cur_hashes: Option<Vec<FileHashEntry>> = None;
    let mut cur_ext: Option<RuleCollectionExtensions> = None;
    let mut saw_root = false;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(RuleCollError::Xml(
                    "DOCTYPE declarations are forbidden".into(),
                ));
            }
            Ok(Event::Start(e)) => {
                if stack.len() >= 32 {
                    return Err(RuleCollError::Xml("XML nesting exceeds 32 levels".into()));
                }
                let name = e.local_name().as_ref().to_owned();
                let attrs = collect_attrs(&e)?;
                if stack.is_empty() {
                    if name == RULECOLL_ROOT_ELEMENT {
                        saw_root = true;
                        if let Some(v) = attrs.get("Version") {
                            policy.version = v.parse::<u32>().map_err(|_| {
                                RuleCollError::InvalidValue(format!("invalid Version `{v}`"))
                            })?;
                        }
                    } else if name == "RuleCollection" {
                        saw_root = true;
                        cur_col = Some(open_collection(&attrs)?);
                    } else {
                        return Err(RuleCollError::InvalidValue(format!(
                            "unexpected root element `{name}`"
                        )));
                    }
                } else {
                    handle_open(
                        &name,
                        &attrs,
                        &mut policy,
                        &mut cur_col,
                        &mut cur_rule,
                        &mut in_exceptions,
                        &mut cur_pub,
                        &mut cur_hashes,
                        &mut cur_ext,
                        false,
                    )?;
                }
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let name = e.local_name().as_ref().to_owned();
                let attrs = collect_attrs(&e)?;
                if stack.is_empty() {
                    if name == RULECOLL_ROOT_ELEMENT {
                        saw_root = true;
                        if let Some(v) = attrs.get("Version") {
                            policy.version = v.parse::<u32>().map_err(|_| {
                                RuleCollError::InvalidValue(format!("invalid Version `{v}`"))
                            })?;
                        }
                    } else if name == "RuleCollection" {
                        saw_root = true;
                        policy.collections.push(open_collection(&attrs)?);
                    } else {
                        return Err(RuleCollError::InvalidValue(format!(
                            "unexpected empty root element `{name}`"
                        )));
                    }
                } else {
                    handle_open(
                        &name,
                        &attrs,
                        &mut policy,
                        &mut cur_col,
                        &mut cur_rule,
                        &mut in_exceptions,
                        &mut cur_pub,
                        &mut cur_hashes,
                        &mut cur_ext,
                        true,
                    )?;
                }
            }
            Ok(Event::End(e)) => {
                let name = e.local_name().as_ref().to_owned();
                stack.pop();
                match name.as_str() {
                    "RuleCollection" => {
                        if let Some(col) = cur_col.take() {
                            policy.collections.push(col);
                        }
                    }
                    "FilePublisherRule" | "FilePathRule" | "FileHashRule" => {
                        if let (Some(rule), Some(col)) = (cur_rule.take(), cur_col.as_mut()) {
                            col.rules.push(rule);
                        }
                        in_exceptions = false;
                    }
                    "Exceptions" => {
                        in_exceptions = false;
                    }
                    "FilePublisherCondition" => {
                        if let Some((pub_n, prod_n, bin_n, low, high)) = cur_pub.take() {
                            let cond = RuleCondition::Publisher {
                                publisher_name: pub_n,
                                product_name: prod_n,
                                binary_name: bin_n,
                                low_section: low,
                                high_section: high,
                            };
                            attach_condition(&mut cur_rule, in_exceptions, cond);
                        }
                    }
                    "FileHashCondition" => {
                        if let Some(hashes) = cur_hashes.take() {
                            let cond = RuleCondition::Hash { hashes };
                            attach_condition(&mut cur_rule, in_exceptions, cond);
                        }
                    }
                    "RuleCollectionExtensions" => {
                        if let (Some(ext), Some(col)) = (cur_ext.take(), cur_col.as_mut()) {
                            col.extensions = Some(ext);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(RuleCollError::Xml(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    if !saw_root {
        return Err(RuleCollError::InvalidValue(
            "empty rule-collection XML".into(),
        ));
    }
    Ok(policy)
}

#[allow(clippy::too_many_arguments)]
fn handle_open(
    name: &str,
    attrs: &BTreeMap<String, String>,
    policy: &mut RuleCollectionPolicy,
    cur_col: &mut Option<RuleCollection>,
    cur_rule: &mut Option<RuleCollectionRule>,
    in_exceptions: &mut bool,
    cur_pub: &mut Option<(String, String, String, String, String)>,
    cur_hashes: &mut Option<Vec<FileHashEntry>>,
    cur_ext: &mut Option<RuleCollectionExtensions>,
    is_empty: bool,
) -> Result<(), RuleCollError> {
    match name {
        "RuleCollection" => {
            let col = open_collection(attrs)?;
            if is_empty {
                policy.collections.push(col);
            } else {
                *cur_col = Some(col);
            }
        }
        "PolicyExtensions" => {
            policy.policy_extensions.push("<PolicyExtensions/>".into());
        }
        "FilePublisherRule" | "FilePathRule" | "FileHashRule" => {
            let id = Guid::parse_lenient(&req(attrs, "Id", name)?)
                .map_err(|_| RuleCollError::InvalidValue(format!("{name} has invalid GUID @Id")))?;
            let rname = req(attrs, "Name", name)?;
            let desc = attrs.get("Description").cloned().unwrap_or_default();
            let sid = req(attrs, "UserOrGroupSid", name)?;
            let action = RuleAction::from_xml(&req(attrs, "Action", name)?).ok_or_else(|| {
                RuleCollError::InvalidValue(format!("{name} has invalid @Action"))
            })?;
            let placeholder = match name {
                "FilePublisherRule" => RuleCondition::Publisher {
                    publisher_name: String::new(),
                    product_name: String::new(),
                    binary_name: String::new(),
                    low_section: "*".into(),
                    high_section: "*".into(),
                },
                "FilePathRule" => RuleCondition::Path {
                    path: String::new(),
                },
                _ => RuleCondition::Hash { hashes: Vec::new() },
            };
            let rule = RuleCollectionRule {
                id,
                name: rname,
                description: desc,
                user_or_group_sid: sid,
                action,
                condition: placeholder,
                exceptions: Vec::new(),
                backref: None,
            };
            if is_empty {
                if let Some(col) = cur_col.as_mut() {
                    col.rules.push(rule);
                }
            } else {
                *cur_rule = Some(rule);
            }
        }
        "Exceptions" if !is_empty => {
            *in_exceptions = true;
        }
        "FilePublisherCondition" => {
            let pub_n = req(attrs, "PublisherName", name)?;
            let prod_n = req(attrs, "ProductName", name)?;
            let bin_n = req(attrs, "BinaryName", name)?;
            if is_empty {
                attach_condition(
                    cur_rule,
                    *in_exceptions,
                    RuleCondition::Publisher {
                        publisher_name: pub_n,
                        product_name: prod_n,
                        binary_name: bin_n,
                        low_section: "*".into(),
                        high_section: "*".into(),
                    },
                );
            } else {
                *cur_pub = Some((pub_n, prod_n, bin_n, "*".into(), "*".into()));
            }
        }
        "BinaryVersionRange" => {
            if let Some((_, _, _, low, high)) = cur_pub.as_mut() {
                if let Some(l) = attrs.get("LowSection") {
                    *low = l.clone();
                }
                if let Some(h) = attrs.get("HighSection") {
                    *high = h.clone();
                }
            }
        }
        "FilePathCondition" => {
            let path = req(attrs, "Path", name)?;
            attach_condition(cur_rule, *in_exceptions, RuleCondition::Path { path });
        }
        "FileHashCondition" => {
            if is_empty {
                attach_condition(
                    cur_rule,
                    *in_exceptions,
                    RuleCondition::Hash { hashes: Vec::new() },
                );
            } else {
                *cur_hashes = Some(Vec::new());
            }
        }
        "FileHash" => {
            let alg = HashAlgorithm::from_xml(&req(attrs, "Type", name)?)
                .ok_or_else(|| RuleCollError::InvalidValue("unknown FileHash @Type".into()))?;
            let data = req(attrs, "Data", name)?;
            let source_file_name = attrs.get("SourceFileName").cloned();
            let source_file_length = attrs
                .get("SourceFileLength")
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|_| RuleCollError::InvalidValue("invalid SourceFileLength".into()))
                })
                .transpose()?;
            if let Some(list) = cur_hashes.as_mut() {
                list.push(FileHashEntry {
                    algorithm: alg,
                    data,
                    source_file_name,
                    source_file_length,
                });
            }
        }
        "RuleCollectionExtensions" if !is_empty => {
            *cur_ext = Some(RuleCollectionExtensions::default());
        }
        "Services" => {
            if let Some(ext) = cur_ext.as_mut()
                && let Some(m) = attrs.get("EnforcementMode")
            {
                ext.services = ServicesEnforcementMode::from_xml(m).ok_or_else(|| {
                    RuleCollError::InvalidValue(format!("invalid Services EnforcementMode `{m}`"))
                })?;
            }
        }
        "SystemApps" => {
            if let Some(ext) = cur_ext.as_mut()
                && let Some(a) = attrs.get("Allow")
            {
                ext.system_apps = SystemAppsAllow::from_xml(a).ok_or_else(|| {
                    RuleCollError::InvalidValue(format!("invalid SystemApps Allow `{a}`"))
                })?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn attach_condition(
    cur_rule: &mut Option<RuleCollectionRule>,
    in_exceptions: bool,
    cond: RuleCondition,
) {
    if let Some(rule) = cur_rule.as_mut() {
        if in_exceptions {
            rule.exceptions.push(cond);
        } else {
            rule.condition = cond;
        }
    }
}

fn open_collection(attrs: &BTreeMap<String, String>) -> Result<RuleCollection, RuleCollError> {
    let ct = CollectionType::from_xml(&req(attrs, "Type", "RuleCollection")?)
        .ok_or_else(|| RuleCollError::InvalidValue("unknown RuleCollection @Type".into()))?;
    let mode = EnforcementMode::from_xml(&req(attrs, "EnforcementMode", "RuleCollection")?)
        .ok_or_else(|| {
            RuleCollError::InvalidValue("unknown RuleCollection @EnforcementMode".into())
        })?;
    Ok(RuleCollection {
        collection_type: ct,
        enforcement_mode: mode,
        rules: Vec::new(),
        extensions: None,
    })
}

fn collect_attrs(e: &BytesStart<'_>) -> Result<BTreeMap<String, String>, RuleCollError> {
    let mut out = BTreeMap::new();
    for a in e.attributes() {
        let a = a.map_err(|err| RuleCollError::Xml(err.to_string()))?;
        let key = a.key.as_ref().to_owned();
        let val = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|err| RuleCollError::Xml(err.to_string()))?
            .into_owned();
        out.insert(key, val);
    }
    Ok(out)
}

fn req(attrs: &BTreeMap<String, String>, key: &str, elem: &str) -> Result<String, RuleCollError> {
    attrs
        .get(key)
        .cloned()
        .ok_or_else(|| RuleCollError::InvalidValue(format!("<{elem}> missing attribute @{key}")))
}
