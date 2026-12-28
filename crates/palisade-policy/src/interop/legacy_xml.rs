//! Import of the OS-native legacy rule-collection policy (#194).
//!
//! Each collection's rules become rules of a rule set per collection and
//! action, with the collection's object types; the collection's
//! enforcement mode becomes the per-type mode. Publisher, path and hash
//! conditions become signer, path and hash criteria, exceptions become a
//! `not`, and the rule's user or group SID becomes a principal condition.
//! It is the inverse of [`crate::native::rulecoll::translate_to_rulecoll`].

use std::collections::BTreeMap;

use palisade_core::ObjectType;

use super::ci_xml::native_path;
use super::{
    DraftBuilder, DraftRule, Fidelity, ImportError, ImportOptions, ImportOutcome,
    NativePolicyCarry, SCRIPT_TYPES, SourceFormat, sha256_hex,
};
use crate::model::{
    Action, Criterion, Field, Match, Mode, Operator, RuleSetKind, SignerOptions, SubjectComponent,
};
use crate::native::ci::translate::parse_flexible_version;
use crate::native::rulecoll::{
    CollectionType, EnforcementMode, HashAlgorithm, RuleAction, RuleCollection, RuleCollectionRule,
    RuleCondition, parse_xml,
};

/// The SID of everyone.
const EVERYONE_SID: &str = "S-1-1-0";

/// User-writable folders under the Windows directory that a path allow of
/// the whole directory lets users run code from (PAL2001).
const WRITABLE_WINDIR_HINTS: &[&str] = &["%WINDIR%\\*", "%WINDIR%\\**", "%SYSTEMROOT%\\*"];

/// Imports a legacy rule-collection policy XML (a whole policy or one
/// `RuleCollection`).
///
/// # Errors
///
/// Returns [`ImportError`] if the source cannot be parsed or the draft
/// cannot be made valid.
pub fn import(bytes: &[u8], opts: &ImportOptions) -> Result<ImportOutcome, ImportError> {
    let policy = parse_xml(bytes).map_err(|e| ImportError::Parse(e.to_string()))?;
    let sha = sha256_hex(bytes);
    let mut b = DraftBuilder::new(
        opts,
        SourceFormat::LegacyXml,
        format!("legacy:{sha}"),
        "Imported legacy rule-collection policy",
    );
    b.report.source_sha256.push(sha);
    let mut carry = NativePolicyCarry {
        source_format: "legacy_xml".to_owned(),
        ..NativePolicyCarry::default()
    };

    let mut any_enforced = false;
    let mut any_audit = false;
    for col in &policy.collections {
        let ct = col.collection_type.as_xml();
        let mode = match col.enforcement_mode {
            EnforcementMode::Enabled => Some(Mode::Enforce),
            EnforcementMode::AuditOnly => Some(Mode::Audit),
            EnforcementMode::NotConfigured if !col.rules.is_empty() => {
                b.report.push(
                    "collection",
                    ct,
                    Fidelity::Approximated,
                    "NotConfigured with rules: the OS still enforces them, so the collection is imported as enforced",
                );
                Some(Mode::Enforce)
            }
            EnforcementMode::NotConfigured => {
                b.report.push(
                    "collection",
                    ct,
                    Fidelity::Informational,
                    "empty NotConfigured collection: when policies are merged it does not override another policy's mode for this collection; not imported",
                );
                None
            }
        };
        carry.collection_settings.insert(
            format!("{ct}/EnforcementMode"),
            col.enforcement_mode.as_xml().to_owned(),
        );
        if let Some(ext) = &col.extensions {
            carry
                .collection_settings
                .insert(format!("{ct}/Services"), ext.services.as_xml().to_owned());
            carry.collection_settings.insert(
                format!("{ct}/SystemApps"),
                ext.system_apps.as_xml().to_owned(),
            );
            b.report.push(
                "collection_extensions",
                ct,
                Fidelity::Informational,
                format!(
                    "Services enforcement `{}` and system apps `{}` recorded as compile settings",
                    ext.services.as_xml(),
                    ext.system_apps.as_xml()
                ),
            );
        }
        let types = collection_types(col.collection_type);
        if col.collection_type == CollectionType::ManagedInstaller {
            for r in &col.rules {
                b.report.push(
                    "rule",
                    format!("{ct} {}", r.id.to_braced_upper()),
                    Fidelity::Unsupported,
                    "managed-installer rules designate trusted installers; express them as `trust_source` rules with the folders they install to (#114)",
                );
            }
            continue;
        }
        if let Some(m) = mode {
            any_enforced |= m == Mode::Enforce;
            any_audit |= m == Mode::Audit;
            b.report.push(
                "collection",
                ct,
                Fidelity::Mapped,
                format!(
                    "{} becomes the mode of {}",
                    col.enforcement_mode.as_xml(),
                    types
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
            for t in &types {
                b.set_type_mode(*t, m);
            }
        }
        for r in &col.rules {
            import_rule(&mut b, col, r, &types);
        }
    }
    // Collections not in the source keep the policy's mode: the weakest
    // that a configured collection has, so nothing is enforced that the
    // source did not enforce.
    b.set_mode(if any_enforced && !any_audit {
        Mode::Enforce
    } else {
        Mode::Audit
    });
    for ext in &policy.policy_extensions {
        let name: String = ext.chars().take(64).collect();
        carry.opaque_elements.push(name);
    }
    if !policy.policy_extensions.is_empty() {
        b.report.push(
            "policy_extensions",
            "PolicyExtensions",
            Fidelity::Informational,
            "kept as compile settings",
        );
    }
    if b.forces_audit() && any_enforced {
        b.report.push(
            "collection",
            "mode",
            Fidelity::Informational,
            "the source enforces; the draft is in `audit` until it is promoted",
        );
    }
    b.carry_over.policies.push(carry);
    b.finish()
}

/// The object types of a collection.
fn collection_types(ct: CollectionType) -> Vec<ObjectType> {
    match ct {
        CollectionType::Exe | CollectionType::ManagedInstaller => vec![ObjectType::Executable],
        CollectionType::Dll => vec![ObjectType::Library],
        CollectionType::Script => SCRIPT_TYPES.to_vec(),
        CollectionType::Msi => vec![ObjectType::Installer],
        CollectionType::Appx => vec![ObjectType::PackagedApp],
    }
}

fn crit(field: Field, op: Operator, values: Vec<String>) -> Match {
    Match::Criterion(Criterion::new(field, op, values))
}

fn all(mut nodes: Vec<Match>) -> Match {
    if nodes.len() == 1 {
        nodes.pop().unwrap_or(Match::All(Vec::new()))
    } else {
        Match::All(nodes)
    }
}

fn any(mut nodes: Vec<Match>) -> Match {
    if nodes.len() == 1 {
        nodes.pop().unwrap_or(Match::Any(Vec::new()))
    } else {
        Match::Any(nodes)
    }
}

/// What one condition became.
struct Cond {
    tree: Match,
    notes: Vec<String>,
    /// Compared more loosely than the source.
    approximated: bool,
    /// Matches every signed file (publisher `*`).
    any_publisher: bool,
}

/// Parses an X.500 distinguished name in the legacy form
/// (`O=..., L=..., S=..., C=...`), honouring quoted values.
pub(crate) fn parse_dn(dn: &str) -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut parts = Vec::new();
    let (mut cur, mut quoted) = (String::new(), false);
    for c in dn.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            ',' if !quoted => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if quoted {
        return None;
    }
    parts.push(cur);
    for p in parts {
        let (k, v) = p.split_once('=')?;
        let k = k.trim().to_ascii_uppercase();
        let v = v.trim().trim_matches('"').trim();
        if k.is_empty()
            || v.is_empty()
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        {
            return None;
        }
        out.entry(k).or_insert_with(|| v.to_owned());
    }
    Some(out)
}

/// The signer criterion of a legacy publisher DN, and a note when it is
/// compared by fewer attributes than the source (an approximation).
///
/// The leaf's common name is compared when the DN has one, otherwise its
/// organisation; the locality, state and country are not facts Palisade
/// compares, so a rule that names them is approximated.
pub(crate) fn publisher_criterion(dn: &str) -> Result<(Match, Option<String>), String> {
    if dn == "*" {
        return Ok((
            crit(
                Field::SignerPublisher,
                Operator::Wildcard,
                vec!["*".to_owned()],
            ),
            None,
        ));
    }
    if !dn.contains('=') {
        return Ok((
            crit(
                Field::SignerPublisher,
                Operator::Equals,
                vec![dn.to_owned()],
            ),
            None,
        ));
    }
    let parts =
        parse_dn(dn).ok_or_else(|| format!("publisher `{dn}` is not a distinguished name"))?;
    let (component, value) = if let Some(cn) = parts.get("CN") {
        (SubjectComponent::Cn, cn.clone())
    } else if let Some(o) = parts.get("O") {
        (SubjectComponent::O, o.clone())
    } else {
        return Err(format!("publisher `{dn}` has neither CN nor O"));
    };
    let dropped: Vec<&str> = parts
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "CN" | "O") && *k != component_key(component))
        .collect();
    let mut c = Criterion::new(Field::SignerPublisher, Operator::Equals, [value]);
    if component != SubjectComponent::Cn {
        c.signer = Some(Box::new(SignerOptions {
            component: Some(component),
            ..SignerOptions::default()
        }));
    }
    let mut not_compared: Vec<&str> = dropped;
    if component == SubjectComponent::Cn && parts.contains_key("O") {
        not_compared.insert(0, "O");
    }
    let note = (!not_compared.is_empty()).then(|| {
        format!(
            "publisher compared by {} only; {} of the DN not compared",
            component_key(component),
            not_compared.join(", ")
        )
    });
    Ok((Match::Criterion(c), note))
}

const fn component_key(c: SubjectComponent) -> &'static str {
    match c {
        SubjectComponent::Cn => "CN",
        SubjectComponent::O => "O",
        SubjectComponent::FullDn => "DN",
    }
}

fn condition(ct: CollectionType, cond: &RuleCondition) -> Result<Cond, String> {
    match cond {
        RuleCondition::Publisher {
            publisher_name,
            product_name,
            binary_name,
            low_section,
            high_section,
        } => {
            let (p, note) = publisher_criterion(publisher_name)?;
            let mut approximated = note.is_some();
            let mut notes: Vec<String> = note.into_iter().collect();
            let mut parts = vec![p];
            if product_name != "*" {
                if ct == CollectionType::Appx {
                    parts.push(crit(
                        Field::PackageFamilyName,
                        Operator::Wildcard,
                        vec![format!("{product_name}_*")],
                    ));
                    notes.push("package name compared as the family name's prefix".to_owned());
                    approximated = true;
                } else {
                    let op = if product_name.contains(['*', '?']) {
                        Operator::Wildcard
                    } else {
                        Operator::Equals
                    };
                    parts.push(crit(Field::MetaProductName, op, vec![product_name.clone()]));
                }
            }
            if !matches!(binary_name.as_str(), "*" | "?") {
                let op = if binary_name.contains(['*', '?']) {
                    Operator::Wildcard
                } else {
                    Operator::Equals
                };
                parts.push(crit(
                    Field::MetaOriginalFilename,
                    op,
                    vec![binary_name.clone()],
                ));
            }
            let ver = |s: &str| -> Result<Option<String>, String> {
                if s == "*" || s.is_empty() {
                    Ok(None)
                } else {
                    parse_flexible_version(s)
                        .map(|v| Some(v.to_string()))
                        .ok_or_else(|| format!("version `{s}` is not a version"))
                }
            };
            match (ver(low_section)?, ver(high_section)?) {
                (Some(lo), Some(hi)) => {
                    parts.push(crit(
                        Field::MetaFileVersion,
                        Operator::VersionBetween,
                        vec![lo, hi],
                    ));
                }
                (Some(lo), None) => {
                    parts.push(crit(Field::MetaFileVersion, Operator::VersionGe, vec![lo]));
                }
                (None, Some(hi)) => {
                    parts.push(crit(Field::MetaFileVersion, Operator::VersionLe, vec![hi]));
                }
                (None, None) => {}
            }
            let any_publisher = publisher_name == "*";
            if any_publisher {
                notes.push("any publisher".to_owned());
            }
            Ok(Cond {
                tree: all(parts),
                notes,
                approximated,
                any_publisher,
            })
        }
        RuleCondition::Path { path } => {
            let (op, value) = native_path(path);
            Ok(Cond {
                tree: crit(Field::PathFull, op, vec![value]),
                notes: Vec::new(),
                approximated: false,
                any_publisher: false,
            })
        }
        RuleCondition::Hash { hashes } => {
            let mut by_field: BTreeMap<Field, Vec<String>> = BTreeMap::new();
            let mut notes = Vec::new();
            for h in hashes {
                let field = match h.algorithm {
                    HashAlgorithm::Sha256 => Field::HashAuthenticodeSha256,
                    HashAlgorithm::Sha256Flat => Field::HashSha256,
                    HashAlgorithm::Sha1 => Field::HashSha1,
                };
                let data = h.data.trim();
                let hex = data
                    .strip_prefix("0x")
                    .or_else(|| data.strip_prefix("0X"))
                    .unwrap_or(data)
                    .to_ascii_lowercase();
                let vals = by_field.entry(field).or_default();
                if !vals.contains(&hex) {
                    vals.push(hex);
                }
                if let Some(name) = &h.source_file_name {
                    notes.push(match h.source_file_length {
                        Some(len) => format!("{name} ({len} bytes)"),
                        None => name.clone(),
                    });
                }
            }
            if by_field.is_empty() {
                return Err("hash condition without hashes".to_owned());
            }
            let max = crate::model::limits::MAX_VALUES_PER_CRITERION;
            let mut nodes = Vec::new();
            for (field, values) in by_field {
                for chunk in values.chunks(max) {
                    nodes.push(crit(field, Operator::Equals, chunk.to_vec()));
                }
            }
            Ok(Cond {
                tree: any(nodes),
                notes,
                approximated: false,
                any_publisher: false,
            })
        }
    }
}

/// Whether a publisher condition also names a product, package or file.
fn names_product_or_file(tree: &Match) -> bool {
    let mut stack = vec![tree];
    while let Some(n) = stack.pop() {
        match n {
            Match::Criterion(c) => {
                if matches!(
                    c.field,
                    Field::MetaProductName | Field::MetaOriginalFilename | Field::PackageFamilyName
                ) {
                    return true;
                }
            }
            other => stack.extend(other.children()),
        }
    }
    false
}

/// The principal condition of a rule's SID, or `None` for everyone.
fn principal(sid: &str) -> Option<Match> {
    if sid.eq_ignore_ascii_case(EVERYONE_SID) {
        return None;
    }
    Some(Match::Any(vec![
        crit(Field::UserSid, Operator::Equals, vec![sid.to_owned()]),
        crit(Field::UserGroups, Operator::MemberOf, vec![sid.to_owned()]),
    ]))
}

fn import_rule(
    b: &mut DraftBuilder,
    col: &RuleCollection,
    r: &RuleCollectionRule,
    types: &[ObjectType],
) {
    let ct = col.collection_type;
    let guid = r.id.to_braced_upper();
    let src = format!("{} {guid}", ct.as_xml());
    let kind = match &r.condition {
        RuleCondition::Publisher { .. } => "FilePublisherRule",
        RuleCondition::Path { .. } => "FilePathRule",
        RuleCondition::Hash { .. } => "FileHashRule",
    };
    let main = match condition(ct, &r.condition) {
        Ok(c) => c,
        Err(why) => {
            b.report.push(kind, src, Fidelity::Unsupported, why);
            return;
        }
    };
    let is_deny = r.action == RuleAction::Deny;
    let mut notes = main.notes;
    let mut approximated = main.approximated;
    // An allow of any publisher with no product or file name lets every
    // signed file run; an approximated publisher allow drops DN attributes
    // (such as O, L, S, C) or loosens an Appx package name to a prefix and
    // therefore matches more than the source: import both disabled for review.
    let mut widened = !is_deny
        && ((main.any_publisher && !names_product_or_file(&main.tree)) || main.approximated);
    let mut parts = vec![main.tree];
    if let Some(p) = principal(&r.user_or_group_sid) {
        parts.push(p);
        notes.push(format!(
            "applies to `{}` (user or group SID; resolve it to a name with the directory connector)",
            r.user_or_group_sid
        ));
    }
    if !r.exceptions.is_empty() {
        let mut ex = Vec::new();
        for e in &r.exceptions {
            match condition(ct, e) {
                Ok(c) => {
                    // A looser exception takes more out of the rule: an
                    // allow gets narrower, a deny blocks less.
                    if c.approximated {
                        approximated = true;
                        notes.push(
                            "an exception is compared more loosely than the source".to_owned(),
                        );
                    }
                    ex.push(c.tree);
                }
                Err(why) => {
                    approximated = true;
                    notes.push(format!("exception dropped: {why}"));
                    widened |= !is_deny;
                }
            }
        }
        if !ex.is_empty() {
            notes.push(format!("{} exception(s) as `not`", ex.len()));
            parts.push(Match::Not(Box::new(any(ex))));
        }
    }
    let mut rule = DraftRule::new(
        format!("legacy:{}:{guid}", ct.as_xml()),
        &r.name,
        all(parts),
        if is_deny {
            Action::deny()
        } else {
            Action::Allow {}
        },
    );
    rule.object_types = types.to_vec();
    if !r.description.is_empty() {
        rule.description = Some(r.description.clone());
    }
    rule.tags.push(format!("native-id:{guid}"));
    rule.tags.push(format!("native-collection:{}", ct.as_xml()));
    let mut fidelity = if approximated {
        Fidelity::Approximated
    } else {
        Fidelity::Mapped
    };
    let mut detail = kind.to_owned();
    if !notes.is_empty() {
        detail.push_str(": ");
        detail.push_str(&notes.join("; "));
    }
    if widened {
        rule.enabled = false;
        fidelity = Fidelity::Approximated;
        detail.push_str("; imported disabled because it would match more than the source");
    }
    let item = b.report.push(kind, src.clone(), fidelity, detail);
    rule.items.push(item);
    if let RuleCondition::Path { path } = &r.condition
        && !is_deny
        && WRITABLE_WINDIR_HINTS
            .iter()
            .any(|h| path.eq_ignore_ascii_case(h))
    {
        let i = b.report.push(
            kind,
            src,
            Fidelity::Informational,
            "allows the whole Windows directory, which has user-writable subfolders; exclude them (lint PAL2001)",
        );
        if let Some(item) = b.report.items.get_mut(i) {
            item.lints.push("PAL2001".to_owned());
        }
        rule.items.push(i);
    }
    let (key, name, set_kind) = if is_deny {
        (
            format!("{}:deny", ct.as_xml()),
            format!("{} rules - deny", ct.as_xml()),
            RuleSetKind::Blocklist,
        )
    } else {
        (
            format!("{}:allow", ct.as_xml()),
            format!("{} rules - allow", ct.as_xml()),
            RuleSetKind::Allowlist,
        )
    };
    b.add_rule(&key, &name, set_kind, rule);
    b.describe_set(
        &key,
        Some(format!(
            "Imported from the legacy rule-collection policy's {} collection ({}).",
            ct.as_xml(),
            col.enforcement_mode.as_xml()
        )),
        &[format!("native-collection:{}", ct.as_xml())],
    );
}
