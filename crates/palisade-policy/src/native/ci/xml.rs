//! Code integrity policy XML emitter, parser, structural/referential validator
//! and merge helper (#82).
//!
//! Uses `quick-xml` directly for exact schema element ordering and deterministic
//! byte-stable output.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::Guid;
use palisade_core::codeintegrity::{
    HvciOptions, LEGACY_ENTERPRISE_POLICY_TYPE_ID, PLATFORM_ID, RuleOption, VersionEx,
    reserved_guid_reason,
};
use quick_xml::events::{BytesComment, BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use serde::{Deserialize, Serialize};

use crate::native::ci::ir::{
    AllowedSigner, AppIdTag, AppIdTags, AppSetting, CertRoot, CiPolicy, DeniedSigner, Eku,
    FileRule, FileRuleKind, Macro, OpaqueXmlElement, Origin, PolicyFormat, PolicyType, Setting,
    SettingValue, Signer, SignerSet, SigningScenario,
};
use crate::native::os_ids::SIPOLICY_XML_NS;
use crate::native::{hex_decode, hex_encode_upper};

/// Maximum XML document size accepted by [`parse_xml`] (32 MiB).
pub const MAX_XML_BYTES: usize = 32 * 1024 * 1024;
/// Maximum XML nesting depth accepted by [`parse_xml`].
pub const MAX_XML_DEPTH: usize = 32;
/// Maximum number of `<AppSettings>` entries accepted by [`parse_xml`].
const MAX_XML_APP_SETTINGS: usize = 250_000;

/// Character encoding for [`emit_xml`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XmlEncoding {
    /// UTF-8 without BOM (default).
    #[default]
    Utf8,
    /// UTF-16LE with BOM (`0xFF 0xFE`), preferred by some OS tools.
    Utf16Le,
}

/// Line ending style for [`emit_xml`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LineEnding {
    /// Unix LF (`\n`).
    #[default]
    Lf,
    /// Windows CRLF (`\r\n`).
    Crlf,
}

/// Options controlling [`emit_xml`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XmlEmitOptions {
    /// Output encoding (UTF-8 or UTF-16LE with BOM).
    pub encoding: XmlEncoding,
    /// Output line ending (LF or CRLF).
    pub line_ending: LineEnding,
    /// Emit `<!-- palisade: rule=<id> source=<policy@version> -->` comments.
    pub annotate: bool,
    /// Prune unused signers and EKUs before emitting.
    pub prune_unused: bool,
    /// Allow unsupported/reserved options to be emitted.
    pub allow_unsupported_options: bool,
}

/// Severity of a finding returned by [`validate_xml_ir`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationSeverity {
    /// Blocks emission / invalid schema or broken reference.
    Error,
    /// Non-fatal lint warning (e.g. unused signer or EKU).
    Warning,
}

/// One structural or referential integrity issue found in a [`CiPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlValidationIssue {
    /// Error or warning.
    pub severity: ValidationSeverity,
    /// Stable short machine code.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
}

impl XmlValidationIssue {
    fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: ValidationSeverity::Error,
            code,
            message: message.into(),
        }
    }

    fn warning(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: ValidationSeverity::Warning,
            code,
            message: message.into(),
        }
    }
}

/// Error returned by [`emit_xml`], [`parse_xml`], or [`merge_policies`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XmlError {
    /// Validation failed prior to emitting XML.
    Validation(Vec<XmlValidationIssue>),
    /// Input exceeded size or nesting limits.
    LimitExceeded(&'static str),
    /// Malformed XML syntax or disallowed DTD/entity construct.
    Syntax(String),
    /// Invalid or missing value in an XML element or attribute.
    InvalidValue(String),
    /// Cannot merge an empty slice of policies.
    EmptyMerge,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(issues) => {
                write!(
                    f,
                    "code integrity XML validation failed ({} issue(s)): ",
                    issues.len()
                )?;
                for (i, issue) in issues.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "[{}] {}", issue.code, issue.message)?;
                }
                Ok(())
            }
            Self::LimitExceeded(msg) => write!(f, "XML limit exceeded: {msg}"),
            Self::Syntax(msg) => write!(f, "XML syntax error: {msg}"),
            Self::InvalidValue(msg) => write!(f, "invalid XML value: {msg}"),
            Self::EmptyMerge => f.write_str("cannot merge zero code integrity policies"),
        }
    }
}

impl std::error::Error for XmlError {}

/// Runs full structural, value, and referential-integrity validation on a
/// [`CiPolicy`] (#82).
#[must_use]
pub fn validate_xml_ir(policy: &CiPolicy) -> Vec<XmlValidationIssue> {
    let mut issues = Vec::new();

    if policy.format == PolicyFormat::Multiple
        && let Some(reason) = reserved_guid_reason(policy.policy_id)
    {
        issues.push(XmlValidationIssue::error(
            "reserved_policy_guid",
            format!(
                "PolicyID {} is reserved ({reason})",
                policy.policy_id.to_braced_upper()
            ),
        ));
    }

    if !policy.hvci_options.is_valid() {
        issues.push(XmlValidationIssue::error(
            "invalid_hvci_options",
            format!(
                "HvciOptions value {} exceeds maximum valid bitmask 15",
                policy.hvci_options.bits()
            ),
        ));
    }

    // Check unique IDs across EKUs, FileRules, Signers, Scenarios, Macros.
    let mut eku_ids = BTreeSet::new();
    for eku in &policy.ekus {
        if !eku_ids.insert(eku.id.as_str()) {
            issues.push(XmlValidationIssue::error(
                "duplicate_id",
                format!("duplicate EKU ID `{}`", eku.id),
            ));
        }
        if eku.value_hex.is_empty() || hex_decode(&eku.value_hex).is_err() {
            issues.push(XmlValidationIssue::error(
                "invalid_eku_hex",
                format!("EKU `{}` has invalid hex value `{}`", eku.id, eku.value_hex),
            ));
        }
    }

    let mut macro_ids = BTreeSet::new();
    for m in &policy.macros {
        if !macro_ids.insert(m.id.as_str()) {
            issues.push(XmlValidationIssue::error(
                "duplicate_id",
                format!("duplicate Macro ID `{}`", m.id),
            ));
        }
        if m.value.contains("$(") {
            issues.push(XmlValidationIssue::error(
                "nested_macro",
                format!("Macro `{}` value must not reference other macros", m.id),
            ));
        }
    }

    let mut rule_kinds: BTreeMap<&str, FileRuleKind> = BTreeMap::new();
    for fr in &policy.file_rules {
        if rule_kinds.insert(fr.id.as_str(), fr.kind).is_some() {
            issues.push(XmlValidationIssue::error(
                "duplicate_id",
                format!("duplicate FileRule ID `{}`", fr.id),
            ));
        }
        if let Some(hash) = &fr.hash {
            match hex_decode(hash) {
                Ok(bytes) if matches!(bytes.len(), 20 | 32 | 48) => {}
                Ok(bytes) => {
                    issues.push(XmlValidationIssue::error(
                        "invalid_hash_length",
                        format!(
                            "FileRule `{}` Hash has {} bytes (expected 20, 32, or 48)",
                            fr.id,
                            bytes.len()
                        ),
                    ));
                }
                Err(_) => {
                    issues.push(XmlValidationIssue::error(
                        "invalid_hash_hex",
                        format!(
                            "FileRule `{}` Hash `{hash}` is not valid even-length hex",
                            fr.id
                        ),
                    ));
                }
            }
        }
        if let Some(app_ids) = &fr.app_ids {
            for macro_name in extract_macro_refs(app_ids) {
                if !macro_ids.contains(macro_name) {
                    issues.push(XmlValidationIssue::error(
                        "dangling_macro_ref",
                        format!(
                            "FileRule `{}` references undefined macro `$({macro_name})`",
                            fr.id
                        ),
                    ));
                }
            }
        }
    }

    let mut signer_ids = BTreeSet::new();
    let mut used_ekus = BTreeSet::new();
    let mut used_file_attribs = BTreeSet::new();
    for signer in &policy.signers {
        if !signer_ids.insert(signer.id.as_str()) {
            issues.push(XmlValidationIssue::error(
                "duplicate_id",
                format!("duplicate Signer ID `{}`", signer.id),
            ));
        }
        if let Some(ts) = &signer.sign_time_after
            && !is_valid_utc_datetime(ts)
        {
            issues.push(XmlValidationIssue::error(
                "invalid_sign_time_after",
                format!(
                    "Signer `{}` SignTimeAfter `{ts}` must be a UTC xs:dateTime ending in `Z`",
                    signer.id
                ),
            ));
        }
        if let CertRoot::Tbs(hex_str) = &signer.cert_root {
            match hex_decode(hex_str) {
                Ok(bytes) if matches!(bytes.len(), 20 | 32 | 48) => {}
                _ => {
                    issues.push(XmlValidationIssue::error(
                        "invalid_cert_root",
                        format!(
                            "Signer `{}` CertRoot TBS `{hex_str}` must be valid 20/32/48-byte hex",
                            signer.id
                        ),
                    ));
                }
            }
        }
        for eku_ref in &signer.cert_ekus {
            if !eku_ids.contains(eku_ref.as_str()) {
                issues.push(XmlValidationIssue::error(
                    "dangling_eku_ref",
                    format!("Signer `{}` references missing EKU `{eku_ref}`", signer.id),
                ));
            } else {
                used_ekus.insert(eku_ref.as_str());
            }
        }
        for fa_ref in &signer.file_attrib_refs {
            match rule_kinds.get(fa_ref.as_str()) {
                Some(FileRuleKind::FileAttrib) => {
                    used_file_attribs.insert(fa_ref.as_str());
                }
                Some(other) => {
                    issues.push(XmlValidationIssue::error(
                        "wrong_file_attrib_ref",
                        format!(
                            "Signer `{}` FileAttribRef `{fa_ref}` points to a {:?} instead of FileAttrib",
                            signer.id, other
                        ),
                    ));
                }
                None => {
                    issues.push(XmlValidationIssue::error(
                        "dangling_file_attrib_ref",
                        format!(
                            "Signer `{}` references missing FileAttrib `{fa_ref}`",
                            signer.id
                        ),
                    ));
                }
            }
        }
    }

    let mut scenario_ids = BTreeSet::new();
    let mut used_signers = BTreeSet::new();
    for sc in &policy.scenarios {
        if !scenario_ids.insert(sc.id.as_str()) {
            issues.push(XmlValidationIssue::error(
                "duplicate_id",
                format!("duplicate SigningScenario ID `{}`", sc.id),
            ));
        }
        if !matches!(sc.value, 12 | 131) {
            issues.push(XmlValidationIssue::error(
                "invalid_scenario_value",
                format!(
                    "SigningScenario `{}` has invalid Value {} (expected 131 or 12)",
                    sc.id, sc.value
                ),
            ));
        }
        for set in [
            &sc.product_signers,
            &sc.test_signers,
            &sc.test_signing_signers,
        ] {
            for allowed in &set.allowed_signers {
                if !signer_ids.contains(allowed.signer_id.as_str()) {
                    issues.push(XmlValidationIssue::error(
                        "dangling_signer_ref",
                        format!(
                            "SigningScenario `{}` AllowedSigner references missing Signer `{}`",
                            sc.id, allowed.signer_id
                        ),
                    ));
                } else {
                    used_signers.insert(allowed.signer_id.as_str());
                }
                for ex in &allowed.except_deny_rules {
                    match rule_kinds.get(ex.as_str()) {
                        Some(FileRuleKind::Deny) => {}
                        _ => issues.push(XmlValidationIssue::error(
                            "dangling_except_deny",
                            format!(
                                "AllowedSigner `{}` ExceptDenyRule `{ex}` does not resolve to a Deny rule",
                                allowed.signer_id
                            ),
                        )),
                    }
                }
            }
            for denied in &set.denied_signers {
                if !signer_ids.contains(denied.signer_id.as_str()) {
                    issues.push(XmlValidationIssue::error(
                        "dangling_signer_ref",
                        format!(
                            "SigningScenario `{}` DeniedSigner references missing Signer `{}`",
                            sc.id, denied.signer_id
                        ),
                    ));
                } else {
                    used_signers.insert(denied.signer_id.as_str());
                }
                for ex in &denied.except_allow_rules {
                    match rule_kinds.get(ex.as_str()) {
                        Some(FileRuleKind::Allow) => {}
                        _ => issues.push(XmlValidationIssue::error(
                            "dangling_except_allow",
                            format!(
                                "DeniedSigner `{}` ExceptAllowRule `{ex}` does not resolve to an Allow rule",
                                denied.signer_id
                            ),
                        )),
                    }
                }
            }
            for fr_ref in &set.file_rules_ref {
                if !rule_kinds.contains_key(fr_ref.as_str()) {
                    issues.push(XmlValidationIssue::error(
                        "dangling_file_rule_ref",
                        format!(
                            "SigningScenario `{}` FileRuleRef `{fr_ref}` does not resolve",
                            sc.id
                        ),
                    ));
                }
            }
        }
    }

    for (section, refs) in [
        ("UpdatePolicySigners", &policy.update_policy_signers),
        (
            "SupplementalPolicySigners",
            &policy.supplemental_policy_signers,
        ),
        ("CiSigners", &policy.ci_signers),
    ] {
        for sref in refs {
            if !signer_ids.contains(sref.as_str()) {
                issues.push(XmlValidationIssue::error(
                    "dangling_signer_ref",
                    format!("{section} references missing Signer `{sref}`"),
                ));
            } else {
                used_signers.insert(sref.as_str());
            }
        }
    }

    // Warn on unused signers or EKUs.
    for signer in &policy.signers {
        if !used_signers.contains(signer.id.as_str()) {
            issues.push(XmlValidationIssue::warning(
                "unused_signer",
                format!("Signer `{}` is never referenced", signer.id),
            ));
        }
    }
    for eku in &policy.ekus {
        if !used_ekus.contains(eku.id.as_str()) {
            issues.push(XmlValidationIssue::warning(
                "unused_eku",
                format!("EKU `{}` is never referenced", eku.id),
            ));
        }
    }

    // Check ASCII sort order of Settings.
    for pair in policy.settings.windows(2) {
        if pair[0].sort_key() > pair[1].sort_key() {
            issues.push(XmlValidationIssue::error(
                "unsorted_settings",
                format!(
                    "Settings are not in ASCII order: `{}/{}/{}` precedes `{}/{}/{}`",
                    pair[0].provider,
                    pair[0].key,
                    pair[0].value_name,
                    pair[1].provider,
                    pair[1].key,
                    pair[1].value_name
                ),
            ));
        }
    }

    issues
}

fn extract_macro_refs(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(idx) = rest.find("$(") {
        let after = &rest[idx + 2..];
        if let Some(end) = after.find(')') {
            let name = &after[..end];
            if !name.is_empty() {
                out.push(name);
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    out
}

fn is_valid_utc_datetime(s: &str) -> bool {
    let Some(body) = s.strip_suffix('Z') else {
        return false;
    };
    let main = body.split('.').next().unwrap_or(body);
    let b = main.as_bytes();
    b.len() == 19
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 4 | 7 | 10 | 13 | 16) || c.is_ascii_digit())
}

fn write_ev(w: &mut Writer<&mut Vec<u8>>, ev: Event<'_>) -> Result<(), XmlError> {
    w.write_event(ev)
        .map_err(|e| XmlError::Syntax(e.to_string()))
}

/// Emits a deterministic, schema-ordered OS code integrity XML document (#82).
pub fn emit_xml(policy: &CiPolicy, opts: &XmlEmitOptions) -> Result<Vec<u8>, XmlError> {
    let mut policy = policy.clone();
    policy.sort_settings();
    if opts.prune_unused {
        prune_unused_entities(&mut policy);
    }

    if let Err(meta_errs) =
        policy.validate_metadata_and_options(None, opts.allow_unsupported_options)
    {
        return Err(XmlError::Validation(
            meta_errs
                .into_iter()
                .map(|m| XmlValidationIssue::error("metadata_error", m))
                .collect(),
        ));
    }

    let issues = validate_xml_ir(&policy);
    let hard_errors: Vec<XmlValidationIssue> = issues
        .into_iter()
        .filter(|i| i.severity == ValidationSeverity::Error)
        .collect();
    if !hard_errors.is_empty() {
        return Err(XmlError::Validation(hard_errors));
    }

    let mut buf = Vec::new();
    let mut w = Writer::new_with_indent(&mut buf, ' ', 2);

    let enc_label = match opts.encoding {
        XmlEncoding::Utf8 => "utf-8",
        XmlEncoding::Utf16Le => "utf-16",
    };
    write_ev(
        &mut w,
        Event::Decl(BytesDecl::new("1.0", Some(enc_label), None)),
    )?;

    let mut root = BytesStart::new("SiPolicy");
    root.push_attribute(("xmlns", SIPOLICY_XML_NS));
    if policy.format == PolicyFormat::Multiple {
        root.push_attribute(("PolicyType", policy.policy_type.as_xml_attr()));
    }
    if !policy.friendly_name.is_empty() {
        root.push_attribute(("FriendlyName", policy.friendly_name.as_str()));
    }
    write_ev(&mut w, Event::Start(root))?;

    // 1. VersionEx
    write_text_elem(&mut w, "VersionEx", &policy.version.to_string())?;

    // 2. PolicyID + BasePolicyID (Multiple) or PolicyTypeID (SingleLegacy)
    match policy.format {
        PolicyFormat::Multiple => {
            write_text_elem(&mut w, "PolicyID", &policy.policy_id.to_braced_upper())?;
            write_text_elem(
                &mut w,
                "BasePolicyID",
                &policy.base_policy_id.to_braced_upper(),
            )?;
        }
        PolicyFormat::SingleLegacy => {
            let tid = policy
                .legacy_policy_type_id
                .unwrap_or(LEGACY_ENTERPRISE_POLICY_TYPE_ID);
            write_text_elem(&mut w, "PolicyTypeID", &tid.to_braced_upper())?;
        }
    }

    // 3. PlatformID
    write_text_elem(&mut w, "PlatformID", &policy.platform_id.to_braced_upper())?;

    // 4. Rules/Rule/Option (deterministic order by option number, then XML literal)
    write_ev(&mut w, Event::Start(BytesStart::new("Rules")))?;
    let mut ordered_opts: Vec<(u16, &str)> = policy
        .options
        .iter()
        .filter_map(|o| {
            let lit = o.xml_literal()?;
            let key = o.number().map_or(1000_u16, u16::from);
            Some((key, lit))
        })
        .collect();
    ordered_opts.sort();
    for (_, lit) in ordered_opts {
        write_ev(&mut w, Event::Start(BytesStart::new("Rule")))?;
        write_text_elem(&mut w, "Option", lit)?;
        write_ev(&mut w, Event::End(BytesEnd::new("Rule")))?;
    }
    write_ev(&mut w, Event::End(BytesEnd::new("Rules")))?;

    // 5. EKUs
    write_ev(&mut w, Event::Start(BytesStart::new("EKUs")))?;
    for eku in &policy.ekus {
        if opts.annotate
            && let Some(br) = &eku.backref
        {
            write_backref_comment(&mut w, br)?;
        }
        let mut elem = BytesStart::new("EKU");
        elem.push_attribute(("ID", eku.id.as_str()));
        if let Some(name) = non_empty(eku.friendly_name.as_deref()) {
            elem.push_attribute(("FriendlyName", name));
        }
        let upper = eku.value_hex.to_ascii_uppercase();
        elem.push_attribute(("Value", upper.as_str()));
        write_ev(&mut w, Event::Empty(elem))?;
    }
    write_ev(&mut w, Event::End(BytesEnd::new("EKUs")))?;

    // 6. FileRules
    write_ev(&mut w, Event::Start(BytesStart::new("FileRules")))?;
    for fr in &policy.file_rules {
        if opts.annotate
            && let Some(br) = &fr.backref
        {
            write_backref_comment(&mut w, br)?;
        }
        let mut elem = BytesStart::new(fr.kind.xml_tag());
        elem.push_attribute(("ID", fr.id.as_str()));
        if let Some(v) = non_empty(fr.friendly_name.as_deref()) {
            elem.push_attribute(("FriendlyName", v));
        }
        if let Some(v) = non_empty(fr.file_name.as_deref()) {
            elem.push_attribute(("FileName", v));
        }
        if let Some(v) = non_empty(fr.internal_name.as_deref()) {
            elem.push_attribute(("InternalName", v));
        }
        if let Some(v) = non_empty(fr.file_description.as_deref()) {
            elem.push_attribute(("FileDescription", v));
        }
        if let Some(v) = non_empty(fr.product_name.as_deref()) {
            elem.push_attribute(("ProductName", v));
        }
        if let Some(v) = non_empty(fr.package_family_name.as_deref()) {
            elem.push_attribute(("PackageFamilyName", v));
        }
        let pkg_ver = fr.package_version.map(|v| v.to_string());
        if let Some(v) = pkg_ver.as_deref() {
            elem.push_attribute(("PackageVersion", v));
        }
        let min_ver = fr.minimum_file_version.map(|v| v.to_string());
        if let Some(v) = min_ver.as_deref() {
            elem.push_attribute(("MinimumFileVersion", v));
        }
        let max_ver = fr.maximum_file_version.map(|v| v.to_string());
        if let Some(v) = max_ver.as_deref() {
            elem.push_attribute(("MaximumFileVersion", v));
        }
        let hash_upper = fr.hash.as_deref().map(str::to_ascii_uppercase);
        if let Some(v) = non_empty(hash_upper.as_deref()) {
            elem.push_attribute(("Hash", v));
        }
        if let Some(v) = non_empty(fr.app_ids.as_deref()) {
            elem.push_attribute(("AppIDs", v));
        }
        if let Some(v) = non_empty(fr.file_path.as_deref()) {
            elem.push_attribute(("FilePath", v));
        }
        for (k, v) in &fr.extra_attrs {
            if !v.is_empty() {
                elem.push_attribute((k.as_str(), v.as_str()));
            }
        }
        write_ev(&mut w, Event::Empty(elem))?;
    }
    write_ev(&mut w, Event::End(BytesEnd::new("FileRules")))?;

    // 7. Signers
    write_ev(&mut w, Event::Start(BytesStart::new("Signers")))?;
    for signer in &policy.signers {
        if opts.annotate
            && let Some(br) = &signer.backref
        {
            write_backref_comment(&mut w, br)?;
        }
        let mut elem = BytesStart::new("Signer");
        elem.push_attribute(("ID", signer.id.as_str()));
        elem.push_attribute(("Name", signer.name.as_str()));
        if let Some(ts) = non_empty(signer.sign_time_after.as_deref()) {
            elem.push_attribute(("SignTimeAfter", ts));
        }
        write_ev(&mut w, Event::Start(elem))?;

        // CertRoot (required)
        let mut root_el = BytesStart::new("CertRoot");
        let wk_hex;
        let tbs_upper;
        match &signer.cert_root {
            CertRoot::Tbs(h) => {
                tbs_upper = h.to_ascii_uppercase();
                root_el.push_attribute(("Type", "TBS"));
                root_el.push_attribute(("Value", tbs_upper.as_str()));
            }
            CertRoot::Wellknown(id) => {
                wk_hex = format!("{id:02X}");
                root_el.push_attribute(("Type", "Wellknown"));
                root_el.push_attribute(("Value", wk_hex.as_str()));
            }
        }
        write_ev(&mut w, Event::Empty(root_el))?;

        for eku_id in &signer.cert_ekus {
            let mut el = BytesStart::new("CertEKU");
            el.push_attribute(("ID", eku_id.as_str()));
            write_ev(&mut w, Event::Empty(el))?;
        }
        if let Some(v) = non_empty(signer.cert_issuer.as_deref()) {
            let mut el = BytesStart::new("CertIssuer");
            el.push_attribute(("Value", v));
            write_ev(&mut w, Event::Empty(el))?;
        }
        if let Some(v) = non_empty(signer.cert_publisher.as_deref()) {
            let mut el = BytesStart::new("CertPublisher");
            el.push_attribute(("Value", v));
            write_ev(&mut w, Event::Empty(el))?;
        }
        if let Some(v) = non_empty(signer.cert_oem_id.as_deref()) {
            let mut el = BytesStart::new("CertOemID");
            el.push_attribute(("Value", v));
            write_ev(&mut w, Event::Empty(el))?;
        }
        for fa in &signer.file_attrib_refs {
            let mut el = BytesStart::new("FileAttribRef");
            el.push_attribute(("RuleID", fa.as_str()));
            write_ev(&mut w, Event::Empty(el))?;
        }
        write_ev(&mut w, Event::End(BytesEnd::new("Signer")))?;
    }
    write_ev(&mut w, Event::End(BytesEnd::new("Signers")))?;

    // 8. SigningScenarios
    write_ev(&mut w, Event::Start(BytesStart::new("SigningScenarios")))?;
    for sc in &policy.scenarios {
        let mut el = BytesStart::new("SigningScenario");
        let val_s = sc.value.to_string();
        el.push_attribute(("Value", val_s.as_str()));
        el.push_attribute(("ID", sc.id.as_str()));
        if let Some(name) = non_empty(sc.friendly_name.as_deref()) {
            el.push_attribute(("FriendlyName", name));
        }
        let min_alg = sc.minimum_hash_algorithm.map(|v| v.to_string());
        if let Some(v) = min_alg.as_deref() {
            el.push_attribute(("MinimumHashAlgorithm", v));
        }
        let inherited =
            (!sc.inherited_scenarios.is_empty()).then(|| sc.inherited_scenarios.join(","));
        if let Some(v) = inherited.as_deref() {
            el.push_attribute(("InheritedScenarios", v));
        }
        write_ev(&mut w, Event::Start(el))?;

        write_signer_set(&mut w, "ProductSigners", &sc.product_signers)?;
        if !sc.test_signers.is_empty() {
            write_signer_set(&mut w, "TestSigners", &sc.test_signers)?;
        }
        if !sc.test_signing_signers.is_empty() {
            write_signer_set(&mut w, "TestSigningSigners", &sc.test_signing_signers)?;
        }
        if let Some(app_tags) = &sc.app_id_tags {
            let mut tags_el = BytesStart::new("AppIDTags");
            tags_el.push_attribute((
                "EnforceDLL",
                if app_tags.enforce_dll {
                    "true"
                } else {
                    "false"
                },
            ));
            write_ev(&mut w, Event::Start(tags_el))?;
            for tag in &app_tags.tags {
                let mut t = BytesStart::new("AppIDTag");
                t.push_attribute(("Key", tag.key.as_str()));
                t.push_attribute(("Value", tag.value.as_str()));
                write_ev(&mut w, Event::Empty(t))?;
            }
            write_ev(&mut w, Event::End(BytesEnd::new("AppIDTags")))?;
        }
        write_ev(&mut w, Event::End(BytesEnd::new("SigningScenario")))?;
    }
    write_ev(&mut w, Event::End(BytesEnd::new("SigningScenarios")))?;

    // 9. UpdatePolicySigners
    write_signer_ref_list(
        &mut w,
        "UpdatePolicySigners",
        "UpdatePolicySigner",
        &policy.update_policy_signers,
    )?;

    // 10. CiSigners
    write_signer_ref_list(&mut w, "CiSigners", "CiSigner", &policy.ci_signers)?;

    // 11. HvciOptions
    write_text_elem(
        &mut w,
        "HvciOptions",
        &policy.hvci_options.bits().to_string(),
    )?;

    // 12. Settings (already ASCII sorted)
    if !policy.settings.is_empty() {
        write_ev(&mut w, Event::Start(BytesStart::new("Settings")))?;
        for setting in &policy.settings {
            let mut el = BytesStart::new("Setting");
            el.push_attribute(("Provider", setting.provider.as_str()));
            el.push_attribute(("Key", setting.key.as_str()));
            el.push_attribute(("ValueName", setting.value_name.as_str()));
            write_ev(&mut w, Event::Start(el))?;
            write_ev(&mut w, Event::Start(BytesStart::new("Value")))?;
            match &setting.value {
                SettingValue::Boolean(b) => {
                    write_text_elem(&mut w, "Boolean", if *b { "true" } else { "false" })?;
                }
                SettingValue::DWord(d) => {
                    write_text_elem(&mut w, "DWord", &d.to_string())?;
                }
                SettingValue::Binary(bytes) => {
                    write_text_elem(&mut w, "Binary", &hex_encode_upper(bytes))?;
                }
                SettingValue::String(s) => {
                    write_text_elem(&mut w, "String", s)?;
                }
            }
            write_ev(&mut w, Event::End(BytesEnd::new("Value")))?;
            write_ev(&mut w, Event::End(BytesEnd::new("Setting")))?;
        }
        write_ev(&mut w, Event::End(BytesEnd::new("Settings")))?;
    }

    // 13. Macros
    if !policy.macros.is_empty() {
        write_ev(&mut w, Event::Start(BytesStart::new("Macros")))?;
        for m in &policy.macros {
            let mut el = BytesStart::new("Macro");
            el.push_attribute(("Id", m.id.as_str()));
            el.push_attribute(("Value", m.value.as_str()));
            write_ev(&mut w, Event::Empty(el))?;
        }
        write_ev(&mut w, Event::End(BytesEnd::new("Macros")))?;
    }

    // 14. SupplementalPolicySigners
    if !policy.supplemental_policy_signers.is_empty() {
        write_signer_ref_list(
            &mut w,
            "SupplementalPolicySigners",
            "SupplementalPolicySigner",
            &policy.supplemental_policy_signers,
        )?;
    }

    // 15. AppSettings
    if !policy.app_settings.is_empty() {
        write_ev(&mut w, Event::Start(BytesStart::new("AppSettings")))?;
        for app in &policy.app_settings {
            let mut region = BytesStart::new("App");
            region.push_attribute(("Manifest", app.app_manifest.as_str()));
            write_ev(&mut w, Event::Start(region))?;
            let mut setting_el = BytesStart::new("Setting");
            setting_el.push_attribute(("Name", app.name.as_str()));
            write_ev(&mut w, Event::Start(setting_el))?;
            for val in &app.values {
                write_text_elem(&mut w, "Value", val)?;
            }
            write_ev(&mut w, Event::End(BytesEnd::new("Setting")))?;
            write_ev(&mut w, Event::End(BytesEnd::new("App")))?;
        }
        write_ev(&mut w, Event::End(BytesEnd::new("AppSettings")))?;
    }

    write_ev(&mut w, Event::End(BytesEnd::new("SiPolicy")))?;

    let mut utf8 = String::from_utf8(buf).map_err(|e| XmlError::Syntax(e.to_string()))?;
    if !utf8.ends_with('\n') {
        utf8.push('\n');
    }
    if opts.line_ending == LineEnding::Crlf {
        utf8 = utf8.replace('\n', "\r\n");
    }

    match opts.encoding {
        XmlEncoding::Utf8 => Ok(utf8.into_bytes()),
        XmlEncoding::Utf16Le => {
            let mut out = Vec::with_capacity(2 + utf8.len().saturating_mul(2));
            out.extend_from_slice(&[0xFF, 0xFE]);
            for unit in utf8.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
    }
}

fn non_empty(s: Option<&str>) -> Option<&str> {
    s.filter(|v| !v.is_empty())
}

fn write_text_elem(w: &mut Writer<&mut Vec<u8>>, tag: &str, text: &str) -> Result<(), XmlError> {
    write_ev(w, Event::Start(BytesStart::new(tag)))?;
    write_ev(w, Event::Text(BytesText::new(text)))?;
    write_ev(w, Event::End(BytesEnd::new(tag)))
}

fn write_backref_comment(
    w: &mut Writer<&mut Vec<u8>>,
    br: &crate::native::ci::ir::RuleBackref,
) -> Result<(), XmlError> {
    let text = match &br.source_policy {
        Some(src) => format!(" palisade: rule={} source={src} ", br.palisade_rule_id),
        None => format!(" palisade: rule={} ", br.palisade_rule_id),
    };
    // A name containing `-->` would end the comment early and inject XML.
    let comment = BytesComment::new(&text).map_err(|_| {
        XmlError::InvalidValue("rule attribution must not contain `-->`".to_owned())
    })?;
    write_ev(w, Event::Comment(comment))
}

fn write_signer_ref_list(
    w: &mut Writer<&mut Vec<u8>>,
    outer: &str,
    inner: &str,
    refs: &[String],
) -> Result<(), XmlError> {
    write_ev(w, Event::Start(BytesStart::new(outer)))?;
    for sref in refs {
        let mut el = BytesStart::new(inner);
        el.push_attribute(("SignerId", sref.as_str()));
        write_ev(w, Event::Empty(el))?;
    }
    write_ev(w, Event::End(BytesEnd::new(outer)))
}

fn write_signer_set(
    w: &mut Writer<&mut Vec<u8>>,
    tag: &str,
    set: &SignerSet,
) -> Result<(), XmlError> {
    write_ev(w, Event::Start(BytesStart::new(tag)))?;

    if !set.allowed_signers.is_empty() {
        write_ev(w, Event::Start(BytesStart::new("AllowedSigners")))?;
        for allowed in &set.allowed_signers {
            let mut el = BytesStart::new("AllowedSigner");
            el.push_attribute(("SignerId", allowed.signer_id.as_str()));
            if allowed.except_deny_rules.is_empty() {
                write_ev(w, Event::Empty(el))?;
            } else {
                write_ev(w, Event::Start(el))?;
                for ex in &allowed.except_deny_rules {
                    let mut ex_el = BytesStart::new("ExceptDenyRule");
                    ex_el.push_attribute(("DenyRuleID", ex.as_str()));
                    write_ev(w, Event::Empty(ex_el))?;
                }
                write_ev(w, Event::End(BytesEnd::new("AllowedSigner")))?;
            }
        }
        write_ev(w, Event::End(BytesEnd::new("AllowedSigners")))?;
    }

    if !set.denied_signers.is_empty() {
        write_ev(w, Event::Start(BytesStart::new("DeniedSigners")))?;
        for denied in &set.denied_signers {
            let mut el = BytesStart::new("DeniedSigner");
            el.push_attribute(("SignerId", denied.signer_id.as_str()));
            if denied.except_allow_rules.is_empty() {
                write_ev(w, Event::Empty(el))?;
            } else {
                write_ev(w, Event::Start(el))?;
                for ex in &denied.except_allow_rules {
                    let mut ex_el = BytesStart::new("ExceptAllowRule");
                    ex_el.push_attribute(("AllowRuleID", ex.as_str()));
                    write_ev(w, Event::Empty(ex_el))?;
                }
                write_ev(w, Event::End(BytesEnd::new("DeniedSigner")))?;
            }
        }
        write_ev(w, Event::End(BytesEnd::new("DeniedSigners")))?;
    }

    if !set.file_rules_ref.is_empty() {
        write_ev(w, Event::Start(BytesStart::new("FileRulesRef")))?;
        for fr in &set.file_rules_ref {
            let mut el = BytesStart::new("FileRuleRef");
            el.push_attribute(("RuleID", fr.as_str()));
            write_ev(w, Event::Empty(el))?;
        }
        write_ev(w, Event::End(BytesEnd::new("FileRulesRef")))?;
    }

    write_ev(w, Event::End(BytesEnd::new(tag)))
}

fn prune_unused_entities(policy: &mut CiPolicy) {
    let mut used_signers: BTreeSet<String> = BTreeSet::new();
    for sc in &policy.scenarios {
        for set in [
            &sc.product_signers,
            &sc.test_signers,
            &sc.test_signing_signers,
        ] {
            for a in &set.allowed_signers {
                used_signers.insert(a.signer_id.clone());
            }
            for d in &set.denied_signers {
                used_signers.insert(d.signer_id.clone());
            }
        }
    }
    for s in policy
        .update_policy_signers
        .iter()
        .chain(policy.supplemental_policy_signers.iter())
        .chain(policy.ci_signers.iter())
    {
        used_signers.insert(s.clone());
    }
    policy.signers.retain(|s| used_signers.contains(&s.id));

    let mut used_ekus: BTreeSet<String> = BTreeSet::new();
    for s in &policy.signers {
        for e in &s.cert_ekus {
            used_ekus.insert(e.clone());
        }
    }
    policy.ekus.retain(|e| used_ekus.contains(&e.id));
}

/// Decodes UTF-8 (with optional BOM) or UTF-16LE/BE (with BOM) into a UTF-8 `String`.
pub(crate) fn decode_xml_bytes(input: &[u8]) -> Result<String, XmlError> {
    if input.len() > MAX_XML_BYTES {
        return Err(XmlError::LimitExceeded("XML exceeds 32 MiB limit"));
    }
    if let Some(rest) = input.strip_prefix(&[0xFF, 0xFE]) {
        if !rest.len().is_multiple_of(2) {
            return Err(XmlError::Syntax("odd byte length in UTF-16LE XML".into()));
        }
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        String::from_utf16(&units).map_err(|e| XmlError::Syntax(format!("invalid UTF-16LE: {e}")))
    } else if let Some(rest) = input.strip_prefix(&[0xFE, 0xFF]) {
        if !rest.len().is_multiple_of(2) {
            return Err(XmlError::Syntax("odd byte length in UTF-16BE XML".into()));
        }
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        String::from_utf16(&units).map_err(|e| XmlError::Syntax(format!("invalid UTF-16BE: {e}")))
    } else {
        let stripped = input.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(input);
        std::str::from_utf8(stripped)
            .map(str::to_owned)
            .map_err(|e| XmlError::Syntax(format!("invalid UTF-8: {e}")))
    }
}

/// Parses an OS code integrity policy XML document into a [`CiPolicy`] IR (#82).
pub fn parse_xml(input: &[u8]) -> Result<CiPolicy, XmlError> {
    let text = decode_xml_bytes(input)?;
    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(true);

    let mut policy = CiPolicy {
        policy_type: PolicyType::Base,
        format: PolicyFormat::Multiple,
        friendly_name: String::new(),
        policy_id: Guid::NIL,
        base_policy_id: Guid::NIL,
        legacy_policy_type_id: None,
        platform_id: PLATFORM_ID,
        version: VersionEx::DEFAULT_POLICY,
        options: BTreeSet::new(),
        ekus: Vec::new(),
        file_rules: Vec::new(),
        signers: Vec::new(),
        scenarios: Vec::new(),
        update_policy_signers: Vec::new(),
        supplemental_policy_signers: Vec::new(),
        ci_signers: Vec::new(),
        hvci_options: HvciOptions::NONE,
        settings: Vec::new(),
        macros: Vec::new(),
        app_settings: Vec::new(),
        comment: None,
        origin: Origin::Manual,
        extensions: Vec::new(),
        opaque_bin_sections: Vec::new(),
    };

    let mut saw_root = false;
    let mut saw_policy_id = false;
    let mut saw_legacy_type_id = false;
    let mut stack: Vec<String> = Vec::new();
    let mut cur_signer: Option<Signer> = None;
    let mut cur_scenario: Option<SigningScenario> = None;
    let mut cur_signer_set_kind: Option<u8> = None; // 0=Product, 1=Test, 2=TestSigning
    let mut cur_allowed: Option<AllowedSigner> = None;
    let mut cur_denied: Option<DeniedSigner> = None;
    let mut cur_app_tags: Option<AppIdTags> = None;
    let mut cur_setting: Option<(String, String, String)> = None;
    let mut cur_app_manifest: Option<String> = None;
    let mut cur_app_setting: Option<AppSetting> = None;
    let mut app_setting_bytes: usize = 0;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(XmlError::Syntax(
                    "DOCTYPE declarations are forbidden in code integrity XML".into(),
                ));
            }
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(XmlError::LimitExceeded("XML nesting exceeds 32 levels"));
                }
                let name = e.local_name().as_ref().to_owned();
                let attrs = collect_attrs(&e)?;
                if stack.is_empty() {
                    if name != "SiPolicy" {
                        return Err(XmlError::InvalidValue(format!(
                            "expected root element `SiPolicy`, found `{name}`"
                        )));
                    }
                    saw_root = true;
                    if let Some(pt) = attrs.get("PolicyType") {
                        policy.policy_type = PolicyType::from_xml_attr(pt).ok_or_else(|| {
                            XmlError::InvalidValue(format!("unknown PolicyType `{pt}`"))
                        })?;
                    }
                    if let Some(fnm) = attrs.get("FriendlyName") {
                        policy.friendly_name = fnm.clone();
                    }
                } else {
                    handle_open_element(
                        &name,
                        &attrs,
                        &stack,
                        &mut policy,
                        &mut cur_signer,
                        &mut cur_scenario,
                        &mut cur_signer_set_kind,
                        &mut cur_allowed,
                        &mut cur_denied,
                        &mut cur_app_tags,
                        &mut cur_setting,
                        &mut cur_app_manifest,
                        &mut cur_app_setting,
                        &mut app_setting_bytes,
                        false,
                    )?;
                }
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let name = e.local_name().as_ref().to_owned();
                let attrs = collect_attrs(&e)?;
                if stack.is_empty() {
                    return Err(XmlError::InvalidValue("empty root SiPolicy element".into()));
                }
                handle_open_element(
                    &name,
                    &attrs,
                    &stack,
                    &mut policy,
                    &mut cur_signer,
                    &mut cur_scenario,
                    &mut cur_signer_set_kind,
                    &mut cur_allowed,
                    &mut cur_denied,
                    &mut cur_app_tags,
                    &mut cur_setting,
                    &mut cur_app_manifest,
                    &mut cur_app_setting,
                    &mut app_setting_bytes,
                    true,
                )?;
            }
            Ok(Event::Text(e)) => {
                let txt = e.xml10_content().into_owned();
                if txt.is_empty() {
                    continue;
                }
                let current = stack.last().map(String::as_str).unwrap_or("");
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| stack.get(i))
                    .map(String::as_str)
                    .unwrap_or("");

                match (parent, current) {
                    ("SiPolicy", "VersionEx") => {
                        policy.version = txt.parse().map_err(|_| {
                            XmlError::InvalidValue(format!("invalid VersionEx `{txt}`"))
                        })?;
                    }
                    ("SiPolicy", "PolicyID") => {
                        policy.policy_id = Guid::parse_lenient(&txt).map_err(|_| {
                            XmlError::InvalidValue(format!("invalid PolicyID `{txt}`"))
                        })?;
                        saw_policy_id = true;
                    }
                    ("SiPolicy", "BasePolicyID") => {
                        policy.base_policy_id = Guid::parse_lenient(&txt).map_err(|_| {
                            XmlError::InvalidValue(format!("invalid BasePolicyID `{txt}`"))
                        })?;
                    }
                    ("SiPolicy", "PolicyTypeID") => {
                        let g = Guid::parse_lenient(&txt).map_err(|_| {
                            XmlError::InvalidValue(format!("invalid PolicyTypeID `{txt}`"))
                        })?;
                        policy.legacy_policy_type_id = Some(g);
                        saw_legacy_type_id = true;
                    }
                    ("SiPolicy", "PlatformID") => {
                        policy.platform_id = Guid::parse_lenient(&txt).map_err(|_| {
                            XmlError::InvalidValue(format!("invalid PlatformID `{txt}`"))
                        })?;
                    }
                    ("SiPolicy", "HvciOptions") => {
                        let bits = txt.parse::<u32>().map_err(|_| {
                            XmlError::InvalidValue(format!("invalid HvciOptions `{txt}`"))
                        })?;
                        policy.hvci_options = HvciOptions::from_bits_retain(bits);
                    }
                    ("Rule", "Option") => {
                        let opt = RuleOption::from_xml(&txt).ok_or_else(|| {
                            XmlError::InvalidValue(format!("unknown Rule Option `{txt}`"))
                        })?;
                        policy.options.insert(opt);
                    }
                    ("Value", "Boolean") => {
                        if let Some((provider, key, value_name)) = cur_setting.take() {
                            let val = match txt.as_str() {
                                "true" | "1" => true,
                                "false" | "0" => false,
                                _ => {
                                    return Err(XmlError::InvalidValue(format!(
                                        "invalid Setting Boolean `{txt}`"
                                    )));
                                }
                            };
                            policy.settings.push(Setting {
                                provider,
                                key,
                                value_name,
                                value: SettingValue::Boolean(val),
                                comment: None,
                                origin: Origin::Manual,
                            });
                        }
                    }
                    ("Value", "DWord") => {
                        if let Some((provider, key, value_name)) = cur_setting.take() {
                            let val = txt.parse::<u32>().map_err(|_| {
                                XmlError::InvalidValue(format!("invalid Setting DWord `{txt}`"))
                            })?;
                            policy.settings.push(Setting {
                                provider,
                                key,
                                value_name,
                                value: SettingValue::DWord(val),
                                comment: None,
                                origin: Origin::Manual,
                            });
                        }
                    }
                    ("Value", "Binary") => {
                        if let Some((provider, key, value_name)) = cur_setting.take() {
                            let bytes = hex_decode(&txt).map_err(|_| {
                                XmlError::InvalidValue(format!("invalid Setting Binary `{txt}`"))
                            })?;
                            policy.settings.push(Setting {
                                provider,
                                key,
                                value_name,
                                value: SettingValue::Binary(bytes),
                                comment: None,
                                origin: Origin::Manual,
                            });
                        }
                    }
                    ("Value", "String") => {
                        if let Some((provider, key, value_name)) = cur_setting.take() {
                            policy.settings.push(Setting {
                                provider,
                                key,
                                value_name,
                                value: SettingValue::String(txt),
                                comment: None,
                                origin: Origin::Manual,
                            });
                        }
                    }
                    ("Setting", "Value") if cur_app_setting.is_some() => {
                        if let Some(app_s) = cur_app_setting.as_mut() {
                            app_setting_bytes = app_setting_bytes
                                .checked_add(txt.len())
                                .filter(|&n| n <= MAX_XML_BYTES)
                                .ok_or(XmlError::LimitExceeded("AppSettings"))?;
                            app_s.values.push(txt);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = e.local_name().as_ref().to_owned();
                stack.pop();
                match name.as_str() {
                    "Signer" => {
                        if let Some(s) = cur_signer.take() {
                            policy.signers.push(s);
                        }
                    }
                    "AllowedSigner" => {
                        if let (Some(a), Some(sc), Some(kind)) = (
                            cur_allowed.take(),
                            cur_scenario.as_mut(),
                            cur_signer_set_kind,
                        ) {
                            signer_set_mut(sc, kind).allowed_signers.push(a);
                        }
                    }
                    "DeniedSigner" => {
                        if let (Some(d), Some(sc), Some(kind)) = (
                            cur_denied.take(),
                            cur_scenario.as_mut(),
                            cur_signer_set_kind,
                        ) {
                            signer_set_mut(sc, kind).denied_signers.push(d);
                        }
                    }
                    "ProductSigners" | "TestSigners" | "TestSigningSigners" => {
                        cur_signer_set_kind = None;
                    }
                    "AppIDTags" => {
                        if let (Some(tags), Some(sc)) = (cur_app_tags.take(), cur_scenario.as_mut())
                        {
                            sc.app_id_tags = Some(tags);
                        }
                    }
                    "SigningScenario" => {
                        if let Some(sc) = cur_scenario.take() {
                            policy.scenarios.push(sc);
                        }
                    }
                    "Setting" if cur_app_setting.is_some() => {
                        if let Some(app_s) = cur_app_setting.take() {
                            policy.app_settings.push(app_s);
                        }
                    }
                    "Setting" => {
                        cur_setting = None;
                    }
                    "App" => {
                        cur_app_manifest = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(XmlError::Syntax(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    if !saw_root {
        return Err(XmlError::InvalidValue(
            "missing SiPolicy root element".into(),
        ));
    }
    if saw_legacy_type_id && !saw_policy_id {
        policy.format = PolicyFormat::SingleLegacy;
        let tid = policy
            .legacy_policy_type_id
            .unwrap_or(LEGACY_ENTERPRISE_POLICY_TYPE_ID);
        policy.policy_id = tid;
        policy.base_policy_id = tid;
    } else {
        policy.format = PolicyFormat::Multiple;
    }
    if policy.friendly_name.is_empty()
        && let Some(Setting {
            value: SettingValue::String(name),
            ..
        }) = policy.settings.iter().find(|s| {
            s.provider == "PolicyInfo" && s.key == "Information" && s.value_name == "Name"
        })
    {
        policy.friendly_name = name.clone();
    }
    Ok(policy)
}

#[allow(clippy::too_many_arguments)]
fn handle_open_element(
    name: &str,
    attrs: &BTreeMap<String, String>,
    stack: &[String],
    policy: &mut CiPolicy,
    cur_signer: &mut Option<Signer>,
    cur_scenario: &mut Option<SigningScenario>,
    cur_signer_set_kind: &mut Option<u8>,
    cur_allowed: &mut Option<AllowedSigner>,
    cur_denied: &mut Option<DeniedSigner>,
    cur_app_tags: &mut Option<AppIdTags>,
    cur_setting: &mut Option<(String, String, String)>,
    cur_app_manifest: &mut Option<String>,
    cur_app_setting: &mut Option<AppSetting>,
    app_setting_bytes: &mut usize,
    is_empty: bool,
) -> Result<(), XmlError> {
    let parent = stack.last().map(String::as_str).unwrap_or("");
    match (parent, name) {
        ("EKUs", "EKU") => {
            let id = req_attr(attrs, "ID", "EKU")?;
            let val = req_attr(attrs, "Value", "EKU")?;
            policy.ekus.push(Eku {
                id,
                friendly_name: attrs.get("FriendlyName").cloned(),
                value_hex: val.to_ascii_uppercase(),
                comment: None,
                origin: Origin::Manual,
                backref: None,
            });
        }
        ("FileRules", "Allow" | "Deny" | "FileAttrib") => {
            let kind = match name {
                "Allow" => FileRuleKind::Allow,
                "Deny" => FileRuleKind::Deny,
                _ => FileRuleKind::FileAttrib,
            };
            let id = req_attr(attrs, "ID", name)?;
            let mut fr = FileRule::new(id, kind);
            fr.origin = Origin::Manual;
            for (k, v) in attrs {
                match k.as_str() {
                    "ID" => {}
                    "FriendlyName" => fr.friendly_name = Some(v.clone()),
                    "FileName" => fr.file_name = Some(v.clone()),
                    "InternalName" => fr.internal_name = Some(v.clone()),
                    "FileDescription" => fr.file_description = Some(v.clone()),
                    "ProductName" => fr.product_name = Some(v.clone()),
                    "PackageFamilyName" => fr.package_family_name = Some(v.clone()),
                    "PackageVersion" => {
                        fr.package_version = Some(v.parse().map_err(|_| {
                            XmlError::InvalidValue(format!("invalid PackageVersion `{v}`"))
                        })?);
                    }
                    "MinimumFileVersion" => {
                        fr.minimum_file_version = Some(v.parse().map_err(|_| {
                            XmlError::InvalidValue(format!("invalid MinimumFileVersion `{v}`"))
                        })?);
                    }
                    "MaximumFileVersion" => {
                        fr.maximum_file_version = Some(v.parse().map_err(|_| {
                            XmlError::InvalidValue(format!("invalid MaximumFileVersion `{v}`"))
                        })?);
                    }
                    "Hash" => fr.hash = Some(v.to_ascii_uppercase()),
                    "AppIDs" => fr.app_ids = Some(v.clone()),
                    "FilePath" => fr.file_path = Some(v.clone()),
                    other => {
                        fr.extra_attrs.insert(other.to_owned(), v.clone());
                    }
                }
            }
            policy.file_rules.push(fr);
        }
        ("Signers", "Signer") => {
            let id = req_attr(attrs, "ID", "Signer")?;
            let sname = attrs.get("Name").cloned().unwrap_or_default();
            let signer = Signer {
                id,
                name: sname,
                sign_time_after: attrs.get("SignTimeAfter").cloned(),
                cert_root: CertRoot::Tbs(String::new()),
                cert_ekus: Vec::new(),
                cert_issuer: None,
                cert_publisher: None,
                cert_oem_id: None,
                file_attrib_refs: Vec::new(),
                comment: None,
                origin: Origin::Manual,
                backref: None,
            };
            if is_empty {
                policy.signers.push(signer);
            } else {
                *cur_signer = Some(signer);
            }
        }
        ("Signer", "CertRoot") => {
            if let Some(s) = cur_signer.as_mut() {
                let kind = req_attr(attrs, "Type", "CertRoot")?;
                let val = req_attr(attrs, "Value", "CertRoot")?;
                s.cert_root = match kind.as_str() {
                    "TBS" => CertRoot::Tbs(val.to_ascii_uppercase()),
                    "Wellknown" => {
                        let wk = u8::from_str_radix(&val, 16).map_err(|_| {
                            XmlError::InvalidValue(format!("invalid Wellknown CertRoot `{val}`"))
                        })?;
                        CertRoot::Wellknown(wk)
                    }
                    other => {
                        return Err(XmlError::InvalidValue(format!(
                            "unknown CertRoot Type `{other}`"
                        )));
                    }
                };
            }
        }
        ("Signer", "CertEKU") => {
            if let Some(s) = cur_signer.as_mut() {
                s.cert_ekus.push(req_attr(attrs, "ID", "CertEKU")?);
            }
        }
        ("Signer", "CertIssuer") => {
            if let Some(s) = cur_signer.as_mut() {
                s.cert_issuer = Some(req_attr(attrs, "Value", "CertIssuer")?);
            }
        }
        ("Signer", "CertPublisher") => {
            if let Some(s) = cur_signer.as_mut() {
                s.cert_publisher = Some(req_attr(attrs, "Value", "CertPublisher")?);
            }
        }
        ("Signer", "CertOemID") => {
            if let Some(s) = cur_signer.as_mut() {
                s.cert_oem_id = Some(req_attr(attrs, "Value", "CertOemID")?);
            }
        }
        ("Signer", "FileAttribRef") => {
            if let Some(s) = cur_signer.as_mut() {
                s.file_attrib_refs
                    .push(req_attr(attrs, "RuleID", "FileAttribRef")?);
            }
        }
        ("SigningScenarios", "SigningScenario") => {
            let value = req_attr(attrs, "Value", "SigningScenario")?
                .parse::<u32>()
                .map_err(|_| XmlError::InvalidValue("invalid SigningScenario Value".into()))?;
            let id = req_attr(attrs, "ID", "SigningScenario")?;
            let min_alg = attrs
                .get("MinimumHashAlgorithm")
                .map(|v| {
                    v.parse::<u32>().map_err(|_| {
                        XmlError::InvalidValue(format!("invalid MinimumHashAlgorithm `{v}`"))
                    })
                })
                .transpose()?;
            let inherited = attrs
                .get("InheritedScenarios")
                .map(|v| {
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let sc = SigningScenario {
                value,
                id,
                friendly_name: attrs.get("FriendlyName").cloned(),
                minimum_hash_algorithm: min_alg,
                inherited_scenarios: inherited,
                product_signers: SignerSet::default(),
                test_signers: SignerSet::default(),
                test_signing_signers: SignerSet::default(),
                app_id_tags: None,
                comment: None,
                origin: Origin::Manual,
            };
            if is_empty {
                policy.scenarios.push(sc);
            } else {
                *cur_scenario = Some(sc);
            }
        }
        ("SigningScenario", "ProductSigners") if !is_empty => *cur_signer_set_kind = Some(0),
        ("SigningScenario", "TestSigners") if !is_empty => *cur_signer_set_kind = Some(1),
        ("SigningScenario", "TestSigningSigners") if !is_empty => *cur_signer_set_kind = Some(2),
        ("SigningScenario", "AppIDTags") => {
            let enforce_dll = attrs
                .get("EnforceDLL")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            let tags = AppIdTags {
                enforce_dll,
                tags: Vec::new(),
            };
            if is_empty {
                if let Some(sc) = cur_scenario.as_mut() {
                    sc.app_id_tags = Some(tags);
                }
            } else {
                *cur_app_tags = Some(tags);
            }
        }
        ("AppIDTags", "AppIDTag") => {
            if let Some(tags) = cur_app_tags.as_mut() {
                tags.tags.push(AppIdTag {
                    key: req_attr(attrs, "Key", "AppIDTag")?,
                    value: req_attr(attrs, "Value", "AppIDTag")?,
                });
            }
        }
        ("AllowedSigners", "AllowedSigner") => {
            let a = AllowedSigner {
                signer_id: req_attr(attrs, "SignerId", "AllowedSigner")?,
                except_deny_rules: Vec::new(),
            };
            if is_empty {
                if let (Some(sc), Some(kind)) = (cur_scenario.as_mut(), *cur_signer_set_kind) {
                    signer_set_mut(sc, kind).allowed_signers.push(a);
                }
            } else {
                *cur_allowed = Some(a);
            }
        }
        ("AllowedSigner", "ExceptDenyRule") => {
            if let Some(a) = cur_allowed.as_mut() {
                a.except_deny_rules
                    .push(req_attr(attrs, "DenyRuleID", "ExceptDenyRule")?);
            }
        }
        ("DeniedSigners", "DeniedSigner") => {
            let d = DeniedSigner {
                signer_id: req_attr(attrs, "SignerId", "DeniedSigner")?,
                except_allow_rules: Vec::new(),
            };
            if is_empty {
                if let (Some(sc), Some(kind)) = (cur_scenario.as_mut(), *cur_signer_set_kind) {
                    signer_set_mut(sc, kind).denied_signers.push(d);
                }
            } else {
                *cur_denied = Some(d);
            }
        }
        ("DeniedSigner", "ExceptAllowRule") => {
            if let Some(d) = cur_denied.as_mut() {
                d.except_allow_rules
                    .push(req_attr(attrs, "AllowRuleID", "ExceptAllowRule")?);
            }
        }
        ("FileRulesRef", "FileRuleRef") => {
            if let (Some(sc), Some(kind)) = (cur_scenario.as_mut(), *cur_signer_set_kind) {
                signer_set_mut(sc, kind).file_rules_ref.push(req_attr(
                    attrs,
                    "RuleID",
                    "FileRuleRef",
                )?);
            }
        }
        ("UpdatePolicySigners", "UpdatePolicySigner") => {
            policy
                .update_policy_signers
                .push(req_attr(attrs, "SignerId", "UpdatePolicySigner")?);
        }
        ("SupplementalPolicySigners", "SupplementalPolicySigner") => {
            policy.supplemental_policy_signers.push(req_attr(
                attrs,
                "SignerId",
                "SupplementalPolicySigner",
            )?);
        }
        ("CiSigners", "CiSigner") => {
            policy
                .ci_signers
                .push(req_attr(attrs, "SignerId", "CiSigner")?);
        }
        ("Settings", "Setting") => {
            *cur_setting = Some((
                req_attr(attrs, "Provider", "Setting")?,
                req_attr(attrs, "Key", "Setting")?,
                req_attr(attrs, "ValueName", "Setting")?,
            ));
        }
        ("Macros", "Macro") => {
            policy.macros.push(Macro {
                id: req_attr(attrs, "Id", "Macro")?,
                value: req_attr(attrs, "Value", "Macro")?,
            });
        }
        ("AppSettings", "App") => {
            if !is_empty {
                *cur_app_manifest = Some(req_attr(attrs, "Manifest", "App")?);
            }
        }
        ("App", "Setting") => {
            if let Some(manifest) = cur_app_manifest.as_ref() {
                if policy.app_settings.len() >= MAX_XML_APP_SETTINGS {
                    return Err(XmlError::LimitExceeded("AppSettings"));
                }
                let setting_name = req_attr(attrs, "Name", "App/Setting")?;
                *app_setting_bytes = app_setting_bytes
                    .checked_add(manifest.len())
                    .and_then(|n| n.checked_add(setting_name.len()))
                    .filter(|&n| n <= MAX_XML_BYTES)
                    .ok_or(XmlError::LimitExceeded("AppSettings"))?;
                let app_s = AppSetting {
                    app_manifest: manifest.clone(),
                    name: setting_name,
                    values: Vec::new(),
                };
                if is_empty {
                    policy.app_settings.push(app_s);
                } else {
                    *cur_app_setting = Some(app_s);
                }
            }
        }
        ("AppSettings", "AppSetting") => {
            if policy.app_settings.len() >= MAX_XML_APP_SETTINGS {
                return Err(XmlError::LimitExceeded("AppSettings"));
            }
            let manifest = req_attr(attrs, "AppManifest", "AppSetting")?;
            let setting_name = req_attr(attrs, "Name", "AppSetting")?;
            let val_len = attrs.get("Value").map_or(0, String::len);
            *app_setting_bytes = app_setting_bytes
                .checked_add(manifest.len())
                .and_then(|n| n.checked_add(setting_name.len()))
                .and_then(|n| n.checked_add(val_len))
                .filter(|&n| n <= MAX_XML_BYTES)
                .ok_or(XmlError::LimitExceeded("AppSettings"))?;
            let mut values = Vec::new();
            if let Some(v) = attrs.get("Value") {
                values.push(v.clone());
            }
            policy.app_settings.push(AppSetting {
                app_manifest: manifest,
                name: setting_name,
                values,
            });
        }
        ("SiPolicy", other)
            if !matches!(
                other,
                "VersionEx"
                    | "PolicyID"
                    | "BasePolicyID"
                    | "PolicyTypeID"
                    | "PlatformID"
                    | "Rules"
                    | "EKUs"
                    | "FileRules"
                    | "Signers"
                    | "SigningScenarios"
                    | "UpdatePolicySigners"
                    | "CiSigners"
                    | "HvciOptions"
                    | "Settings"
                    | "Macros"
                    | "SupplementalPolicySigners"
                    | "AppSettings"
            ) =>
        {
            policy.extensions.push(OpaqueXmlElement {
                name: other.to_owned(),
                raw_xml: format!("<{other}/>"),
            });
        }
        _ => {}
    }
    Ok(())
}

fn signer_set_mut(sc: &mut SigningScenario, kind: u8) -> &mut SignerSet {
    match kind {
        1 => &mut sc.test_signers,
        2 => &mut sc.test_signing_signers,
        _ => &mut sc.product_signers,
    }
}

fn collect_attrs(e: &BytesStart<'_>) -> Result<BTreeMap<String, String>, XmlError> {
    let mut out = BTreeMap::new();
    for attr in e.attributes() {
        let attr = attr.map_err(|err| XmlError::Syntax(err.to_string()))?;
        let key = attr.key.as_ref().to_owned();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|err| XmlError::Syntax(err.to_string()))?
            .into_owned();
        out.insert(key, val);
    }
    Ok(out)
}

fn req_attr(attrs: &BTreeMap<String, String>, key: &str, elem: &str) -> Result<String, XmlError> {
    attrs.get(key).cloned().ok_or_else(|| {
        XmlError::InvalidValue(format!("<{elem}> missing required attribute @{key}"))
    })
}

/// Merges two or more code integrity policies into one, matching OS merge
/// semantics (#82):
/// - keeps type, format, ID, base ID, friendly name and version of the **first** policy
/// - unions options and deduplicates identical EKUs, file rules, signers, macros and settings
/// - suffixes colliding symbolic IDs with `_0`, `_1`, ... while rewriting all cross-references.
pub fn merge_policies(policies: &[CiPolicy]) -> Result<CiPolicy, XmlError> {
    let Some((first, rest)) = policies.split_first() else {
        return Err(XmlError::EmptyMerge);
    };
    let mut merged = first.clone();

    let mut used_eku_ids: BTreeSet<String> = merged.ekus.iter().map(|e| e.id.clone()).collect();
    let mut used_rule_ids: BTreeSet<String> =
        merged.file_rules.iter().map(|r| r.id.clone()).collect();
    let mut used_signer_ids: BTreeSet<String> =
        merged.signers.iter().map(|s| s.id.clone()).collect();

    for other in rest {
        merged.options.extend(other.options.iter().copied());
        merged.hvci_options |= other.hvci_options;

        // 1. Macros
        let mut macro_map: BTreeMap<String, String> = BTreeMap::new();
        for m in &other.macros {
            if let Some(existing) = merged.macros.iter().find(|x| x.value == m.value) {
                macro_map.insert(m.id.clone(), existing.id.clone());
            } else {
                let mut new_id = m.id.clone();
                let mut suffix = 0_u32;
                while merged.macros.iter().any(|x| x.id == new_id) {
                    new_id = format!("{}_{suffix}", m.id);
                    suffix += 1;
                }
                macro_map.insert(m.id.clone(), new_id.clone());
                merged.macros.push(Macro {
                    id: new_id,
                    value: m.value.clone(),
                });
            }
        }

        // 2. EKUs
        let mut eku_map: BTreeMap<String, String> = BTreeMap::new();
        for eku in &other.ekus {
            if let Some(existing) = merged
                .ekus
                .iter()
                .find(|x| x.value_hex.eq_ignore_ascii_case(&eku.value_hex))
            {
                eku_map.insert(eku.id.clone(), existing.id.clone());
            } else {
                let new_id = unique_suffixed_id(&eku.id, &mut used_eku_ids);
                eku_map.insert(eku.id.clone(), new_id.clone());
                let mut cloned = eku.clone();
                cloned.id = new_id;
                merged.ekus.push(cloned);
            }
        }

        // 3. FileRules
        let mut rule_map: BTreeMap<String, String> = BTreeMap::new();
        for fr in &other.file_rules {
            let mut cloned = fr.clone();
            if let Some(app_ids) = &cloned.app_ids {
                cloned.app_ids = Some(rewrite_macro_refs(app_ids, &macro_map));
            }
            if let Some(existing) = merged
                .file_rules
                .iter()
                .find(|x| x.semantically_eq(&cloned))
            {
                rule_map.insert(fr.id.clone(), existing.id.clone());
            } else {
                let new_id = unique_suffixed_id(&fr.id, &mut used_rule_ids);
                rule_map.insert(fr.id.clone(), new_id.clone());
                cloned.id = new_id;
                merged.file_rules.push(cloned);
            }
        }

        // 4. Signers
        let mut signer_map: BTreeMap<String, String> = BTreeMap::new();
        for s in &other.signers {
            let mut cloned = s.clone();
            cloned.cert_ekus = cloned
                .cert_ekus
                .into_iter()
                .map(|id| eku_map.get(&id).cloned().unwrap_or(id))
                .collect();
            cloned.file_attrib_refs = cloned
                .file_attrib_refs
                .into_iter()
                .map(|id| rule_map.get(&id).cloned().unwrap_or(id))
                .collect();
            let uses = signer_uses(other, &s.id, Some(&rule_map));
            let shared = merged.signers.iter().position(|x| {
                x.same_identity(&cloned)
                    && can_share_signer(x, &signer_uses(&merged, &x.id, None), &cloned, &uses)
            });
            if let Some(existing) = shared.and_then(|i| merged.signers.get_mut(i)) {
                for fa in cloned.file_attrib_refs {
                    if !existing.file_attrib_refs.contains(&fa) {
                        existing.file_attrib_refs.push(fa);
                    }
                }
                signer_map.insert(s.id.clone(), existing.id.clone());
            } else {
                let new_id = unique_suffixed_id(&s.id, &mut used_signer_ids);
                signer_map.insert(s.id.clone(), new_id.clone());
                cloned.id = new_id;
                merged.signers.push(cloned);
            }
        }

        // 5. Scenarios
        for sc in &other.scenarios {
            if let Some(target_sc) = merged.scenarios.iter_mut().find(|x| x.value == sc.value) {
                merge_signer_set(
                    &mut target_sc.product_signers,
                    &sc.product_signers,
                    &signer_map,
                    &rule_map,
                );
                merge_signer_set(
                    &mut target_sc.test_signers,
                    &sc.test_signers,
                    &signer_map,
                    &rule_map,
                );
                merge_signer_set(
                    &mut target_sc.test_signing_signers,
                    &sc.test_signing_signers,
                    &signer_map,
                    &rule_map,
                );
            } else {
                let mut cloned = sc.clone();
                let mut fresh_prod = SignerSet::default();
                merge_signer_set(&mut fresh_prod, &sc.product_signers, &signer_map, &rule_map);
                cloned.product_signers = fresh_prod;
                let mut fresh_test = SignerSet::default();
                merge_signer_set(&mut fresh_test, &sc.test_signers, &signer_map, &rule_map);
                cloned.test_signers = fresh_test;
                let mut fresh_ts = SignerSet::default();
                merge_signer_set(
                    &mut fresh_ts,
                    &sc.test_signing_signers,
                    &signer_map,
                    &rule_map,
                );
                cloned.test_signing_signers = fresh_ts;
                merged.scenarios.push(cloned);
            }
        }

        // 6. Top-level signer ref lists
        for s in &other.update_policy_signers {
            let mapped = signer_map.get(s).cloned().unwrap_or_else(|| s.clone());
            if !merged.update_policy_signers.contains(&mapped) {
                merged.update_policy_signers.push(mapped);
            }
        }
        for s in &other.supplemental_policy_signers {
            let mapped = signer_map.get(s).cloned().unwrap_or_else(|| s.clone());
            if !merged.supplemental_policy_signers.contains(&mapped) {
                merged.supplemental_policy_signers.push(mapped);
            }
        }
        for s in &other.ci_signers {
            let mapped = signer_map.get(s).cloned().unwrap_or_else(|| s.clone());
            if !merged.ci_signers.contains(&mapped) {
                merged.ci_signers.push(mapped);
            }
        }

        // 7. Settings (first policy's PolicyInfo wins; other unique settings are added)
        for setting in &other.settings {
            if setting.provider == "PolicyInfo" && setting.key == "Information" {
                continue;
            }
            if !merged
                .settings
                .iter()
                .any(|x| x.sort_key() == setting.sort_key())
            {
                merged.settings.push(setting.clone());
            }
        }

        // 8. AppSettings
        for app in &other.app_settings {
            if !merged.app_settings.contains(app) {
                merged.app_settings.push(app.clone());
            }
        }
    }

    merged.sort_settings();
    Ok(merged)
}

fn unique_suffixed_id(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut suffix = 0_u32;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

/// Where a policy uses a signer: the scenario, which of its signer sets, and
/// whether it is denied there, with the exceptions to that use.
type SignerUses = BTreeMap<(u32, u8, bool), BTreeSet<String>>;

fn signer_uses(
    policy: &CiPolicy,
    id: &str,
    rule_map: Option<&BTreeMap<String, String>>,
) -> SignerUses {
    let mapped = |rules: &[String]| -> BTreeSet<String> {
        rules
            .iter()
            .map(|r| rule_map.and_then(|m| m.get(r)).unwrap_or(r).clone())
            .collect()
    };
    let mut uses = SignerUses::new();
    for sc in &policy.scenarios {
        for (n, set) in [
            (0, &sc.product_signers),
            (1, &sc.test_signers),
            (2, &sc.test_signing_signers),
        ] {
            for a in set.allowed_signers.iter().filter(|a| a.signer_id == id) {
                uses.entry((sc.value, n, false))
                    .or_default()
                    .extend(mapped(&a.except_deny_rules));
            }
            for d in set.denied_signers.iter().filter(|d| d.signer_id == id) {
                uses.entry((sc.value, n, true))
                    .or_default()
                    .extend(mapped(&d.except_allow_rules));
            }
        }
    }
    uses
}

/// Whether two signers with the same certificates can become one without
/// changing what either decides. `FileAttribRef`s limit every use of a
/// signer, and an exception every match of one, so signers are only joined
/// when both have the same limits, or when both are used for the same thing
/// and are limited to files, whose lists then add up.
fn can_share_signer(a: &Signer, a_uses: &SignerUses, b: &Signer, b_uses: &SignerUses) -> bool {
    let limits = |s: &Signer| s.file_attrib_refs.iter().cloned().collect::<BTreeSet<_>>();
    let (a_limits, b_limits) = (limits(a), limits(b));
    if a_limits == b_limits {
        return a_uses
            .iter()
            .all(|(at, except)| b_uses.get(at).is_none_or(|e| e == except));
    }
    !a_limits.is_empty() && !b_limits.is_empty() && a_uses == b_uses
}

/// Renames the `$(Macro)` references of an `AppIDs` value, each once: a new
/// name may also be the old name of another macro.
fn rewrite_macro_refs(s: &str, map: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("$(") {
        let (head, tail) = rest.split_at(start + 2);
        out.push_str(head);
        let Some(end) = tail.find(')') else {
            rest = tail;
            break;
        };
        let (name, after) = tail.split_at(end);
        out.push_str(map.get(name).map_or(name, String::as_str));
        rest = after;
    }
    out.push_str(rest);
    out
}

fn merge_signer_set(
    dst: &mut SignerSet,
    src: &SignerSet,
    signer_map: &BTreeMap<String, String>,
    rule_map: &BTreeMap<String, String>,
) {
    for a in &src.allowed_signers {
        let sid = signer_map
            .get(&a.signer_id)
            .cloned()
            .unwrap_or_else(|| a.signer_id.clone());
        let exs: Vec<String> = a
            .except_deny_rules
            .iter()
            .map(|r| rule_map.get(r).cloned().unwrap_or_else(|| r.clone()))
            .collect();
        if let Some(existing) = dst.allowed_signers.iter_mut().find(|x| x.signer_id == sid) {
            for ex in exs {
                if !existing.except_deny_rules.contains(&ex) {
                    existing.except_deny_rules.push(ex);
                }
            }
        } else {
            dst.allowed_signers.push(AllowedSigner {
                signer_id: sid,
                except_deny_rules: exs,
            });
        }
    }
    for d in &src.denied_signers {
        let sid = signer_map
            .get(&d.signer_id)
            .cloned()
            .unwrap_or_else(|| d.signer_id.clone());
        let exs: Vec<String> = d
            .except_allow_rules
            .iter()
            .map(|r| rule_map.get(r).cloned().unwrap_or_else(|| r.clone()))
            .collect();
        if let Some(existing) = dst.denied_signers.iter_mut().find(|x| x.signer_id == sid) {
            for ex in exs {
                if !existing.except_allow_rules.contains(&ex) {
                    existing.except_allow_rules.push(ex);
                }
            }
        } else {
            dst.denied_signers.push(DeniedSigner {
                signer_id: sid,
                except_allow_rules: exs,
            });
        }
    }
    for r in &src.file_rules_ref {
        let mapped = rule_map.get(r).cloned().unwrap_or_else(|| r.clone());
        if !dst.file_rules_ref.contains(&mapped) {
            dst.file_rules_ref.push(mapped);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::native::ci::ir::deterministic_guid;
    use crate::native::os_ids::POWERSHELL_APP_MANIFEST;

    use super::*;

    fn sample_policy(seed: &str) -> CiPolicy {
        let mut p = CiPolicy::new_base(deterministic_guid(seed), "Sample Policy");
        p.options.insert(RuleOption::EnabledUmci);
        p.options.insert(RuleOption::EnabledAuditMode);
        p.options.insert(RuleOption::EnabledUnsignedPolicy);
        p.ekus.push(Eku {
            id: "ID_EKU_E_1".into(),
            friendly_name: Some("Cert Driver".into()),
            value_hex: "010A2B0601040182370A0305".into(),
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        p.macros.push(Macro {
            id: "HostApp".into(),
            value: "app.exe".into(),
        });
        let mut fa = FileRule::new("ID_FILEATTRIB_F_1", FileRuleKind::FileAttrib);
        fa.file_name = Some("tool.exe".into());
        fa.minimum_file_version = Some(VersionEx::new(1, 2, 3, 4));
        fa.app_ids = Some("$(HostApp)".into());
        let mut allow = FileRule::new("ID_ALLOW_A_1", FileRuleKind::Allow);
        allow.hash = Some("AA".repeat(32));
        let mut deny = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
        deny.file_path = Some("%WINDIR%\\Temp\\bad.exe".into());
        p.file_rules.extend([fa, allow, deny]);
        p.signers.push(Signer {
            id: "ID_SIGNER_S_1".into(),
            name: "Acme PCA".into(),
            sign_time_after: Some("2025-01-01T00:00:00Z".into()),
            cert_root: CertRoot::Tbs("BB".repeat(32)),
            cert_ekus: vec!["ID_EKU_E_1".into()],
            cert_issuer: Some("Acme Root".into()),
            cert_publisher: Some("Acme Corp".into()),
            cert_oem_id: None,
            file_attrib_refs: vec!["ID_FILEATTRIB_F_1".into()],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        p.scenarios[1]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_S_1".into(),
                except_deny_rules: vec!["ID_DENY_D_1".into()],
            });
        p.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_A_1".into());
        p.app_settings.push(AppSetting {
            app_manifest: POWERSHELL_APP_MANIFEST.into(),
            name: "BlockScriptOnPolicyFailure".into(),
            values: vec!["true".into()],
        });
        p
    }

    #[test]
    fn emit_parse_roundtrip_utf8_and_utf16le_and_determinism() {
        let p = sample_policy("rt-1");
        let xml1 = emit_xml(&p, &XmlEmitOptions::default()).unwrap();
        let xml2 = emit_xml(&p, &XmlEmitOptions::default()).unwrap();
        assert_eq!(xml1, xml2);

        let parsed = parse_xml(&xml1).unwrap();
        assert_eq!(parsed.policy_id, p.policy_id);
        assert_eq!(parsed.base_policy_id, p.base_policy_id);
        assert_eq!(parsed.version, p.version);
        assert_eq!(parsed.options, p.options);
        assert_eq!(parsed.ekus.len(), p.ekus.len());
        assert_eq!(parsed.file_rules.len(), p.file_rules.len());
        assert_eq!(parsed.signers.len(), p.signers.len());
        assert_eq!(parsed.app_settings, p.app_settings);

        let utf16 = emit_xml(
            &p,
            &XmlEmitOptions {
                encoding: XmlEncoding::Utf16Le,
                line_ending: LineEnding::Crlf,
                annotate: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(&utf16[..2], &[0xFF, 0xFE]);
        let parsed16 = parse_xml(&utf16).unwrap();
        assert_eq!(parsed16.policy_id, p.policy_id);
    }

    #[test]
    fn fault_injection_catches_dangling_refs_duplicates_bad_hashes_and_unsorted_settings() {
        let mut p = sample_policy("fault-1");
        p.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_MISSING".into());
        let issues = validate_xml_ir(&p);
        assert!(issues.iter().any(|i| i.code == "dangling_file_rule_ref"));

        let mut p2 = sample_policy("fault-2");
        p2.file_rules[1].hash = Some("123".into());
        assert!(
            validate_xml_ir(&p2)
                .iter()
                .any(|i| i.code == "invalid_hash_hex")
        );

        let mut p3 = sample_policy("fault-3");
        p3.settings.reverse();
        assert!(
            validate_xml_ir(&p3)
                .iter()
                .any(|i| i.code == "unsorted_settings")
        );

        let mut p4 = sample_policy("fault-4");
        p4.file_rules[0].app_ids = Some("$(MissingMacro)".into());
        assert!(
            validate_xml_ir(&p4)
                .iter()
                .any(|i| i.code == "dangling_macro_ref")
        );
    }

    #[test]
    fn merge_keeps_what_each_signer_decides() {
        fn policy(seed: &str, deny: bool, file: Option<&str>, except: Option<&str>) -> CiPolicy {
            let mut p = CiPolicy::new_base(deterministic_guid(seed), seed);
            let mut refs = Vec::new();
            if let Some(name) = file {
                let id = format!("ID_FILEATTRIB_F_{seed}");
                let mut fa = FileRule::new(id.clone(), FileRuleKind::FileAttrib);
                fa.file_name = Some(name.into());
                p.file_rules.push(fa);
                refs.push(id);
            }
            let mut exceptions = Vec::new();
            if let Some(hash) = except {
                let id = format!("ID_ALLOW_A_{seed}");
                let mut fr = FileRule::new(id.clone(), FileRuleKind::Allow);
                fr.hash = Some(hash.repeat(32));
                p.file_rules.push(fr);
                exceptions.push(id);
            }
            p.signers.push(Signer {
                id: "ID_SIGNER_S_1".into(),
                name: "S".into(),
                sign_time_after: None,
                cert_root: CertRoot::Tbs("D1".repeat(32)),
                cert_ekus: Vec::new(),
                cert_issuer: None,
                cert_publisher: None,
                cert_oem_id: None,
                file_attrib_refs: refs,
                comment: None,
                origin: Origin::Manual,
                backref: None,
            });
            let sc = p.scenarios.iter_mut().find(|s| s.value == 12).unwrap();
            if deny {
                sc.product_signers.denied_signers.push(DeniedSigner {
                    signer_id: "ID_SIGNER_S_1".into(),
                    except_allow_rules: exceptions,
                });
            } else {
                sc.product_signers.allowed_signers.push(AllowedSigner {
                    signer_id: "ID_SIGNER_S_1".into(),
                    except_deny_rules: exceptions,
                });
            }
            p
        }
        let signers = |a: &CiPolicy, b: &CiPolicy| {
            merge_policies(&[a.clone(), b.clone()])
                .unwrap()
                .signers
                .len()
        };
        let whole = policy("A", true, None, None);
        // A deny of everything the signer signed is not cut to one file, or
        // given another policy's exception.
        assert_eq!(signers(&whole, &policy("B", true, Some("x.exe"), None)), 2);
        assert_eq!(signers(&policy("B", true, Some("x.exe"), None), &whole), 2);
        assert_eq!(signers(&whole, &policy("B", true, None, Some("AB"))), 2);
        // An allowed file is not denied because another file is.
        let allow = policy("A", false, Some("good.exe"), None);
        assert_eq!(
            signers(&allow, &policy("B", true, Some("bad.exe"), None)),
            2
        );
        // The same use adds up, and the same signer is kept once.
        assert_eq!(
            signers(&allow, &policy("B", false, Some("ok.exe"), None)),
            1
        );
        assert_eq!(signers(&whole, &policy("B", true, None, None)), 1);
    }

    #[test]
    fn merge_renames_each_macro_reference_once() {
        let policy = |seed: &str, macros: &[(&str, &str)], app_ids: &str| {
            let mut p = CiPolicy::new_base(deterministic_guid(seed), seed);
            for (id, value) in macros {
                p.macros.push(Macro {
                    id: (*id).into(),
                    value: (*value).into(),
                });
            }
            let mut fr = FileRule::new(format!("ID_ALLOW_A_{seed}"), FileRuleKind::Allow);
            fr.hash = Some("AB".repeat(32));
            fr.app_ids = Some(app_ids.into());
            p.file_rules.push(fr);
            p
        };
        let a = policy("A", &[("App1", "z.exe"), ("App2", "x.exe")], "$(App1)");
        let b = policy(
            "B",
            &[("App1", "x.exe"), ("App2", "y.exe")],
            "$(App1);w.exe",
        );
        let merged = merge_policies(&[a, b]).unwrap();
        // `x.exe` is `App2` in the merged policy; the old `App2` is not it.
        assert_eq!(
            merged.file_rules[1].app_ids.as_deref(),
            Some("$(App2);w.exe")
        );
    }

    #[test]
    fn merge_keeps_first_identity_deduplicates_and_suffixes_collisions() {
        let a = sample_policy("merge-a");
        let mut b = sample_policy("merge-b");
        b.friendly_name = "Second Policy".into();
        // Change allow hash in b while keeping same ID `ID_ALLOW_A_1` to force collision suffix!
        b.file_rules[1].hash = Some("CC".repeat(32));

        let merged = merge_policies(&[a.clone(), b]).unwrap();
        assert_eq!(merged.policy_id, a.policy_id);
        assert_eq!(merged.friendly_name, "Sample Policy");
        assert!(merged.file_rules.iter().any(|r| r.id == "ID_ALLOW_A_1"));
        assert!(merged.file_rules.iter().any(|r| r.id == "ID_ALLOW_A_1_0"));
        let issues = validate_xml_ir(&merged);
        assert!(
            issues
                .iter()
                .all(|i| i.severity != ValidationSeverity::Error)
        );
    }

    #[test]
    fn annotation_that_would_end_the_comment_is_rejected() {
        use palisade_core::{RuleId, Uuid7};

        use crate::native::ci::ir::RuleBackref;

        let rid = RuleId(
            Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 7]).unwrap(),
        );
        let mut p = sample_policy("xml-comment");
        p.ekus[0].backref = Some(RuleBackref {
            palisade_rule_id: rid,
            source_policy: Some("corp--><Injected/>".into()),
        });
        let opts = XmlEmitOptions {
            annotate: true,
            ..XmlEmitOptions::default()
        };
        assert!(matches!(
            emit_xml(&p, &opts),
            Err(XmlError::InvalidValue(_))
        ));
    }

    #[test]
    fn xml_full_feature_roundtrip_legacy_prune_annotations_and_merge() {
        use palisade_core::{RuleId, Uuid7};

        use crate::native::ci::ir::RuleBackref;

        let rid = RuleId(
            Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 7]).unwrap(),
        );
        let mut p = sample_policy("xml-full");
        p.ekus.push(Eku {
            id: "ID_EKU_E_UNUSED".into(),
            friendly_name: Some("Unused".into()),
            value_hex: "010A2B0601040182370A0306".into(),
            comment: None,
            origin: Origin::Palisade,
            backref: Some(RuleBackref {
                palisade_rule_id: rid,
                source_policy: Some("corp@1".into()),
            }),
        });
        p.ekus[0].backref = Some(RuleBackref {
            palisade_rule_id: rid,
            source_policy: None,
        });

        let mut deny_rule = FileRule::new("ID_DENY_D_2", FileRuleKind::Deny);
        deny_rule.friendly_name = Some("DenyBad".into());
        deny_rule.file_name = Some("bad.exe".into());
        deny_rule.internal_name = Some("bad".into());
        deny_rule.file_description = Some("Bad tool".into());
        deny_rule.product_name = Some("BadSuite".into());
        deny_rule.package_family_name = Some("Bad.App_8wekyb3d8bbwe".into());
        deny_rule.package_version = Some(VersionEx::new(1, 0, 0, 0));
        deny_rule.minimum_file_version = Some(VersionEx::new(1, 0, 0, 0));
        deny_rule.maximum_file_version = Some(VersionEx::new(2, 0, 0, 0));
        deny_rule.app_ids = Some("$(AppMacro)".into());
        deny_rule.file_path = Some("%OSDRIVE%\\Corp\\bad.exe".into());
        deny_rule
            .extra_attrs
            .insert("CustomAttr".into(), "Val".into());
        deny_rule.backref = Some(RuleBackref {
            palisade_rule_id: rid,
            source_policy: Some("corp@2".into()),
        });
        p.file_rules.push(deny_rule);

        p.macros.push(Macro {
            id: "AppMacro".into(),
            value: "MyApp".into(),
        });

        p.signers.push(Signer {
            id: "ID_SIGNER_S_WELLKNOWN".into(),
            name: "Wellknown".into(),
            cert_root: CertRoot::Wellknown(0x03),
            cert_ekus: vec!["ID_EKU_E_1".into()],
            cert_issuer: Some("Root Issuer".into()),
            cert_publisher: Some("Publisher CN".into()),
            cert_oem_id: Some("OEM1".into()),
            file_attrib_refs: Vec::new(),
            sign_time_after: Some("2025-01-01T00:00:00Z".into()),
            comment: None,
            origin: Origin::Palisade,
            backref: Some(RuleBackref {
                palisade_rule_id: rid,
                source_policy: None,
            }),
        });
        p.signers.push(Signer {
            id: "ID_SIGNER_S_UNUSED".into(),
            name: "UnusedSigner".into(),
            cert_root: CertRoot::Tbs("CC".repeat(32)),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_publisher: None,
            cert_oem_id: None,
            file_attrib_refs: Vec::new(),
            sign_time_after: None,
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });

        // Exercise kernel + user scenarios, test_signers, test_signing_signers, AppIDTags,
        // ExceptDenyRule, ExceptAllowRule, InheritedScenarios, and Update/Supplemental/CiSigners.
        p.scenarios[1].minimum_hash_algorithm = Some(32780);
        p.scenarios[1].product_signers.allowed_signers[0]
            .except_deny_rules
            .push("ID_DENY_D_2".into());
        p.scenarios[1]
            .product_signers
            .denied_signers
            .push(DeniedSigner {
                signer_id: "ID_SIGNER_S_WELLKNOWN".into(),
                except_allow_rules: vec!["ID_ALLOW_A_1".into()],
            });
        p.scenarios[1]
            .test_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_S_1".into(),
                except_deny_rules: Vec::new(),
            });
        p.scenarios[1]
            .test_signing_signers
            .denied_signers
            .push(DeniedSigner {
                signer_id: "ID_SIGNER_S_WELLKNOWN".into(),
                except_allow_rules: Vec::new(),
            });
        p.scenarios[1].app_id_tags = Some(AppIdTags {
            enforce_dll: true,
            tags: vec![AppIdTag {
                key: "Env".into(),
                value: "Prod".into(),
            }],
        });

        p.scenarios[0].friendly_name = Some("Kernel".into());
        p.scenarios[0].inherited_scenarios = vec![p.scenarios[1].id.clone()];

        p.update_policy_signers.push("ID_SIGNER_S_1".into());
        p.supplemental_policy_signers
            .push("ID_SIGNER_S_WELLKNOWN".into());
        p.ci_signers.push("ID_SIGNER_S_1".into());

        p.settings.push(Setting {
            provider: "A".into(),
            key: "K".into(),
            value_name: "Bool".into(),
            value: SettingValue::Boolean(true),
            comment: None,
            origin: Origin::Palisade,
        });
        p.settings.push(Setting {
            provider: "A".into(),
            key: "K".into(),
            value_name: "Bin".into(),
            value: SettingValue::Binary(vec![0xDE, 0xAD]),
            comment: None,
            origin: Origin::Palisade,
        });
        p.settings.push(Setting {
            provider: "A".into(),
            key: "K".into(),
            value_name: "DWord".into(),
            value: SettingValue::DWord(42),
            comment: None,
            origin: Origin::Palisade,
        });
        p.app_settings.push(AppSetting {
            app_manifest: "Contoso.Host".into(),
            name: "Mode".into(),
            values: vec!["Restricted".into(), "Audit".into()],
        });

        // Warnings for unused signer/EKU before pruning
        let pre_issues = validate_xml_ir(&p);
        assert!(pre_issues.iter().any(|i| i.code == "unused_signer"));
        assert!(pre_issues.iter().any(|i| i.code == "unused_eku"));

        // Emit with CRLF + annotate + prune_unused
        let crlf_bytes = emit_xml(
            &p,
            &XmlEmitOptions {
                encoding: XmlEncoding::Utf8,
                line_ending: LineEnding::Crlf,
                annotate: true,
                prune_unused: true,
                allow_unsupported_options: false,
            },
        )
        .unwrap();
        let crlf_text = String::from_utf8(crlf_bytes.clone()).unwrap();
        assert!(crlf_text.contains("\r\n"));
        assert!(crlf_text.contains("<!-- palisade: rule="));
        assert!(!crlf_text.contains("ID_SIGNER_S_UNUSED"));
        assert!(!crlf_text.contains("ID_EKU_E_UNUSED"));

        let parsed = parse_xml(&crlf_bytes).unwrap();
        assert_eq!(parsed.scenarios.len(), 2);
        assert_eq!(parsed.app_settings.len(), 2);
        assert_eq!(parsed.macros.len(), 2);
        assert_eq!(parsed.update_policy_signers.len(), 1);
        assert_eq!(parsed.supplemental_policy_signers.len(), 1);
        assert_eq!(parsed.ci_signers.len(), 1);
        assert!(parsed.scenarios[1].app_id_tags.is_some());

        // SingleLegacy roundtrip
        let legacy = CiPolicy::new_single_legacy("LegacyOne");
        let legacy_bytes = emit_xml(&legacy, &XmlEmitOptions::default()).unwrap();
        let parsed_legacy = parse_xml(&legacy_bytes).unwrap();
        assert_eq!(parsed_legacy.format, PolicyFormat::SingleLegacy);

        // UTF-16BE + UTF-8 BOM parsing
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(&legacy_bytes);
        assert!(parse_xml(&utf8_bom).is_ok());

        let legacy_str = String::from_utf8(legacy_bytes).unwrap();
        let mut utf16be = vec![0xFE, 0xFF];
        for u in legacy_str.encode_utf16() {
            utf16be.extend_from_slice(&u.to_be_bytes());
        }
        assert!(parse_xml(&utf16be).is_ok());

        // Merge with macro/EKU/signer/app_setting collisions + empty merge error
        assert_eq!(merge_policies(&[]), Err(XmlError::EmptyMerge));
        let mut p_other = p.clone();
        p_other.macros[0].value = "OtherApp".into();
        p_other.ekus[0].value_hex = "010A2B0601040182370A0309".into();
        p_other.signers[0].name = "DifferentSigner".into();
        p_other.app_settings[0].values = vec!["ExtraVal".into()];
        let merged = merge_policies(&[p.clone(), p_other]).unwrap();
        assert!(merged.macros.len() >= 2);
        assert!(merged.ekus.len() >= 2);
        assert!(merged.signers.len() >= 2);
    }

    #[test]
    fn xml_validation_errors_parse_errors_and_display_variants() {
        // XmlError::Display variants
        assert!(
            XmlError::Validation(vec![
                XmlValidationIssue::error("c1", "m1"),
                XmlValidationIssue::error("c2", "m2"),
            ])
            .to_string()
            .contains("[c2]")
        );
        assert!(XmlError::LimitExceeded("big").to_string().contains("big"));
        assert!(XmlError::Syntax("syn".into()).to_string().contains("syn"));
        assert!(
            XmlError::InvalidValue("inv".into())
                .to_string()
                .contains("inv")
        );
        assert!(XmlError::EmptyMerge.to_string().contains("zero"));

        // Comprehensive validate_xml_ir error injection
        let mut bad = sample_policy("bad-all");
        bad.policy_id = palisade_core::codeintegrity::INBOX_POLICY_GUIDS[0].0;
        bad.hvci_options = HvciOptions::from_bits_retain(0xFF);
        let dup_eku = bad.ekus[0].clone();
        bad.ekus.push(dup_eku);
        bad.ekus.push(Eku {
            id: "ID_EKU_BAD".into(),
            friendly_name: None,
            value_hex: "NOTHEX".into(),
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        bad.macros.push(Macro {
            id: "M1".into(),
            value: "v1".into(),
        });
        bad.macros.push(Macro {
            id: "M1".into(),
            value: "v2".into(),
        });
        let dup_fr = bad.file_rules[0].clone();
        bad.file_rules.push(dup_fr);
        let mut bad_len = FileRule::new("ID_ALLOW_BADLEN", FileRuleKind::Allow);
        bad_len.hash = Some("AA".repeat(10));
        bad.file_rules.push(bad_len);
        let dup_signer = bad.signers[0].clone();
        bad.signers.push(dup_signer);
        bad.signers[0].sign_time_after = Some("not-a-timestamp".into());
        bad.signers[0].cert_root = CertRoot::Tbs("1234".into());
        bad.signers[0].cert_ekus.push("ID_EKU_MISSING".into());
        bad.signers[0].file_attrib_refs.push("ID_ALLOW_A_1".into()); // wrong kind
        bad.signers[0].file_attrib_refs.push("ID_FA_MISSING".into());
        let mut dup_sc = bad.scenarios[0].clone();
        dup_sc.value = 99;
        dup_sc.product_signers.allowed_signers.push(AllowedSigner {
            signer_id: "ID_SIGNER_MISSING".into(),
            except_deny_rules: vec!["ID_ALLOW_A_1".into()],
        });
        dup_sc.product_signers.denied_signers.push(DeniedSigner {
            signer_id: "ID_SIGNER_MISSING_2".into(),
            except_allow_rules: vec!["ID_FILEATTRIB_F_1".into()],
        });
        bad.scenarios.push(dup_sc);
        bad.update_policy_signers.push("ID_SIGNER_MISSING_3".into());

        let issues = validate_xml_ir(&bad);
        let codes: BTreeSet<&str> = issues.iter().map(|i| i.code).collect();
        for expected in [
            "reserved_policy_guid",
            "invalid_hvci_options",
            "duplicate_id",
            "invalid_eku_hex",
            "invalid_hash_length",
            "invalid_sign_time_after",
            "invalid_cert_root",
            "dangling_eku_ref",
            "wrong_file_attrib_ref",
            "dangling_file_attrib_ref",
            "invalid_scenario_value",
            "dangling_signer_ref",
            "dangling_except_deny",
            "dangling_except_allow",
        ] {
            assert!(
                codes.contains(expected),
                "missing xml validation code `{expected}`"
            );
        }
        assert!(emit_xml(&bad, &XmlEmitOptions::default()).is_err());

        // Emit fails on hard validation error even when metadata is ok
        let mut bad_val_only = sample_policy("bad-val");
        bad_val_only.scenarios[0].value = 99;
        assert!(matches!(
            emit_xml(&bad_val_only, &XmlEmitOptions::default()),
            Err(XmlError::Validation(_))
        ));

        // Decode & parse error branches
        assert!(parse_xml(&[0xFF, 0xFE, 0x00]).is_err());
        assert!(parse_xml(&[0xFE, 0xFF, 0x00]).is_err());
        assert!(parse_xml(&[0xFF, 0x80]).is_err());
        assert!(parse_xml(b"<!DOCTYPE x><SiPolicy/>").is_err());
        assert!(parse_xml(b"<NotSiPolicy/>").is_err());
        let deep = format!(
            "<SiPolicy>{}{}</SiPolicy>",
            "<a>".repeat(35),
            "</a>".repeat(35)
        );
        assert!(parse_xml(deep.as_bytes()).is_err());

        // Unknown top-level element preserved as OpaqueXmlElement + various parse errors
        let with_ext = format!(
            "<SiPolicy xmlns=\"{SIPOLICY_XML_NS}\" PolicyType=\"AppID Tagging Policy\">\
             <VersionEx>1.0.0.0</VersionEx>\
             <PolicyID>{{11111111-1111-1111-1111-111111111111}}</PolicyID>\
             <BasePolicyID>{{11111111-1111-1111-1111-111111111111}}</BasePolicyID>\
             <PlatformID>{{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}}</PlatformID>\
             <FutureExtension/>\
             </SiPolicy>"
        );
        let parsed_ext = parse_xml(with_ext.as_bytes()).unwrap();
        assert_eq!(parsed_ext.policy_type, PolicyType::AppIdTagging);
        assert_eq!(parsed_ext.extensions.len(), 1);

        for bad_xml in [
            "<SiPolicy><VersionEx>bad</VersionEx></SiPolicy>",
            "<SiPolicy><PolicyID>bad-guid</PolicyID></SiPolicy>",
            "<SiPolicy><BasePolicyID>bad-guid</BasePolicyID></SiPolicy>",
            "<SiPolicy><PolicyTypeID>bad-guid</PolicyTypeID></SiPolicy>",
            "<SiPolicy><PlatformID>bad-guid</PlatformID></SiPolicy>",
            "<SiPolicy><HvciOptions>bad</HvciOptions></SiPolicy>",
            "<SiPolicy><Rules><Rule><Option>Not An Option</Option></Rule></Rules></SiPolicy>",
            "<SiPolicy><Signers><Signer ID=\"S1\" Name=\"N\"><CertRoot Type=\"Bad\" Value=\"00\"/></Signer></Signers></SiPolicy>",
            "<SiPolicy><Signers><Signer ID=\"S1\" Name=\"N\"><CertRoot Type=\"Wellknown\" Value=\"ZZ\"/></Signer></Signers></SiPolicy>",
            "<SiPolicy><SigningScenarios><SigningScenario Value=\"abc\" ID=\"SC1\"/></SigningScenarios></SiPolicy>",
            "<SiPolicy><Settings><Setting Provider=\"P\" Key=\"K\" ValueName=\"V\"><Value><DWord>abc</DWord></Value></Setting></Settings></SiPolicy>",
            "<SiPolicy><Settings><Setting Provider=\"P\" Key=\"K\" ValueName=\"V\"><Value><Binary>ZZ</Binary></Value></Setting></Settings></SiPolicy>",
            "<SiPolicy><FileRules><Allow ID=\"A1\" MinimumFileVersion=\"bad\"/></FileRules></SiPolicy>",
            "<SiPolicy><a></b></SiPolicy>",
        ] {
            assert!(
                parse_xml(bad_xml.as_bytes()).is_err(),
                "expected error for {bad_xml}"
            );
        }
    }

    proptest! {
        #[test]
        fn proptest_xml_roundtrip_preserves_ir(
            major in 1_u16..20,
            minor in 0_u16..20,
            build in 0_u16..1000,
            rev in 0_u16..1000,
            hash_byte in any::<u8>(),
            hvci in 0_u32..=15_u32,
        ) {
            let mut p = sample_policy(&format!("prop-{major}-{minor}-{hash_byte}"));
            p.version = VersionEx::new(major, minor, build, rev);
            p.hvci_options = HvciOptions::from_bits(hvci).unwrap();
            p.file_rules[1].hash = Some(format!("{hash_byte:02X}").repeat(32));

            let bytes = emit_xml(&p, &XmlEmitOptions::default()).unwrap();
            let parsed = parse_xml(&bytes).unwrap();
            prop_assert_eq!(parsed.version, p.version);
            prop_assert_eq!(parsed.hvci_options, p.hvci_options);
            prop_assert_eq!(&parsed.file_rules[1].hash, &p.file_rules[1].hash);
            prop_assert_eq!(parsed.policy_id, p.policy_id);
            prop_assert_eq!(parsed.base_policy_id, p.base_policy_id);
        }
    }

    #[test]
    fn parse_xml_rejects_app_settings_manifest_amplification() {
        // 1 MiB Manifest attribute repeated across 40 <Setting/> children would
        // allocate 40 MiB (> MAX_XML_BYTES = 32 MiB) from a ~1 MiB XML file.
        let manifest = "M".repeat(1024 * 1024);
        let mut xml = format!(
            "<SiPolicy xmlns=\"{SIPOLICY_XML_NS}\"><VersionEx>1.0.0.0</VersionEx>\
             <PolicyID>{{11111111-1111-1111-1111-111111111111}}</PolicyID>\
             <BasePolicyID>{{11111111-1111-1111-1111-111111111111}}</BasePolicyID>\
             <PlatformID>{{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}}</PlatformID>\
             <AppSettings><App Manifest=\"{manifest}\">"
        );
        for i in 0..40 {
            xml.push_str(&format!("<Setting Name=\"s{i}\"/>"));
        }
        xml.push_str("</App></AppSettings></SiPolicy>");
        assert!(xml.len() < 2 * 1024 * 1024);
        assert_eq!(
            parse_xml(xml.as_bytes()),
            Err(XmlError::LimitExceeded("AppSettings"))
        );
    }

    #[test]
    fn validate_xml_ir_rejects_nested_macro_references() {
        let mut p = sample_policy("nested-macro");
        p.macros.push(Macro {
            id: "A".to_owned(),
            value: "$(B)$(B)".to_owned(),
        });
        let issues = validate_xml_ir(&p);
        assert!(
            issues
                .iter()
                .any(|i| i.severity == ValidationSeverity::Error && i.code == "nested_macro"),
            "{issues:?}"
        );
    }

    #[test]
    fn parse_xml_parses_flat_app_setting_elements() {
        let xml = format!(
            "<SiPolicy xmlns=\"{SIPOLICY_XML_NS}\"><VersionEx>1.0.0.0</VersionEx>\
             <PolicyID>{{11111111-1111-1111-1111-111111111111}}</PolicyID>\
             <BasePolicyID>{{11111111-1111-1111-1111-111111111111}}</BasePolicyID>\
             <PlatformID>{{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}}</PlatformID>\
             <AppSettings>\
               <AppSetting AppManifest=\"Contoso.App\" Name=\"Mode\" Value=\"Strict\"/>\
               <AppSetting AppManifest=\"Contoso.App\" Name=\"Flag\"/>\
             </AppSettings></SiPolicy>"
        );
        let parsed = parse_xml(xml.as_bytes()).unwrap();
        assert_eq!(parsed.app_settings.len(), 2);
        assert_eq!(parsed.app_settings[0].app_manifest, "Contoso.App");
        assert_eq!(parsed.app_settings[0].name, "Mode");
        assert_eq!(parsed.app_settings[0].values, vec!["Strict"]);
        assert_eq!(parsed.app_settings[1].name, "Flag");
        assert!(parsed.app_settings[1].values.is_empty());
    }
}
