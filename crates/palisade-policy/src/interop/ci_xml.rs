//! Import of the OS-native code integrity policy (#194): XML (base,
//! supplemental and AppID tagging, single- and multiple-policy formats),
//! sets of base and supplemental policies, and, experimentally, the
//! compiled binary.
//!
//! This is the inverse of [`crate::native::ci::translate`]: a file rule
//! becomes a criterion on the same fact, a signer becomes signer criteria
//! narrowed by its `FileAttribRef`s, and the signing scenario becomes the
//! rule's object types (131 is drivers, 12 is user-mode code). Paired
//! SHA-1, SHA-256 and page hashes of one file are grouped into one rule.
//! Options, hypervisor-enforced code integrity flags, settings, macros and
//! the policy signer lists have no place in a Palisade document; they are
//! returned in [`NativeCarryOver`](super::NativeCarryOver) so the policy
//! can be recompiled with the same identity.

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::ObjectType;
use palisade_core::codeintegrity::{
    RuleOption, VersionEx, is_reserved_policy_guid, reserved_guid_reason,
};

use super::{
    DraftBuilder, DraftRule, Fidelity, ImportError, ImportOptions, ImportOutcome,
    NativePolicyCarry, SCRIPT_TYPES, SourceFormat, USER_MODE_TYPES, clean_name, sha256_hex,
};
use crate::model::{Action, Criterion, Field, Match, Mode, Operator, RuleSetKind, SignerOptions};
use crate::native::ci::bin::decompile_cip;
use crate::native::ci::blocklist::detect_inbox_driver_blocklist;
use crate::native::ci::ir::{
    CertRoot, CiPolicy, FileRule, FileRuleKind, PolicyType, SCENARIO_KERNEL, SCENARIO_USER,
    SettingValue, Signer, SignerSet,
};
use crate::native::ci::multi::is_allow_all_rule;
use crate::native::ci::xml::parse_xml;
use crate::native::os_ids::{CERTIFIED_DRIVER_EKU_HEX, CERTIFIED_DRIVER_EKU_OID};

/// One source of a set import: a display label and its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    /// A label for the report, such as the file name.
    pub label: &'a str,
    /// The XML or binary content.
    pub bytes: &'a [u8],
}

/// Imports one code integrity policy, XML or (with
/// [`ImportOptions::allow_experimental_binary`]) binary.
///
/// # Errors
///
/// Returns [`ImportError`] if the source cannot be parsed or the draft
/// cannot be made valid.
pub fn import(bytes: &[u8], opts: &ImportOptions) -> Result<ImportOutcome, ImportError> {
    import_set(
        &[Source {
            label: "policy",
            bytes,
        }],
        opts,
    )
}

/// Imports a set of base and supplemental policies as one draft: each
/// native policy becomes its own rule sets, tagged with its GUIDs, and each
/// supplemental is linked to its base by `BasePolicyID`.
///
/// # Errors
///
/// Returns [`ImportError`] if a source cannot be parsed or the draft cannot
/// be made valid.
pub fn import_set(
    sources: &[Source<'_>],
    opts: &ImportOptions,
) -> Result<ImportOutcome, ImportError> {
    let mut parsed = Vec::with_capacity(sources.len());
    let mut any_binary = false;
    for s in sources {
        let format = super::detect_format(s.bytes);
        let policy = match format {
            Some(SourceFormat::CiBinary) => {
                if !opts.allow_experimental_binary {
                    return Err(ImportError::Format(format!(
                        "`{}` is a compiled binary policy; its import is experimental and lossy (names, IDs and macros are lost): enable it explicitly",
                        s.label
                    )));
                }
                any_binary = true;
                decompile_cip(s.bytes)
                    .map_err(|e| ImportError::Parse(format!("{}: {e}", s.label)))?
            }
            Some(SourceFormat::CiXml) => {
                parse_xml(s.bytes).map_err(|e| ImportError::Parse(format!("{}: {e}", s.label)))?
            }
            other => {
                return Err(ImportError::Format(format!(
                    "`{}` is not a code integrity policy (detected {})",
                    s.label,
                    other.map_or("nothing", SourceFormat::as_str)
                )));
            }
        };
        parsed.push((s.label, sha256_hex(s.bytes), policy));
    }
    // Bases first, then supplementals, each in GUID order, so the draft
    // does not depend on the order the files were listed in.
    parsed.sort_by(|a, b| {
        (a.2.policy_type != PolicyType::Base, a.2.policy_id)
            .cmp(&(b.2.policy_type != PolicyType::Base, b.2.policy_id))
    });
    let seed = parsed
        .iter()
        .map(|p| p.2.policy_id.to_braced_upper())
        .collect::<Vec<_>>()
        .join(",");
    let default_name = parsed
        .first()
        .map_or("Imported code integrity policy", |p| {
            p.2.friendly_name.as_str()
        })
        .to_owned();
    let format = if any_binary {
        SourceFormat::CiBinary
    } else {
        SourceFormat::CiXml
    };
    let mut b = DraftBuilder::new(opts, format, format!("ci:{seed}"), &default_name);
    for (_, sha, _) in &parsed {
        b.report.source_sha256.push(sha.clone());
    }

    let base_ids: BTreeSet<_> = parsed
        .iter()
        .filter(|p| p.2.policy_type == PolicyType::Base)
        .map(|p| p.2.policy_id)
        .collect();
    let enforcing_bases: Vec<&CiPolicy> = parsed
        .iter()
        .map(|p| &p.2)
        .filter(|p| p.policy_type == PolicyType::Base && !is_reserved_policy_guid(p.policy_id))
        .collect();
    let mode = if enforcing_bases.is_empty() {
        Mode::Audit
    } else if enforcing_bases
        .iter()
        .any(|p| !p.options.contains(&RuleOption::EnabledAuditMode))
    {
        Mode::Enforce
    } else {
        Mode::Audit
    };
    b.set_mode(mode);
    let multi_base = enforcing_bases
        .iter()
        .filter(|p| has_allow_content(p))
        .count()
        > 1;
    if multi_base {
        b.report.push(
            "policy_set",
            "bases",
            Fidelity::Approximated,
            "several base policies allow files: the OS runs a file only if every base allows it, while one Palisade policy allows a file any rule allows; their allow rules are imported disabled for review",
        );
    }

    for (label, _, policy) in &parsed {
        import_policy(&mut b, label, policy, &base_ids, multi_base, any_binary);
    }
    if b.forces_audit() && mode == Mode::Enforce {
        b.report.push(
            "option",
            "mode",
            Fidelity::Informational,
            "the source enforces; the draft is in `audit` until it is promoted",
        );
    }
    b.finish()
}

fn has_allow_content(p: &CiPolicy) -> bool {
    p.file_rules.iter().any(|r| r.kind == FileRuleKind::Allow)
        || p.scenarios
            .iter()
            .any(|s| !s.product_signers.allowed_signers.is_empty())
}

/// Import state for one native policy.
struct Ctx<'a> {
    policy: &'a CiPolicy,
    guid: String,
    label: String,
    macros: BTreeMap<String, String>,
    scripts: bool,
    supplemental: bool,
    disable_allows: bool,
    template: Option<&'static str>,
}

#[allow(clippy::too_many_lines)]
fn import_policy(
    b: &mut DraftBuilder,
    label: &str,
    policy: &CiPolicy,
    base_ids: &BTreeSet<palisade_core::Guid>,
    multi_base: bool,
    from_binary: bool,
) {
    let guid = policy.policy_id.to_braced_upper();
    let src = format!("{label} {guid}");
    record_carry_over(b, policy, from_binary);

    if detect_inbox_driver_blocklist(&[policy.policy_id]) {
        b.report.push(
            "policy",
            src,
            Fidelity::Informational,
            "the OS's inbox vulnerable driver blocklist: map it to the managed driver blocklist subscription instead of importing its rules",
        );
        b.add_policy_tag("managed-blocklist:vulnerable-drivers");
        return;
    }
    if is_reserved_policy_guid(policy.policy_id) {
        let why = reserved_guid_reason(policy.policy_id).unwrap_or("a reserved OS policy");
        b.report.push(
            "policy",
            src,
            Fidelity::Informational,
            format!("skipped: {why}, managed by the OS"),
        );
        return;
    }
    if from_binary {
        b.report.push(
            "policy",
            src.clone(),
            Fidelity::Approximated,
            "decompiled from the binary format: rule IDs, names, comments and macro names are not in it, so they are synthetic",
        );
    }
    if policy.policy_type == PolicyType::AppIdTagging {
        b.report.push(
            "policy",
            src,
            Fidelity::Unsupported,
            "AppID tagging policies tag processes for other features; Palisade has no tagging rules",
        );
        return;
    }
    let supplemental = policy.policy_type == PolicyType::Supplemental;
    if supplemental {
        let base = policy.base_policy_id.to_braced_upper();
        let detail = if base_ids.contains(&policy.base_policy_id) {
            format!(
                "supplemental policy of base {base}, linked by BasePolicyID; imported as its own rule sets"
            )
        } else {
            format!(
                "supplemental policy of base {base}, which is not in the imported set; imported as its own rule sets"
            )
        };
        b.report
            .push("policy", src.clone(), Fidelity::Mapped, detail);
    }

    let template = recognise_template(policy);
    if let Some(t) = template {
        b.report.push(
            "policy",
            src.clone(),
            Fidelity::Informational,
            format!("recognised the OS example template `{t}` by content; map it to the Palisade template or managed blocklist instead of raw rules"),
        );
        b.add_policy_tag(&format!("template:{t}"));
    }

    let macros: BTreeMap<String, String> = policy
        .macros
        .iter()
        .map(|m| (m.id.clone(), m.value.clone()))
        .collect();
    let ctx = Ctx {
        policy,
        guid: guid.clone(),
        label: clean_name(
            if policy.friendly_name.is_empty() {
                label
            } else {
                &policy.friendly_name
            },
            "Imported policy",
        ),
        macros,
        scripts: !policy
            .options
            .contains(&RuleOption::DisabledScriptEnforcement),
        supplemental,
        disable_allows: multi_base && !supplemental,
        template,
    };

    options(b, &ctx, &src);
    // Scenarios each file rule and signer is referenced from.
    let mut file_scenarios: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    let mut exception_ids: BTreeSet<&str> = BTreeSet::new();
    for sc in &policy.scenarios {
        if !matches!(sc.value, SCENARIO_KERNEL | SCENARIO_USER) {
            b.report.push(
                "signing_scenario",
                format!("{} ({})", sc.id, sc.value),
                Fidelity::Unsupported,
                "only scenarios 131 (kernel) and 12 (user mode) have a meaning",
            );
            continue;
        }
        for r in &sc.product_signers.file_rules_ref {
            file_scenarios
                .entry(r.as_str())
                .or_default()
                .insert(sc.value);
        }
        for a in &sc.product_signers.allowed_signers {
            exception_ids.extend(a.except_deny_rules.iter().map(String::as_str));
        }
        for d in &sc.product_signers.denied_signers {
            exception_ids.extend(d.except_allow_rules.iter().map(String::as_str));
        }
        for (set, name) in [
            (&sc.test_signers, "TestSigners"),
            (&sc.test_signing_signers, "TestSigningSigners"),
        ] {
            if !set.is_empty() {
                b.report.push(
                    "signing_scenario",
                    format!("{} {name}", sc.id),
                    Fidelity::Unsupported,
                    "test signers only apply on machines in test-signing mode; not imported",
                );
            }
        }
        if let Some(alg) = sc.minimum_hash_algorithm {
            b.report.push(
                "signing_scenario",
                sc.id.clone(),
                Fidelity::Informational,
                format!("MinimumHashAlgorithm {alg:#06x} kept as a compile setting"),
            );
        }
        if sc.app_id_tags.is_some() {
            b.report.push(
                "signing_scenario",
                sc.id.clone(),
                Fidelity::Unsupported,
                "AppID tags have no Palisade equivalent",
            );
        }
    }

    file_rules(b, &ctx, &file_scenarios, &exception_ids);
    signers(b, &ctx);
}

/// Records options, flags, settings and signer lists for recompilation.
fn record_carry_over(b: &mut DraftBuilder, policy: &CiPolicy, from_binary: bool) {
    let name = |id: &String| -> String {
        policy
            .signers
            .iter()
            .find(|s| &s.id == id)
            .map_or_else(|| id.clone(), |s| s.name.clone())
    };
    let mut carry = NativePolicyCarry {
        source_format: if from_binary { "ci_binary" } else { "ci_xml" }.to_owned(),
        policy_id: policy.policy_id.to_braced_upper(),
        base_policy_id: policy.base_policy_id.to_braced_upper(),
        policy_type: match policy.policy_type {
            PolicyType::Base => "base",
            PolicyType::Supplemental => "supplemental",
            PolicyType::AppIdTagging => "app_id_tagging",
        }
        .to_owned(),
        friendly_name: policy.friendly_name.clone(),
        version: policy.version.to_string(),
        options: policy.options.iter().map(|o| option_name(*o)).collect(),
        hvci_options: policy.hvci_options.bits(),
        settings: BTreeMap::new(),
        macros: policy
            .macros
            .iter()
            .map(|m| (m.id.clone(), m.value.clone()))
            .collect(),
        update_policy_signers: policy.update_policy_signers.iter().map(name).collect(),
        supplemental_policy_signers: policy
            .supplemental_policy_signers
            .iter()
            .map(name)
            .collect(),
        ci_signers: policy.ci_signers.iter().map(name).collect(),
        collection_settings: BTreeMap::new(),
        opaque_elements: policy.extensions.iter().map(|e| e.name.clone()).collect(),
    };
    for s in &policy.settings {
        let v = match &s.value {
            SettingValue::Boolean(v) => v.to_string(),
            SettingValue::DWord(v) => v.to_string(),
            SettingValue::Binary(v) => crate::native::hex_encode_upper(v),
            SettingValue::String(v) => v.clone(),
        };
        carry
            .settings
            .insert(format!("{}/{}/{}", s.provider, s.key, s.value_name), v);
    }
    for a in &policy.app_settings {
        carry.settings.insert(
            format!("AppSettings/{}/{}", a.app_manifest, a.name),
            a.values.join(";"),
        );
    }
    let guid = carry.policy_id.clone();
    if !carry.update_policy_signers.is_empty() || !carry.supplemental_policy_signers.is_empty() {
        b.report.push(
            "policy_signers",
            guid.clone(),
            Fidelity::Informational,
            format!(
                "{} update and {} supplemental policy signer(s) kept as compile settings for signed recompilation",
                carry.update_policy_signers.len(),
                carry.supplemental_policy_signers.len()
            ),
        );
    }
    if !carry.ci_signers.is_empty() {
        b.report.push(
            "policy_signers",
            guid.clone(),
            Fidelity::Informational,
            format!(
                "{} CiSigners kept as compile settings",
                carry.ci_signers.len()
            ),
        );
    }
    if carry.hvci_options != 0 {
        b.report.push(
            "hvci_options",
            guid.clone(),
            Fidelity::Informational,
            format!(
                "hypervisor-enforced code integrity flags {:#x} kept as a target-specific setting",
                carry.hvci_options
            ),
        );
    }
    if !carry.settings.is_empty() {
        b.report.push(
            "settings",
            guid.clone(),
            Fidelity::Informational,
            format!(
                "{} setting(s) kept as target-specific settings",
                carry.settings.len()
            ),
        );
    }
    for m in &policy.macros {
        b.report.push(
            "macro",
            m.id.clone(),
            Fidelity::Mapped,
            format!(
                "expanded to `{}` where it is used; the name is kept as an annotation",
                m.value
            ),
        );
    }
    for e in &policy.extensions {
        b.report.push(
            "element",
            e.name.clone(),
            Fidelity::Unsupported,
            "an element this importer does not know; kept with the compile settings, not imported",
        );
    }
    b.carry_over.policies.push(carry);
}

/// The neutral `snake_case` name of an option.
fn option_name(o: RuleOption) -> String {
    serde_json::to_value(o)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{o:?}"))
}

fn options(b: &mut DraftBuilder, ctx: &Ctx<'_>, src: &str) {
    for o in &ctx.policy.options {
        let name = option_name(*o);
        let (fidelity, detail) = match o {
            RuleOption::EnabledAuditMode => (
                Fidelity::Mapped,
                "audit mode: the policy's `mode` is `audit`".to_owned(),
            ),
            RuleOption::EnabledUmci => (
                Fidelity::Mapped,
                "user-mode code integrity: the scenario 12 rules cover user-mode object types"
                    .to_owned(),
            ),
            RuleOption::DisabledScriptEnforcement => (
                Fidelity::Mapped,
                "script enforcement off: user-mode rules do not cover scripts".to_owned(),
            ),
            RuleOption::EnabledInheritDefaultPolicy
            | RuleOption::EnabledBootMenuProtection
            | RuleOption::EnabledDebugPolicyAugmented
            | RuleOption::RequiredEvSigners => (
                Fidelity::Informational,
                "reserved or unsupported by the OS; kept as a compile option".to_owned(),
            ),
            _ => (
                Fidelity::Informational,
                "kept as a compile option for the OS-native compiler".to_owned(),
            ),
        };
        b.report
            .push("option", format!("{src} {name}"), fidelity, detail);
    }
}

/// Recognises the OS example templates by content.
fn recognise_template(p: &CiPolicy) -> Option<&'static str> {
    let allow_all = p.file_rules.iter().any(is_allow_all_rule);
    let has_deny = p.file_rules.iter().any(|r| r.kind == FileRuleKind::Deny)
        || p.scenarios
            .iter()
            .any(|s| !s.product_signers.denied_signers.is_empty());
    let other_allows = p
        .file_rules
        .iter()
        .any(|r| r.kind == FileRuleKind::Allow && !is_allow_all_rule(r));
    if allow_all && has_deny && !other_allows {
        return Some("recommended-block-rules");
    }
    if allow_all && !has_deny && !other_allows {
        return Some("allow-all");
    }
    let allowed: Vec<&Signer> = p
        .scenarios
        .iter()
        .flat_map(|s| &s.product_signers.allowed_signers)
        .filter_map(|a| p.signers.iter().find(|s| s.id == a.signer_id))
        .collect();
    if !allowed.is_empty()
        && !other_allows
        && !allow_all
        && allowed
            .iter()
            .all(|s| matches!(s.cert_root, CertRoot::Wellknown(_)) && s.file_attrib_refs.is_empty())
    {
        return Some("default-os");
    }
    None
}

fn crit(field: Field, op: Operator, values: Vec<String>) -> Match {
    Match::Criterion(Criterion::new(field, op, values))
}

/// `all` of the nodes, or the one node.
fn all(mut nodes: Vec<Match>) -> Match {
    if nodes.len() == 1 {
        nodes.pop().unwrap_or(Match::All(Vec::new()))
    } else {
        Match::All(nodes)
    }
}

/// `any` of the nodes, or the one node.
fn any(mut nodes: Vec<Match>) -> Match {
    if nodes.len() == 1 {
        nodes.pop().unwrap_or(Match::Any(Vec::new()))
    } else {
        Match::Any(nodes)
    }
}

/// Splits values into criteria of at most 25 values, as `any`.
fn chunked(field: Field, op: Operator, values: Vec<String>) -> Match {
    let max = crate::model::limits::MAX_VALUES_PER_CRITERION;
    if values.len() <= max {
        return crit(field, op, values);
    }
    any(values
        .chunks(max)
        .map(|c| crit(field, op, c.to_vec()))
        .collect())
}

/// The native version bounds of a rule as version criteria, with the OS's
/// allow and deny asymmetry ([`crate::native::ci::translate::map_version_constraint`]):
/// an allow's lone minimum is `>=` and lone maximum `<=`; a deny's lone
/// minimum is `<=` and lone maximum `>=`; a pair is inclusive, and a deny's
/// `[x, MAX]` pair is `>= x`. A deny's lone minimum of `MAX` and an
/// allow's lone minimum of `0.0.0.0` match every version.
pub(crate) fn version_tree(
    min: Option<VersionEx>,
    max: Option<VersionEx>,
    is_deny: bool,
) -> Option<Match> {
    let v = |x: VersionEx| x.to_string();
    let f = Field::MetaFileVersion;
    match (min, max) {
        (Some(lo), Some(hi)) if is_deny && hi == VersionEx::MAX => {
            Some(crit(f, Operator::VersionGe, vec![v(lo)]))
        }
        (Some(lo), Some(hi)) => Some(crit(f, Operator::VersionBetween, vec![v(lo), v(hi)])),
        (Some(lo), None) if is_deny => {
            (lo != VersionEx::MAX).then(|| crit(f, Operator::VersionLe, vec![v(lo)]))
        }
        (Some(lo), None) => {
            (lo != VersionEx::ZERO).then(|| crit(f, Operator::VersionGe, vec![v(lo)]))
        }
        (None, Some(hi)) if is_deny => Some(crit(f, Operator::VersionGe, vec![v(hi)])),
        (None, Some(hi)) => Some(crit(f, Operator::VersionLe, vec![v(hi)])),
        (None, None) => None,
    }
}

/// A native `FilePath` (or legacy path) pattern as a Palisade path value:
/// the native `*` matches across `\`, which Palisade writes `**`.
pub(crate) fn native_path(p: &str) -> (Operator, String) {
    if !p.contains(['*', '?']) {
        return (Operator::Equals, p.to_owned());
    }
    let mut out = String::with_capacity(p.len() + 4);
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '*' {
            while chars.peek() == Some(&'*') {
                chars.next();
            }
            out.push_str("**");
        } else {
            out.push(c);
        }
    }
    (Operator::Wildcard, out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum HashVariant {
    Sha256,
    Sha1,
    PageSha256,
    PageSha1,
}

impl HashVariant {
    const fn field(self) -> Field {
        match self {
            Self::Sha256 => Field::HashAuthenticodeSha256,
            Self::Sha1 => Field::HashAuthenticodeSha1,
            Self::PageSha256 => Field::HashPageSha256,
            Self::PageSha1 => Field::HashPageSha1,
        }
    }
}

/// The variant and friendly-name stem of a hash rule.
fn hash_variant(fr: &FileRule) -> Option<(HashVariant, String)> {
    let hash = fr.hash.as_deref()?;
    let name = fr.friendly_name.clone().unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    for (suffix, page) in [
        (" hash page sha256", true),
        (" hash page sha1", true),
        (" hash sha256", false),
        (" hash sha1", false),
    ] {
        if lower.ends_with(suffix) {
            let stem = name[..name.len() - suffix.len()].to_owned();
            let v = match (page, hash.len()) {
                (true, 64) => HashVariant::PageSha256,
                (true, _) => HashVariant::PageSha1,
                (false, 64) => HashVariant::Sha256,
                (false, _) => HashVariant::Sha1,
            };
            return Some((v, stem));
        }
    }
    let v = if hash.len() == 64 {
        HashVariant::Sha256
    } else {
        HashVariant::Sha1
    };
    Some((v, name))
}

fn object_types(scenarios: &BTreeSet<u32>, scripts: bool, packaged_only: bool) -> Vec<ObjectType> {
    if packaged_only {
        return vec![ObjectType::PackagedApp];
    }
    let mut out = Vec::new();
    if scenarios.contains(&SCENARIO_KERNEL) {
        out.push(ObjectType::Driver);
    }
    if scenarios.contains(&SCENARIO_USER) {
        out.extend_from_slice(USER_MODE_TYPES);
        if scripts {
            out.extend_from_slice(SCRIPT_TYPES);
        }
    }
    out
}

/// What the identity conditions of a file rule became.
struct Converted {
    tree: Match,
    /// Notes for the report.
    notes: Vec<String>,
    /// A narrowing condition was dropped, so an allow would be wider.
    widened: bool,
}

/// The identity conditions of a non-hash file rule (name, path, package,
/// version and hosting applications).
fn rule_tree(ctx: &Ctx<'_>, fr: &FileRule, is_deny: bool) -> Result<Converted, String> {
    let mut parts = Vec::new();
    let mut notes = Vec::new();
    let mut widened = false;
    let names = [
        (
            &fr.file_name,
            Field::MetaOriginalFilename,
            "OriginalFileName",
        ),
        (&fr.internal_name, Field::MetaInternalName, "InternalName"),
        (
            &fr.file_description,
            Field::MetaFileDescription,
            "FileDescription",
        ),
        (&fr.product_name, Field::MetaProductName, "ProductName"),
    ];
    for (value, field, level) in names {
        if let Some(v) = value {
            let op = if v.contains(['*', '?']) {
                Operator::Wildcard
            } else {
                Operator::Equals
            };
            parts.push(crit(field, op, vec![v.clone()]));
            notes.push(format!("FileName rule at level {level}"));
        }
    }
    if let Some(pfn) = &fr.package_family_name {
        let op = if pfn.contains(['*', '?']) {
            Operator::Wildcard
        } else {
            Operator::Equals
        };
        parts.push(crit(Field::PackageFamilyName, op, vec![pfn.clone()]));
        notes.push("package family name".to_owned());
        if let Some(v) = fr.package_version
            && v != VersionEx::ZERO
        {
            notes.push(format!(
                "minimum package version {v} has no Palisade fact and is dropped"
            ));
            widened = !is_deny;
        }
    }
    if let Some(p) = &fr.file_path {
        let (op, value) = native_path(p);
        parts.push(crit(Field::PathFull, op, vec![value]));
        notes.push("FilePath rule".to_owned());
    }
    if let Some(t) = version_tree(fr.minimum_file_version, fr.maximum_file_version, is_deny) {
        parts.push(t);
    }
    if let Some(app_ids) = &fr.app_ids {
        let (hosts, expanded) = expand_app_ids(ctx, app_ids);
        if hosts.is_empty() {
            notes.push(format!(
                "AppIDs `{app_ids}` expand to nothing and are dropped"
            ));
            widened = !is_deny;
        } else {
            parts.push(crit(Field::ParentFileName, Operator::Equals, hosts));
            notes.push(format!("hosting applications from AppIDs{expanded}"));
        }
    }
    if parts.is_empty() {
        return Err("no condition Palisade can test".to_owned());
    }
    for k in fr.extra_attrs.keys() {
        notes.push(format!(
            "attribute `{k}` has no Palisade fact and is dropped"
        ));
        widened = widened || !is_deny;
    }
    Ok(Converted {
        tree: all(parts),
        notes,
        widened,
    })
}

/// Expands `$(Macro)` references in an `AppIDs` value.
fn expand_app_ids(ctx: &Ctx<'_>, raw: &str) -> (Vec<String>, String) {
    let mut out = Vec::new();
    let mut used = Vec::new();
    for part in raw.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        if let Some(id) = part.strip_prefix("$(").and_then(|p| p.strip_suffix(')')) {
            if let Some(v) = ctx.macros.get(id) {
                used.push(id.to_owned());
                out.extend(
                    v.split(';')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(str::to_owned),
                );
            }
        } else {
            out.push(part.to_owned());
        }
    }
    out.sort();
    out.dedup();
    let note = if used.is_empty() {
        String::new()
    } else {
        format!(" (macro {} expanded)", used.join(", "))
    };
    (out, note)
}

/// A hash group being assembled.
#[derive(Default)]
struct HashGroup {
    values: BTreeMap<HashVariant, Vec<String>>,
    items: Vec<(usize, HashVariant)>,
    name: String,
    first_id: String,
}

#[allow(clippy::too_many_lines)]
fn file_rules(
    b: &mut DraftBuilder,
    ctx: &Ctx<'_>,
    scenarios: &BTreeMap<&str, BTreeSet<u32>>,
    exception_ids: &BTreeSet<&str>,
) {
    let policy = ctx.policy;
    // (kind, stem, scenarios, app ids) -> group
    let mut groups: BTreeMap<(FileRuleKind, String, Vec<u32>, Option<String>), HashGroup> =
        BTreeMap::new();
    for fr in &policy.file_rules {
        if fr.kind == FileRuleKind::FileAttrib {
            continue; // Imported with the signers that reference them.
        }
        let src = fr.id.clone();
        let Some(sc) = scenarios.get(fr.id.as_str()) else {
            let detail = if exception_ids.contains(fr.id.as_str()) {
                "used only as a signer exception; imported with the signer"
            } else {
                "not referenced by any signing scenario, so the OS ignores it; not imported"
            };
            b.report
                .push("file_rule", src, Fidelity::Informational, detail);
            continue;
        };
        let is_deny = fr.kind == FileRuleKind::Deny;
        if is_allow_all_rule(fr) {
            let detail = if ctx.template.is_some() {
                "allow-all rule of a recognised template: Palisade expresses it with the template, not a rule"
            } else {
                "allow-all rule (`FileName=\"*\"`): not imported, because it would let every file run; set `unknown.default` to allow instead if that is meant"
            };
            b.report.push(
                "file_rule",
                src,
                if ctx.template.is_some() {
                    Fidelity::Informational
                } else {
                    Fidelity::Approximated
                },
                detail,
            );
            continue;
        }
        if ctx.supplemental && is_deny {
            b.report.push(
                "file_rule",
                src,
                Fidelity::Informational,
                "deny rule in a supplemental policy: the OS ignores it; not imported",
            );
            continue;
        }
        if let Some((variant, stem)) = hash_variant(fr) {
            let key = (
                fr.kind,
                stem.clone(),
                sc.iter().copied().collect(),
                fr.app_ids.clone(),
            );
            let item = b
                .report
                .push("file_rule", src.clone(), Fidelity::Mapped, "hash rule");
            let g = groups.entry(key).or_default();
            if g.name.is_empty() {
                g.name = if stem.is_empty() { src.clone() } else { stem };
                g.first_id = src;
            }
            let hash = fr.hash.clone().unwrap_or_default().to_ascii_lowercase();
            let vals = g.values.entry(variant).or_default();
            if !vals.contains(&hash) {
                vals.push(hash);
            }
            g.items.push((item, variant));
            continue;
        }
        let item = b
            .report
            .push("file_rule", src.clone(), Fidelity::Mapped, "");
        let conv = match rule_tree(ctx, fr, is_deny) {
            Ok(c) => c,
            Err(why) => {
                set_item(b, item, Fidelity::Unsupported, why);
                continue;
            }
        };
        let packaged = fr.package_family_name.is_some();
        let name = fr.friendly_name.clone().unwrap_or_else(|| fr.id.clone());
        let mut rule = DraftRule::new(
            format!("{}:file:{}", ctx.guid, fr.id),
            &name,
            conv.tree,
            if is_deny {
                Action::deny()
            } else {
                Action::Allow {}
            },
        );
        rule.object_types = object_types(sc, ctx.scripts, packaged);
        rule.items.push(item);
        let mut detail = conv.notes.join("; ");
        let mut fidelity = Fidelity::Mapped;
        if conv.widened {
            rule.enabled = false;
            fidelity = Fidelity::Approximated;
            detail.push_str("; imported disabled because a dropped condition would widen it");
        }
        annotate(ctx, &mut rule, &fr.id, fr.comment.as_deref());
        set_item(b, item, fidelity, detail);
        push_rule(b, ctx, rule, is_deny);
    }

    for ((kind, _, sc, app_ids), g) in groups {
        let is_deny = kind == FileRuleKind::Deny;
        let mut hashes = Vec::new();
        let has_strong = g.values.contains_key(&HashVariant::Sha256);
        for (variant, values) in &g.values {
            // An allow keeps only the SHA-256 Authenticode hash when there is
            // one: SHA-1 and page hashes are weaker identities, and the
            // agent checks the whole-image hash.
            if !is_deny && has_strong && *variant != HashVariant::Sha256 {
                continue;
            }
            hashes.push(chunked(variant.field(), Operator::Equals, values.clone()));
        }
        let mut parts = vec![any(hashes)];
        let scs: BTreeSet<u32> = sc.into_iter().collect();
        if let Some(a) = &app_ids {
            let (hosts, _) = expand_app_ids(ctx, a);
            if !hosts.is_empty() {
                parts.push(crit(Field::ParentFileName, Operator::Equals, hosts));
            }
        }
        let mut rule = DraftRule::new(
            format!("{}:hash:{}", ctx.guid, g.first_id),
            &g.name,
            all(parts),
            if is_deny {
                Action::deny()
            } else {
                Action::Allow {}
            },
        );
        rule.object_types = object_types(&scs, ctx.scripts, false);
        rule.items = g.items.iter().map(|(i, _)| *i).collect();
        let paired = g.values.len() > 1;
        for &(i, variant) in &g.items {
            let folded = !is_deny && has_strong && variant != HashVariant::Sha256;
            let (fidelity, detail) = if folded {
                (
                    Fidelity::Approximated,
                    format!(
                        "{variant:?} hash folded into the SHA-256 Authenticode hash of the same file: the allow does not accept the weaker hash alone"
                    ),
                )
            } else if paired {
                (
                    Fidelity::Mapped,
                    format!("{variant:?} hash, grouped with the other hashes of the same file"),
                )
            } else {
                (Fidelity::Mapped, format!("{variant:?} hash rule"))
            };
            set_item(b, i, fidelity, detail);
        }
        annotate(ctx, &mut rule, &g.first_id, None);
        push_rule(b, ctx, rule, is_deny);
    }
}

fn set_item(b: &mut DraftBuilder, i: usize, fidelity: Fidelity, detail: impl Into<String>) {
    if let Some(item) = b.report.items.get_mut(i) {
        item.fidelity = fidelity;
        item.detail = detail.into();
    }
    b.report.recount();
}

/// Adds the native IDs as tags, so the policy can be recompiled with them.
fn annotate(ctx: &Ctx<'_>, rule: &mut DraftRule, native_id: &str, comment: Option<&str>) {
    rule.tags.push(format!("native-id:{native_id}"));
    rule.tags.push(format!("native-policy:{}", ctx.guid));
    if let Some(c) = comment {
        rule.comment = Some(c.to_owned());
    }
}

fn push_rule(b: &mut DraftBuilder, ctx: &Ctx<'_>, mut rule: DraftRule, is_deny: bool) {
    if ctx.disable_allows && !is_deny {
        rule.enabled = false;
    }
    let role = if ctx.supplemental {
        "supplemental"
    } else {
        "base"
    };
    let (key, name, kind) = if is_deny {
        (
            format!("{}:deny", ctx.guid),
            format!("{} - deny", ctx.label),
            RuleSetKind::Blocklist,
        )
    } else {
        (
            format!("{}:allow", ctx.guid),
            format!("{} - allow", ctx.label),
            RuleSetKind::Allowlist,
        )
    };
    let name: String = name.chars().take(128).collect();
    b.add_rule(&key, &name, kind, rule);
    let mut tags = vec![
        format!("native-policy-id:{}", ctx.guid),
        format!("native-policy-type:{role}"),
    ];
    if ctx.supplemental {
        tags.push(format!(
            "native-base-policy-id:{}",
            ctx.policy.base_policy_id.to_braced_upper()
        ));
    }
    b.describe_set(
        &key,
        Some(format!(
            "Imported from the OS-native {role} policy {} ({}).",
            ctx.label, ctx.guid
        )),
        &tags,
    );
}

/// Decodes an EKU value (`01 <len> <DER OID content>`) to a dotted OID.
pub(crate) fn eku_oid(value_hex: &str) -> Option<String> {
    if value_hex.eq_ignore_ascii_case(CERTIFIED_DRIVER_EKU_HEX) {
        return Some(CERTIFIED_DRIVER_EKU_OID.to_owned());
    }
    let bytes = crate::native::hex_decode(value_hex).ok()?;
    let (&len, content) = bytes.get(1..)?.split_first()?;
    if usize::from(len) != content.len() || content.is_empty() {
        return None;
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut acc: u64 = 0;
    for &byte in content {
        acc = acc.checked_mul(128)?.checked_add(u64::from(byte & 0x7f))?;
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (acc / 40).min(2);
                arcs.push(first);
                arcs.push(acc - first * 40);
            } else {
                arcs.push(acc);
            }
            acc = 0;
        }
    }
    if content.last().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    Some(
        arcs.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// The level of a signer, in Palisade's neutral names.
fn signer_level(ctx: &Ctx<'_>, s: &Signer, certified: bool) -> &'static str {
    let attribs: Vec<&FileRule> = s
        .file_attrib_refs
        .iter()
        .filter_map(|id| ctx.policy.file_rules.iter().find(|r| &r.id == id))
        .collect();
    let named = attribs.iter().any(|a| {
        a.file_name.is_some()
            || a.internal_name.is_some()
            || a.file_description.is_some()
            || a.product_name.is_some()
    });
    match (
        certified,
        s.cert_publisher.is_some(),
        named,
        attribs.is_empty(),
    ) {
        (true, true, true, _) => "CertifiedDriverFilePublisher",
        (true, true, false, _) => "CertifiedDriverPublisher",
        (true, false, _, _) => "CertifiedDriver",
        (false, true, true, _) => "FilePublisher",
        (false, _, false, false) => "SignedVersion",
        (false, true, false, true) => "Publisher",
        (false, false, _, _) if matches!(s.cert_root, CertRoot::Wellknown(_)) => "RootCertificate",
        _ => "PcaCertificate",
    }
}

/// One signer's criteria. `Err` means it cannot be expressed.
fn signer_tree(
    ctx: &Ctx<'_>,
    s: &Signer,
    is_deny: bool,
) -> Result<(Converted, &'static str), String> {
    let mut parts = Vec::new();
    let mut notes = Vec::new();
    let mut widened = false;
    let mut options = SignerOptions::default();
    if let Some(t) = &s.sign_time_after {
        let t = if t.ends_with('Z') || t.contains('+') {
            t.clone()
        } else {
            format!("{t}Z")
        };
        options.signed_after = Some(t);
        notes.push("SignTimeAfter as `signed_after`".to_owned());
    }
    match &s.cert_root {
        CertRoot::Tbs(h) => {
            let mut c = Criterion::new(
                Field::SignerTbsHash,
                Operator::Equals,
                [h.to_ascii_lowercase()],
            );
            if options != SignerOptions::default() {
                c.signer = Some(Box::new(options.clone()));
            }
            parts.push(Match::Criterion(c));
        }
        CertRoot::Wellknown(id) => {
            return Err(format!(
                "well-known root {id:#04x}: Palisade has no built-in root alias for it yet; use the recognised template or a TBS hash"
            ));
        }
    }
    if let Some(p) = &s.cert_publisher {
        parts.push(crit(
            Field::SignerPublisher,
            Operator::Equals,
            vec![p.clone()],
        ));
    }
    if let Some(i) = &s.cert_issuer {
        parts.push(crit(Field::SignerIssuer, Operator::Equals, vec![i.clone()]));
    }
    let mut certified = false;
    let mut oids = Vec::new();
    for eku_id in &s.cert_ekus {
        let Some(eku) = ctx.policy.ekus.iter().find(|e| &e.id == eku_id) else {
            notes.push(format!("EKU `{eku_id}` is not defined and is dropped"));
            widened = widened || !is_deny;
            continue;
        };
        match eku_oid(&eku.value_hex) {
            Some(oid) => {
                certified |= oid == CERTIFIED_DRIVER_EKU_OID;
                oids.push(oid);
            }
            None => {
                notes.push(format!(
                    "EKU `{eku_id}` value cannot be decoded and is dropped"
                ));
                widened = widened || !is_deny;
            }
        }
    }
    if !oids.is_empty() {
        // The certificate must have every EKU the signer lists.
        parts.push(crit(Field::SignerEku, Operator::AllOf, oids));
    }
    if s.cert_oem_id.is_some() {
        notes.push("CertOemID has no Palisade fact and is dropped".to_owned());
        widened = widened || !is_deny;
    }
    let mut attrib_trees = Vec::new();
    for id in &s.file_attrib_refs {
        let Some(fa) = ctx.policy.file_rules.iter().find(|r| &r.id == id) else {
            notes.push(format!(
                "FileAttribRef `{id}` is not defined and is dropped"
            ));
            widened = widened || !is_deny;
            continue;
        };
        match rule_tree(ctx, fa, is_deny) {
            Ok(c) => {
                widened |= c.widened;
                notes.extend(c.notes);
                attrib_trees.push(c.tree);
            }
            Err(why) => {
                notes.push(format!("FileAttrib `{id}`: {why}"));
                widened = widened || !is_deny;
            }
        }
    }
    if !attrib_trees.is_empty() {
        parts.push(any(attrib_trees));
    }
    let level = signer_level(ctx, s, certified);
    Ok((
        Converted {
            tree: all(parts),
            notes,
            widened,
        },
        level,
    ))
}

/// The identity of an exception file rule.
fn exception_tree(ctx: &Ctx<'_>, id: &str) -> Option<Match> {
    let fr = ctx.policy.file_rules.iter().find(|r| r.id == id)?;
    if let Some(h) = &fr.hash {
        let field = if h.len() == 64 {
            Field::HashAuthenticodeSha256
        } else {
            Field::HashAuthenticodeSha1
        };
        return Some(crit(field, Operator::Equals, vec![h.to_ascii_lowercase()]));
    }
    rule_tree(ctx, fr, fr.kind == FileRuleKind::Deny)
        .ok()
        .map(|c| c.tree)
}

#[allow(clippy::too_many_lines)]
fn signers(b: &mut DraftBuilder, ctx: &Ctx<'_>) {
    // (signer id, is deny, exceptions) -> scenarios
    let mut uses: BTreeMap<(String, bool, Vec<String>), BTreeSet<u32>> = BTreeMap::new();
    for sc in &ctx.policy.scenarios {
        if !matches!(sc.value, SCENARIO_KERNEL | SCENARIO_USER) {
            continue;
        }
        let SignerSet {
            allowed_signers,
            denied_signers,
            ..
        } = &sc.product_signers;
        for a in allowed_signers {
            let mut ex = a.except_deny_rules.clone();
            ex.sort();
            uses.entry((a.signer_id.clone(), false, ex))
                .or_default()
                .insert(sc.value);
        }
        for d in denied_signers {
            let mut ex = d.except_allow_rules.clone();
            ex.sort();
            uses.entry((d.signer_id.clone(), true, ex))
                .or_default()
                .insert(sc.value);
        }
    }
    let referenced: BTreeSet<&str> = uses.keys().map(|k| k.0.as_str()).collect();
    let policy_signer_ids: BTreeSet<&str> = ctx
        .policy
        .update_policy_signers
        .iter()
        .chain(&ctx.policy.supplemental_policy_signers)
        .chain(&ctx.policy.ci_signers)
        .map(String::as_str)
        .collect();
    for s in &ctx.policy.signers {
        if !referenced.contains(s.id.as_str()) {
            let detail = if policy_signer_ids.contains(s.id.as_str()) {
                "a policy signer, kept as a compile setting"
            } else {
                "not referenced by any signing scenario; not imported"
            };
            b.report
                .push("signer", s.id.clone(), Fidelity::Informational, detail);
        }
    }
    for ((signer_id, is_deny, exceptions), scs) in uses {
        let src = signer_id.clone();
        let Some(s) = ctx.policy.signers.iter().find(|s| s.id == signer_id) else {
            b.report.push(
                "signer",
                src,
                Fidelity::Unsupported,
                "referenced by a signing scenario but not defined",
            );
            continue;
        };
        if ctx.supplemental && is_deny {
            b.report.push(
                "signer",
                src,
                Fidelity::Informational,
                "denied signer in a supplemental policy: the OS ignores it; not imported",
            );
            continue;
        }
        let (conv, level) = match signer_tree(ctx, s, is_deny) {
            Ok(v) => v,
            Err(why) => {
                let fidelity = if ctx.template.is_some() {
                    Fidelity::Informational
                } else {
                    Fidelity::Unsupported
                };
                let detail = if ctx.template.is_some() {
                    format!("{why}; covered by the recognised template")
                } else {
                    why
                };
                b.report.push("signer", src, fidelity, detail);
                continue;
            }
        };
        let item = b.report.push("signer", src.clone(), Fidelity::Mapped, "");
        let mut tree = conv.tree;
        let mut notes = conv.notes;
        let mut widened = conv.widened;
        if !exceptions.is_empty() {
            let mut ex_trees = Vec::new();
            for id in &exceptions {
                match exception_tree(ctx, id) {
                    Some(t) => ex_trees.push(t),
                    None => {
                        notes.push(format!(
                            "exception `{id}` cannot be expressed and is dropped"
                        ));
                        widened = widened || !is_deny;
                    }
                }
            }
            if ex_trees.len() == exceptions.len() {
                notes.push(format!(
                    "{} {} exception(s) as `not`",
                    exceptions.len(),
                    if is_deny {
                        "ExceptAllowRule"
                    } else {
                        "ExceptDenyRule"
                    }
                ));
            }
            if !ex_trees.is_empty() {
                tree = all(vec![tree, Match::Not(Box::new(any(ex_trees)))]);
            }
        }
        let mut rule = DraftRule::new(
            format!("{}:signer:{}:{is_deny}", ctx.guid, s.id),
            &format!("{} ({level})", s.name),
            tree,
            if is_deny {
                Action::deny()
            } else {
                Action::Allow {}
            },
        );
        rule.object_types = object_types(&scs, ctx.scripts, false);
        rule.items.push(item);
        let mut fidelity = Fidelity::Mapped;
        let mut detail = format!("{level} signer rule");
        if !notes.is_empty() {
            detail.push_str("; ");
            detail.push_str(&notes.join("; "));
        }
        if widened {
            rule.enabled = false;
            fidelity = Fidelity::Approximated;
            detail.push_str("; imported disabled because a dropped condition would widen it");
        }
        annotate(ctx, &mut rule, &s.id, s.comment.as_deref());
        set_item(b, item, fidelity, detail);
        push_rule(b, ctx, rule, is_deny);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::ci::ir::{AllowedSigner, DeniedSigner, Origin, deterministic_guid};
    use crate::native::ci::xml::{XmlEmitOptions, emit_xml};

    #[test]
    fn dropped_except_deny_rule_disables_widened_allow_while_denied_signer_stays_enabled() {
        let mut pol = CiPolicy::new_base(deterministic_guid("ci-xml-ex-widen"), "ExWiden");
        pol.options.insert(RuleOption::EnabledUmci);

        pol.signers.push(Signer {
            id: "ID_SIGNER_ALLOW".into(),
            name: "Allowed Publisher".into(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("AA".repeat(32)),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some("Allowed Corp".into()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::Manual,
            backref: None,
        });
        pol.signers.push(Signer {
            id: "ID_SIGNER_DENY".into(),
            name: "Denied Publisher".into(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("BB".repeat(32)),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some("Denied Corp".into()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::Manual,
            backref: None,
        });
        // Unexpressible empty exception rules (no hash/name/path/version)
        pol.file_rules
            .push(FileRule::new("ID_DENY_EMPTY", FileRuleKind::Deny));
        pol.file_rules
            .push(FileRule::new("ID_ALLOW_EMPTY", FileRuleKind::Allow));

        pol.scenarios[1]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_ALLOW".into(),
                except_deny_rules: vec!["ID_DENY_EMPTY".into()],
            });
        pol.scenarios[1]
            .product_signers
            .denied_signers
            .push(DeniedSigner {
                signer_id: "ID_SIGNER_DENY".into(),
                except_allow_rules: vec!["ID_ALLOW_EMPTY".into()],
            });

        let xml = emit_xml(&pol, &XmlEmitOptions::default()).unwrap();
        let outcome = import(&xml, &ImportOptions::default()).unwrap();

        let all_rules: Vec<_> = outcome
            .document
            .rule_sets
            .iter()
            .flat_map(|rs| rs.rules.iter())
            .collect();
        let allow_rule = all_rules
            .iter()
            .find(|r| r.name.contains("Allowed Publisher"))
            .expect("imported allow signer rule");
        assert!(
            !allow_rule.enabled,
            "dropping an ExceptDenyRule widens an AllowSigner and MUST import disabled"
        );

        let deny_rule = all_rules
            .iter()
            .find(|r| r.name.contains("Denied Publisher"))
            .expect("imported deny signer rule");
        assert!(
            deny_rule.enabled,
            "dropping an ExceptAllowRule on a DeniedSigner does not widen allows"
        );

        assert!(outcome.report.items.iter().any(|i| {
            i.source == "ID_SIGNER_ALLOW"
                && i.fidelity == Fidelity::Approximated
                && i.detail
                    .contains("imported disabled because a dropped condition would widen it")
        }));
    }
}
