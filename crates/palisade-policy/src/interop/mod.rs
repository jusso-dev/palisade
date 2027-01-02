//! Import, export and migration between Palisade policy documents and
//! OS-native and generic rule formats (#194).
//!
//! Every importer turns its source into a **draft** [`PolicyDocument`] and
//! a [`FidelityReport`] that lists each source construct as `mapped`
//! (exact), `approximated` (semantics differ, with the reason),
//! `unsupported` (dropped, with the reason) or `informational`.
//!
//! - [`ci_xml`]: the OS-native code integrity policy, as XML (base,
//!   supplemental and sets of both) or, experimentally, as a compiled
//!   binary. It is the inverse of [`crate::native::ci::translate`], so
//!   `import(compile(x))` gives back the representable part of `x`.
//! - [`legacy_xml`]: the OS-native legacy rule-collection policy.
//! - [`list`]: generic CSV, JSON, NDJSON and one-hash-per-line lists, with
//!   column mapping and per-row validation.
//! - [`merge`]: merging a draft into an existing document, or replacing
//!   the rule sets it targets, with a change set for dry runs.
//! - [`export`]: flattened CSV of the rules of a document. YAML export is
//!   [`crate::dsl::to_string`].
//!
//! # Guardrails
//!
//! A draft is never more permissive than its source. Where a source
//! construct cannot be mapped exactly and dropping part of it would widen
//! an allow rule, the rule is imported **disabled** and reported as
//! `approximated`. Every draft is then validated
//! ([`PolicyDocument::validate`]): a rule the validator rejects is
//! removed and reported as `unsupported` with the validator's message, so
//! the draft that is returned always validates. The static rule
//! guardrails (`G001`–`G011`, [`crate::analysis::guardrails`]) run last,
//! and their findings are returned with the draft and linked from the
//! report.
//!
//! Importers are pure: they read no clock, file or setting. Rule and rule
//! set IDs are derived from the source, so importing the same source twice
//! gives the same IDs; [`ImportOptions::id_salt`] derives fresh ones.

#![forbid(unsafe_code)]

pub mod ci_xml;
pub mod export;
pub mod legacy_xml;
pub mod list;
pub mod merge;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::{ObjectType, ScriptKind, Uuid7};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::analysis::guardrails::{RuleGuardFinding, RuleGuardSettings, lint_document};
use crate::model::{
    Action, Date, Effects, EnforcementOverride, Match, Metadata, Mode, ModeOptions, OnExpire,
    PerfExclusions, PerfSettings, Policy, PolicyDocument, PolicyId, PolicySettings,
    PrecedenceModel, PrecedenceOptions, Rule, RuleId, RuleMetadata, RuleSet, RuleSetId,
    RuleSetKind, RuleSource, Timestamp, UnknownPolicy,
};
use crate::model::{GovernanceSettings, Os};
use crate::native::ci::bin::FormatVersion;
use crate::validate::{Severity, ValidationError};

/// How exactly one source construct was carried into the draft.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    /// Carried over with the same meaning.
    Mapped,
    /// Carried over, but its meaning differs; the detail says how.
    Approximated,
    /// Dropped; the detail says why.
    Unsupported,
    /// Recorded for the reader; nothing to map.
    Informational,
}

impl Fidelity {
    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Approximated => "approximated",
            Self::Unsupported => "unsupported",
            Self::Informational => "informational",
        }
    }
}

/// The format of an import source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceFormat {
    /// OS-native code integrity policy XML.
    CiXml,
    /// OS-native compiled code integrity policy (`.cip`, optionally in PKCS#7).
    CiBinary,
    /// OS-native legacy rule-collection policy XML.
    LegacyXml,
    /// RFC 4180 CSV.
    Csv,
    /// A JSON array of objects.
    Json,
    /// One JSON object per line.
    Ndjson,
    /// One hash per line (an IOC list).
    HashList,
    /// A Palisade policy document (YAML or JSON).
    PalisadeYaml,
}

impl SourceFormat {
    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CiXml => "ci_xml",
            Self::CiBinary => "ci_binary",
            Self::LegacyXml => "legacy_xml",
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Ndjson => "ndjson",
            Self::HashList => "hash_list",
            Self::PalisadeYaml => "palisade_yaml",
        }
    }
}

/// One entry of a [`FidelityReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FidelityItem {
    /// The kind of source construct, such as `file_rule`, `signer`, `option` or `row`.
    pub construct: String,
    /// Where it is in the source: a native ID, a rule name, or a row number.
    pub source: String,
    /// How it was carried over.
    pub fidelity: Fidelity,
    /// What happened, and why.
    pub detail: String,
    /// The draft rules it became.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_ids: Vec<RuleId>,
    /// Guardrail codes (`G001`–`G011`) the draft rules raise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lints: Vec<String>,
}

/// Counts of [`FidelityItem`]s by [`Fidelity`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FidelitySummary {
    /// Items mapped exactly.
    pub mapped: usize,
    /// Items approximated.
    pub approximated: usize,
    /// Items dropped.
    pub unsupported: usize,
    /// Informational items.
    pub informational: usize,
}

/// What an import carried over, construct by construct.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FidelityReport {
    /// The source format.
    pub source_format: SourceFormat,
    /// Lowercase hex SHA-256 of each source, in import order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_sha256: Vec<String>,
    /// Counts by fidelity.
    pub summary: FidelitySummary,
    /// Every item, in source order.
    pub items: Vec<FidelityItem>,
}

impl FidelityReport {
    /// An empty report for `format`.
    #[must_use]
    pub const fn new(format: SourceFormat) -> Self {
        Self {
            source_format: format,
            source_sha256: Vec::new(),
            summary: FidelitySummary {
                mapped: 0,
                approximated: 0,
                unsupported: 0,
                informational: 0,
            },
            items: Vec::new(),
        }
    }

    /// Adds an item and returns its index.
    pub fn push(
        &mut self,
        construct: impl Into<String>,
        source: impl Into<String>,
        fidelity: Fidelity,
        detail: impl Into<String>,
    ) -> usize {
        self.items.push(FidelityItem {
            construct: construct.into(),
            source: source.into(),
            fidelity,
            detail: detail.into(),
            rule_ids: Vec::new(),
            lints: Vec::new(),
        });
        match fidelity {
            Fidelity::Mapped => self.summary.mapped += 1,
            Fidelity::Approximated => self.summary.approximated += 1,
            Fidelity::Unsupported => self.summary.unsupported += 1,
            Fidelity::Informational => self.summary.informational += 1,
        }
        self.items.len().saturating_sub(1)
    }

    /// Recomputes [`FidelityReport::summary`] from the items.
    pub fn recount(&mut self) {
        let mut s = FidelitySummary::default();
        for item in &self.items {
            match item.fidelity {
                Fidelity::Mapped => s.mapped += 1,
                Fidelity::Approximated => s.approximated += 1,
                Fidelity::Unsupported => s.unsupported += 1,
                Fidelity::Informational => s.informational += 1,
            }
        }
        self.summary = s;
    }

    /// Whether nothing was approximated or dropped.
    #[must_use]
    pub const fn is_lossless(&self) -> bool {
        self.summary.approximated == 0 && self.summary.unsupported == 0
    }

    /// The items of one fidelity.
    pub fn of(&self, fidelity: Fidelity) -> impl Iterator<Item = &FidelityItem> {
        self.items.iter().filter(move |i| i.fidelity == fidelity)
    }

    /// Renders the report as Markdown.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let s = self.summary;
        let mut out = format!(
            "# Import fidelity report\n\nSource format: `{}`\n\n| Mapped | Approximated | Unsupported | Informational |\n|---:|---:|---:|---:|\n| {} | {} | {} | {} |\n",
            self.source_format.as_str(),
            s.mapped,
            s.approximated,
            s.unsupported,
            s.informational
        );
        for sha in &self.source_sha256 {
            out.push_str(&format!("\nSource SHA-256: `{sha}`\n"));
        }
        for fidelity in [
            Fidelity::Unsupported,
            Fidelity::Approximated,
            Fidelity::Informational,
            Fidelity::Mapped,
        ] {
            let items: Vec<&FidelityItem> = self.of(fidelity).collect();
            if items.is_empty() {
                continue;
            }
            out.push_str(&format!(
                "\n## {} ({})\n\n| Construct | Source | Detail | Rules | Lints |\n|---|---|---|---|---|\n",
                fidelity.as_str(),
                items.len()
            ));
            for i in items {
                let rules: Vec<String> = i.rule_ids.iter().map(ToString::to_string).collect();
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    md_cell(&i.construct),
                    md_cell(&i.source),
                    md_cell(&i.detail),
                    md_cell(&rules.join(", ")),
                    md_cell(&i.lints.join(", "))
                ));
            }
        }
        out
    }
}

fn md_cell(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '|' => "\\|".to_owned(),
            '\n' | '\r' => " ".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

/// Governance defaults applied to imported rules that lack them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GovernanceDefaults {
    /// `metadata.owner`.
    pub owner: Option<String>,
    /// `metadata.ticket_ref`.
    pub ticket: Option<String>,
    /// `metadata.review_by`.
    pub review_by: Option<Date>,
}

/// Options shared by every importer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    /// The draft policy's name. Unset means one derived from the source.
    pub policy_name: Option<String>,
    /// Import in `audit` whatever the source's mode, so imported allow
    /// rules are tried before they are promoted. On by default.
    pub force_audit: bool,
    /// Import every rule disabled, for review.
    pub import_disabled: bool,
    /// Mixed into every derived ID, so a second import of the same source
    /// gets fresh IDs (`--regenerate-ids`). Unset means IDs derived from
    /// the source alone.
    pub id_salt: Option<String>,
    /// Governance defaults for imported rules.
    pub governance: GovernanceDefaults,
    /// Accept the compiled binary code integrity format, which is
    /// reverse-engineered and lossy (experimental).
    pub allow_experimental_binary: bool,
    /// Guardrail settings for the final lint.
    pub guardrails: RuleGuardSettings,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            policy_name: None,
            force_audit: true,
            import_disabled: false,
            id_salt: None,
            governance: GovernanceDefaults::default(),
            allow_experimental_binary: false,
            guardrails: RuleGuardSettings::default(),
        }
    }
}

/// A validation finding of the draft, in serialisable form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftFinding {
    /// The stable validation code.
    pub code: String,
    /// `error`, `warning` or `info`.
    pub severity: String,
    /// JSON Pointer into the draft.
    pub path: String,
    /// The explanation.
    pub message: String,
}

impl From<&ValidationError> for DraftFinding {
    fn from(e: &ValidationError) -> Self {
        Self {
            code: e.code.as_str().to_owned(),
            severity: match e.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info => "info",
            }
            .to_owned(),
            path: e.path.clone(),
            message: e.message.clone(),
        }
    }
}

/// OS-native settings that have no place in a Palisade document, kept so
/// the policy can be recompiled with the same identity (#6, #189).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeCarryOver {
    /// One entry per imported native policy.
    pub policies: Vec<NativePolicyCarry>,
}

/// One native policy's compile settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePolicyCarry {
    /// The source format.
    pub source_format: String,
    /// `PolicyID`, braced uppercase.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_id: String,
    /// `BasePolicyID`, braced uppercase.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_policy_id: String,
    /// `base`, `supplemental` or `app_id_tagging`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_type: String,
    /// The friendly name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub friendly_name: String,
    /// `VersionEx`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Rule options, by Palisade's neutral `snake_case` name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    /// Hypervisor-enforced code integrity flags.
    #[serde(default)]
    pub hvci_options: u32,
    /// `Settings`, as `provider/key/value_name = value`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, String>,
    /// `Macros`, by ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub macros: BTreeMap<String, String>,
    /// Signer names allowed to update the policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub update_policy_signers: Vec<String>,
    /// Signer names allowed to sign supplemental policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supplemental_policy_signers: Vec<String>,
    /// Kernel-mode code integrity signer names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ci_signers: Vec<String>,
    /// Per-collection legacy settings, as `collection = value`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub collection_settings: BTreeMap<String, String>,
    /// Unknown elements kept by the parser, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opaque_elements: Vec<String>,
}

/// The result of an import.
#[derive(Clone, Debug)]
pub struct ImportOutcome {
    /// The draft. It validates.
    pub document: PolicyDocument,
    /// What was carried over.
    pub report: FidelityReport,
    /// Native compile settings, for sources that have them.
    pub carry_over: NativeCarryOver,
    /// Validation warnings of the draft.
    pub warnings: Vec<DraftFinding>,
    /// Static guardrail findings of the draft.
    pub guardrails: Vec<RuleGuardFinding>,
}

/// An import failed as a whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// The source could not be read in its format.
    Parse(String),
    /// The source is in a format this importer does not take.
    Format(String),
    /// Every row of a list failed, or a row failed without `skip_invalid`.
    Rows(Vec<list::RowError>),
    /// The draft does not validate for a reason that is not one rule.
    Invalid(Vec<DraftFinding>),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(m) => write!(f, "cannot read the source: {m}"),
            Self::Format(m) => write!(f, "unsupported source: {m}"),
            Self::Rows(rows) => {
                write!(f, "{} invalid row(s)", rows.len())?;
                for r in rows.iter().take(20) {
                    write!(f, "\n  row {}: {}", r.row, r.reason)?;
                }
                Ok(())
            }
            Self::Invalid(findings) => {
                write!(f, "the draft does not validate")?;
                for d in findings {
                    write!(f, "\n  {} {}: {}", d.code, d.path, d.message)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ImportError {}

/// Detects the format of a source from its content: PKCS#7 or binary
/// magic, the XML root element, or the shape of the text.
#[must_use]
pub fn detect_format(bytes: &[u8]) -> Option<SourceFormat> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        // UTF-16 text is only ever OS-native XML here.
        let text = crate::native::ci::xml::decode_xml_bytes(bytes).ok()?;
        return detect_text(&text);
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    // DER SEQUENCE (PKCS#7 SignedData) with a long-form length.
    if body.len() > 4 && body[0] == 0x30 && matches!(body[1], 0x82..=0x84) {
        return Some(SourceFormat::CiBinary);
    }
    // A raw compiled policy starts with its little-endian format version.
    if body.len() >= 0x44
        && let Some(version) = body.first_chunk::<4>()
        && FormatVersion::from_i32(i32::from_le_bytes(*version)).is_some()
    {
        return Some(SourceFormat::CiBinary);
    }
    let text = std::str::from_utf8(body).ok()?;
    detect_text(text)
}

fn detect_text(text: &str) -> Option<SourceFormat> {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('<') {
        return match xml_root_name(t)?.as_str() {
            "SiPolicy" => Some(SourceFormat::CiXml),
            name if name == crate::native::os_ids::RULECOLL_ROOT_ELEMENT
                || name == "RuleCollection" =>
            {
                Some(SourceFormat::LegacyXml)
            }
            _ => None,
        };
    }
    if t.starts_with('[') {
        return Some(SourceFormat::Json);
    }
    if t.starts_with('{') {
        let first = t.lines().next().unwrap_or("").trim();
        if first.contains("\"schema_version\"") && !first.ends_with('}') {
            return Some(SourceFormat::PalisadeYaml);
        }
        return Some(SourceFormat::Ndjson);
    }
    if t.starts_with("schema_version") || t.starts_with("# yaml-language-server") {
        return Some(SourceFormat::PalisadeYaml);
    }
    let mut lines = t
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .peekable();
    lines.peek()?;
    if lines.all(|l| {
        let token = l.split_whitespace().next().unwrap_or("");
        let hex = token.strip_prefix("0x").unwrap_or(token);
        matches!(hex.len(), 32 | 40 | 64 | 96 | 128) && hex.bytes().all(|b| b.is_ascii_hexdigit())
    }) {
        return Some(SourceFormat::HashList);
    }
    Some(SourceFormat::Csv)
}

/// The local name of the first element of an XML text.
fn xml_root_name(t: &str) -> Option<String> {
    let mut rest = t;
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix("<?") {
            rest = &after[after.find("?>")? + 2..];
        } else if let Some(after) = rest.strip_prefix("<!--") {
            rest = &after[after.find("-->")? + 3..];
        } else {
            let after = rest.strip_prefix('<')?;
            let name: String = after
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '>' | '/'))
                .collect();
            let local = name.rsplit(':').next().unwrap_or(&name).to_owned();
            return Some(local);
        }
    }
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::native::hex_encode_lower(&Sha256::digest(bytes))
}

const FALLBACK_UUID7: Uuid7 =
    match Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0]) {
        Some(id) => id,
        None => panic!("not a UUIDv7"),
    };

/// Derives a UUIDv7-shaped ID from a seed and an optional salt.
#[must_use]
pub(crate) fn derive_uuid7(salt: Option<&str>, seed: &str) -> Uuid7 {
    let mut h = Sha256::new();
    h.update(b"palisade:interop:");
    if let Some(s) = salt {
        h.update(s.as_bytes());
    }
    h.update([0x1f]);
    h.update(seed.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(b).unwrap_or(FALLBACK_UUID7)
}

fn is_disallowed_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// A valid display name: control and bidirectional formatting characters
/// become spaces, runs of spaces collapse, and the result is trimmed and
/// cut to `max` characters. Empty means `fallback`.
#[must_use]
pub(crate) fn clean_text(s: &str, max: usize, fallback: &str) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in s.chars() {
        let c = if is_disallowed_char(c) || c.is_whitespace() {
            ' '
        } else {
            c
        };
        if c == ' ' {
            if !space && !out.is_empty() {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    let cut: String = out.trim().chars().take(max).collect();
    let cut = cut.trim().to_owned();
    if cut.is_empty() {
        fallback.chars().take(max).collect()
    } else {
        cut
    }
}

/// A valid name (1 to 128 characters).
#[must_use]
pub(crate) fn clean_name(s: &str, fallback: &str) -> String {
    clean_text(s, crate::model::limits::MAX_NAME_CHARS, fallback)
}

/// The object types of user-mode code.
pub(crate) const USER_MODE_TYPES: &[ObjectType] = &[
    ObjectType::Executable,
    ObjectType::Library,
    ObjectType::Installer,
    ObjectType::PackagedApp,
    ObjectType::ControlPanelApplet,
];

/// The script kinds the legacy Script collection and native script
/// enforcement cover.
pub(crate) const SCRIPT_TYPES: &[ObjectType] = &[
    ObjectType::Script(ScriptKind::Powershell),
    ObjectType::Script(ScriptKind::Batch),
    ObjectType::Script(ScriptKind::Cmd),
    ObjectType::Script(ScriptKind::Vbscript),
    ObjectType::Script(ScriptKind::Jscript),
];

/// A rule in progress, before IDs and governance are applied.
#[derive(Clone, Debug)]
pub(crate) struct DraftRule {
    /// Seed for the stable rule ID.
    pub seed: String,
    pub name: String,
    pub description: Option<String>,
    pub object_types: Vec<ObjectType>,
    pub tree: Match,
    pub action: Action,
    pub enabled: bool,
    pub tags: Vec<String>,
    pub owner: Option<String>,
    pub ticket: Option<String>,
    pub review_by: Option<Date>,
    pub expires_at: Option<Timestamp>,
    pub comment: Option<String>,
    /// Report items this rule came from.
    pub items: Vec<usize>,
}

impl DraftRule {
    pub(crate) fn new(seed: impl Into<String>, name: &str, tree: Match, action: Action) -> Self {
        Self {
            seed: seed.into(),
            name: clean_name(name, "Imported rule"),
            description: None,
            object_types: Vec::new(),
            tree,
            action,
            enabled: true,
            tags: Vec::new(),
            owner: None,
            ticket: None,
            review_by: None,
            expires_at: None,
            comment: None,
            items: Vec::new(),
        }
    }
}

/// Builds a draft document rule set by rule set, then finishes it with
/// IDs, governance, validation and guardrails.
pub(crate) struct DraftBuilder {
    opts: ImportOptions,
    policy_seed: String,
    policy_name: String,
    mode: Mode,
    mode_by_type: BTreeMap<ObjectType, Mode>,
    policy_tags: Vec<String>,
    sets: Vec<DraftSet>,
    pub report: FidelityReport,
    pub carry_over: NativeCarryOver,
}

struct DraftSet {
    key: String,
    name: String,
    kind: RuleSetKind,
    description: Option<String>,
    tags: Vec<String>,
    rules: Vec<DraftRule>,
}

impl DraftBuilder {
    pub(crate) fn new(
        opts: &ImportOptions,
        format: SourceFormat,
        policy_seed: impl Into<String>,
        default_name: &str,
    ) -> Self {
        let name = opts.policy_name.as_deref().unwrap_or(default_name);
        Self {
            opts: opts.clone(),
            policy_seed: policy_seed.into(),
            policy_name: clean_name(name, "Imported policy"),
            mode: Mode::Audit,
            mode_by_type: BTreeMap::new(),
            policy_tags: Vec::new(),
            sets: Vec::new(),
            report: FidelityReport::new(format),
            carry_over: NativeCarryOver::default(),
        }
    }

    /// Sets the policy mode from the source, honouring `force_audit`.
    pub(crate) fn set_mode(&mut self, source: Mode) {
        self.mode = self.capped(source);
    }

    /// Sets a per-type mode from the source, honouring `force_audit`.
    pub(crate) fn set_type_mode(&mut self, t: ObjectType, source: Mode) {
        let m = self.capped(source);
        self.mode_by_type.insert(t, m);
    }

    fn capped(&self, m: Mode) -> Mode {
        if self.opts.force_audit && m == Mode::Enforce {
            Mode::Audit
        } else {
            m
        }
    }

    /// Whether `force_audit` relaxes an enforced source.
    pub(crate) const fn forces_audit(&self) -> bool {
        self.opts.force_audit
    }

    pub(crate) fn add_policy_tag(&mut self, tag: &str) {
        let t = clean_text(tag, 128, "");
        if !t.is_empty() && !self.policy_tags.contains(&t) {
            self.policy_tags.push(t);
        }
    }

    /// Adds a rule to the rule set `key`, creating it on first use.
    pub(crate) fn add_rule(
        &mut self,
        key: &str,
        name: &str,
        kind: RuleSetKind,
        rule: DraftRule,
    ) -> usize {
        let idx = if let Some(i) = self.sets.iter().position(|s| s.key == key) {
            i
        } else {
            self.sets.push(DraftSet {
                key: key.to_owned(),
                name: clean_name(name, "Imported rules"),
                kind,
                description: None,
                tags: Vec::new(),
                rules: Vec::new(),
            });
            self.sets.len() - 1
        };
        self.sets[idx].rules.push(rule);
        idx
    }

    /// Sets the description and tags of the rule set `key`, if it exists.
    pub(crate) fn describe_set(&mut self, key: &str, description: Option<String>, tags: &[String]) {
        if let Some(s) = self.sets.iter_mut().find(|s| s.key == key) {
            s.description = description.map(|d| clean_text(&d, 4096, ""));
            for t in tags {
                let t = clean_text(t, 128, "");
                if !t.is_empty() && !s.tags.contains(&t) {
                    s.tags.push(t);
                }
            }
        }
    }

    fn uuid(&self, seed: &str) -> Uuid7 {
        derive_uuid7(self.opts.id_salt.as_deref(), seed)
    }

    /// Assigns IDs and governance, validates, removes the rules the
    /// validator rejects, and runs the guardrails.
    pub(crate) fn finish(mut self) -> Result<ImportOutcome, ImportError> {
        let policy_id = PolicyId(self.uuid(&format!("policy:{}", self.policy_seed)));
        let mut rule_sets = Vec::new();
        let mut rule_items: BTreeMap<RuleId, Vec<usize>> = BTreeMap::new();
        let mut used_rule_ids = BTreeSet::new();
        let sets = std::mem::take(&mut self.sets);
        for set in sets {
            if set.rules.is_empty() {
                continue;
            }
            let set_id = RuleSetId(self.uuid(&format!("{}:set:{}", self.policy_seed, set.key)));
            let mut rules = Vec::with_capacity(set.rules.len());
            for r in set.rules {
                let mut id = RuleId(self.uuid(&format!("{}:rule:{}", self.policy_seed, r.seed)));
                let mut n = 0u32;
                while !used_rule_ids.insert(id) {
                    n = n.saturating_add(1);
                    id = RuleId(self.uuid(&format!("{}:rule:{}#{n}", self.policy_seed, r.seed)));
                }
                rule_items
                    .entry(id)
                    .or_default()
                    .extend(r.items.iter().copied());
                for &i in &r.items {
                    if let Some(item) = self.report.items.get_mut(i)
                        && !item.rule_ids.contains(&id)
                    {
                        item.rule_ids.push(id);
                    }
                }
                rules.push(self.rule(id, r));
            }
            let mut tags = set.tags;
            tags.truncate(crate::model::limits::MAX_TAGS);
            rule_sets.push(RuleSet {
                id: set_id,
                name: set.name,
                description: set.description,
                version: None,
                kind: set.kind,
                mandatory: false,
                os: Os::Windows,
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                rules,
                metadata: Metadata {
                    source: Some(RuleSource::Import),
                    tags,
                    ..Metadata::default()
                },
            });
        }
        let mut policy_tags = std::mem::take(&mut self.policy_tags);
        policy_tags.truncate(crate::model::limits::MAX_TAGS);
        let mut document = PolicyDocument {
            schema_version: crate::schema::CURRENT,
            policy: Policy {
                id: policy_id,
                name: self.policy_name.clone(),
                description: Some(format!(
                    "Draft imported from {} (#194). Review the fidelity report before promoting it.",
                    self.report.source_format.as_str()
                )),
                revision: 1,
                precedence_model: PrecedenceModel::DenyWins,
                precedence_options: PrecedenceOptions::default(),
                mode: self.mode,
                mode_options: ModeOptions {
                    mode_by_type: self.mode_by_type.clone(),
                    ..ModeOptions::default()
                },
                settings: PolicySettings::default(),
                unknown: UnknownPolicy::default(),
                governance: GovernanceSettings::default(),
                perf: PerfSettings::default(),
                exclusions: PerfExclusions::default(),
                rule_sets: rule_sets.iter().map(|s| s.id).collect(),
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Metadata {
                    source: Some(RuleSource::Import),
                    tags: policy_tags,
                    ..Metadata::default()
                },
            },
            rule_sets,
        };
        let warnings = prune_until_valid(&mut document, &mut self.report, &rule_items)?;
        let guardrails = lint_document(&document, &self.opts.guardrails);
        for g in &guardrails {
            if let Some(items) = rule_items.get(&g.rule_id) {
                for &i in items {
                    if let Some(item) = self.report.items.get_mut(i)
                        && !item.lints.iter().any(|l| l == g.code)
                    {
                        item.lints.push(g.code.to_owned());
                    }
                }
            }
        }
        self.report.recount();
        Ok(ImportOutcome {
            document,
            report: self.report,
            carry_over: self.carry_over,
            warnings,
            guardrails,
        })
    }

    fn rule(&self, id: RuleId, r: DraftRule) -> Rule {
        let g = &self.opts.governance;
        let mut tags = Vec::new();
        for t in r.tags {
            let t = clean_text(&t, 128, "");
            if !t.is_empty() && !tags.contains(&t) && tags.len() < crate::model::limits::MAX_TAGS {
                tags.push(t);
            }
        }
        let metadata = Metadata {
            owner: r
                .owner
                .or_else(|| g.owner.clone())
                .map(|o| clean_name(&o, "")),
            ticket_ref: r
                .ticket
                .or_else(|| g.ticket.clone())
                .map(|t| clean_name(&t, "")),
            review_by: r.review_by.or(g.review_by),
            source: Some(RuleSource::Import),
            tags,
            comment: r.comment.map(|c| clean_text(&c, 4096, "")),
            ..Metadata::default()
        };
        Rule {
            id,
            display_id: None,
            name: r.name,
            description: r
                .description
                .map(|d| clean_text(&d, 4096, ""))
                .filter(|d| !d.is_empty()),
            enabled: r.enabled && !self.opts.import_disabled,
            activates_at: None,
            expires_at: r.expires_at,
            on_expire: OnExpire::default(),
            object_types: r.object_types,
            match_: r.tree,
            catch_all: false,
            attribute: false,
            action: r.action,
            effects: Effects::default(),
            order: None,
            priority: None,
            enforcement_override: EnforcementOverride::Inherit,
            scope: None,
            metadata: RuleMetadata::from(metadata),
        }
    }
}

/// `(rule set index, rule index)` of a JSON Pointer into a rule.
fn rule_position(pointer: &str) -> Option<(usize, usize)> {
    let mut parts = pointer.split('/').skip(1);
    if parts.next()? != "rule_sets" {
        return None;
    }
    let set = parts.next()?.parse().ok()?;
    if parts.next()? != "rules" {
        return None;
    }
    let rule = parts.next()?.parse().ok()?;
    Some((set, rule))
}

/// Validates `doc`, removing every rule that has an error, until it
/// validates. Returns the warnings of the valid document.
fn prune_until_valid(
    doc: &mut PolicyDocument,
    report: &mut FidelityReport,
    rule_items: &BTreeMap<RuleId, Vec<usize>>,
) -> Result<Vec<DraftFinding>, ImportError> {
    // Each round removes at least one rule, and rules are bounded.
    for _ in 0..16 {
        let errors = match doc.clone().validate() {
            Ok(valid) => return Ok(valid.warnings().iter().map(DraftFinding::from).collect()),
            Err(errors) => errors,
        };
        let mut drop: BTreeMap<(usize, usize), Vec<String>> = BTreeMap::new();
        let mut other = Vec::new();
        for e in errors.iter().filter(|e| e.severity == Severity::Error) {
            match rule_position(&e.path) {
                Some(pos) => {
                    drop.entry(pos)
                        .or_default()
                        .push(format!("{}: {}", e.code.as_str(), e.message))
                }
                None => other.push(DraftFinding::from(e)),
            }
        }
        if !other.is_empty() || drop.is_empty() {
            let mut all: Vec<DraftFinding> = errors.iter().map(DraftFinding::from).collect();
            all.retain(|f| f.severity == "error");
            return Err(ImportError::Invalid(all));
        }
        for ((si, ri), reasons) in drop.into_iter().rev() {
            let Some(set) = doc.rule_sets.get_mut(si) else {
                continue;
            };
            if ri >= set.rules.len() {
                continue;
            }
            let rule = set.rules.remove(ri);
            let detail = format!(
                "rule `{}` removed from the draft because it does not validate: {}",
                rule.name,
                reasons.join("; ")
            );
            let items = rule_items.get(&rule.id).cloned().unwrap_or_default();
            if items.is_empty() {
                report.push("rule", rule.name.clone(), Fidelity::Unsupported, detail);
            } else {
                for i in items {
                    if let Some(item) = report.items.get_mut(i) {
                        item.fidelity = Fidelity::Unsupported;
                        item.detail = format!("{} — {detail}", item.detail);
                        item.rule_ids.retain(|id| *id != rule.id);
                    }
                }
            }
        }
        let empty: BTreeSet<RuleSetId> = doc
            .rule_sets
            .iter()
            .filter(|s| s.rules.is_empty())
            .map(|s| s.id)
            .collect();
        doc.rule_sets.retain(|s| !empty.contains(&s.id));
        doc.policy.rule_sets.retain(|id| !empty.contains(id));
        report.recount();
    }
    Err(ImportError::Invalid(vec![DraftFinding {
        code: "prune_limit".to_owned(),
        severity: "error".to_owned(),
        path: String::new(),
        message: "the draft still does not validate after removing invalid rules".to_owned(),
    }]))
}
