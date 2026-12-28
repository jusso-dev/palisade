//! Assessor evidence pack assembly (#216).
//!
//! [`build_pack`] turns an [`EvidenceInputs`] snapshot of one tenant and
//! validated [`PackParameters`] into a deterministic, optionally signed ZIP in
//! the `palisade.evidence-pack.v1` format ([`palisade_proto::evidence_pack`]).
//! The pack is organised by ISM control: `controls/<ISM-ID>/evaluation.json`
//! plus a control-specific `evidence.json`, with shared evidence under
//! `policy/`, `coverage/`, `events/`, `logging/` and `governance/`, an
//! offline `index.html`, a `summary.pdf` and a `summary.json`.
//!
//! Every evidence file depends only on the inputs and the parameters
//! (including `as_of`), never on the generation time, so regenerating a pack
//! for the same `as_of` produces identical evaluation content. Generation
//! time is recorded only in `manifest.json`.
//!
//! By default usernames in event samples and admin identities in audit
//! excerpts are replaced by tenant-salted pseudonyms, including where they
//! appear inside paths and command lines; secrets are always redacted.

use crate::mgmt::tracked::{Part, Tracked, lock_tracked, part};
use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use palisade_proto::evidence_pack::{self, AssembledPack, Component, PackMeta, PackSigner};
use palisade_proto::pki::{Kid, Signer};
use palisade_proto::support_bundle::ZipEntry;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use super::evidence_catalogue::{
    AssetClass, Baseline, CATALOGUE_NAME, CATALOGUE_VERSION, CONTROLS, Control, Evaluator,
    EvidenceQuality, MaturityLevel, Outcome, ProductRole, Strategy, attestation_controls,
};
use crate::db::DbError;
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditEntry, ChainVerification, canonical_sha256, verify_chain};
use crate::mgmt::groups::{ComputerGroup, EnforcementMode, ManagedComputer};
use crate::mgmt::m2_controls::PolicyExceptionRecord;
use crate::mgmt::policy_lifecycle::{ManagedPolicy, PolicyRevision, PolicyRule};
use crate::mgmt::vault::{get_blob, put_blob};

/// Schema tag of every `controls/<ISM-ID>/evaluation.json`.
pub const EVALUATION_SCHEMA: &str = "palisade.control-evaluation.v1";
/// Default event sample window, in days.
pub const DEFAULT_SAMPLE_WINDOW_DAYS: u32 = 30;
/// Longest event sample window, in days.
pub const MAX_SAMPLE_WINDOW_DAYS: u32 = 400;
/// Default number of sampled events per category and asset class.
pub const DEFAULT_SAMPLE_SIZE: u32 = 50;
/// Largest number of sampled events per category and asset class.
pub const MAX_SAMPLE_SIZE: u32 = 500;
/// Cap on raw events included when `include_raw_events` is set.
pub const MAX_RAW_EVENTS: usize = 10_000;
/// Cap on audit log entries in the governance excerpt.
pub const MAX_AUDIT_EXCERPT: usize = 1_000;
/// Cap on hosts listed per control in `evidence.json`.
pub const MAX_LISTED_HOSTS: usize = 200;
/// Default pack retention: 13 months.
pub const DEFAULT_RETENTION_DAYS: u32 = 395;
/// Maximum unexpired evidence packs retained per tenant.
pub const MAX_PACKS_PER_TENANT: usize = 64;
/// Largest total size of one attestation's documents.
pub const MAX_ATTESTATION_BYTES: usize = 8 * 1024 * 1024;
/// Maximum manual attestations stored per tenant.
pub const MAX_ATTESTATIONS_PER_TENANT: usize = 256;
/// Maximum total attestation document bytes stored per tenant (64 MiB).
pub const MAX_TENANT_ATTESTATION_BYTES: usize = 64 * 1024 * 1024;
/// Longest attestation document name.
pub const MAX_DOCUMENT_NAME_LEN: usize = 100;

/// Error returned when a tenant exceeds its evidence storage quota.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceQuotaError {
    /// Tenant already holds [`MAX_ATTESTATIONS_PER_TENANT`] attestations.
    TooManyAttestations {
        /// Per-tenant attestation limit.
        max: usize,
    },
    /// Tenant attestation documents would exceed [`MAX_TENANT_ATTESTATION_BYTES`].
    AttestationBytesExceeded {
        /// Per-tenant total document byte limit.
        max_bytes: usize,
    },
}

impl fmt::Display for EvidenceQuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyAttestations { max } => {
                write!(f, "tenant already has the maximum of {max} attestations")
            }
            Self::AttestationBytesExceeded { max_bytes } => {
                write!(
                    f,
                    "tenant attestation documents would exceed the {max_bytes}-byte quota"
                )
            }
        }
    }
}

impl std::error::Error for EvidenceQuotaError {}

const DAY: i64 = 86_400;
const YEAR: i64 = 365 * DAY;
const ALLOW_METHODS: &[&str] = &["hash", "publisher", "path"];
const IDENTITY_KEYS: &[&str] = &[
    "user_name",
    "user",
    "username",
    "user_sid",
    "email",
    "account",
    "user.name",
];
const HOST_KEYS: &[&str] = &[
    "computer",
    "hostname",
    "computer.name",
    "computer_id",
    "device_id",
];
const AUDIT_EXCERPT_CATEGORIES: &[&str] = &[
    "policy", "rule", "approval", "group", "deploy", "export", "audit",
];
const PROFILE_ROOTS: &[&str] = &["\\users\\", "/users/", "/home/"];
const SHARED_PROFILES: &[&str] = &["public", "default", "default user", "all users"];

/// Errors validating a request or building a pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceBuildError {
    /// A request parameter is invalid.
    InvalidRequest(String),
    /// Serialising or archiving evidence failed.
    Build(String),
}

impl fmt::Display for EvidenceBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid evidence pack request: {msg}"),
            Self::Build(msg) => write!(f, "evidence pack generation failed: {msg}"),
        }
    }
}

impl std::error::Error for EvidenceBuildError {}

/// How identities are treated in event samples and audit excerpts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RedactionProfile {
    /// Replace usernames and admin identities with tenant-salted pseudonyms.
    #[default]
    HashIdentities,
    /// Keep identities (`include_identities=true`). Secrets are still redacted.
    IncludeIdentities,
}

/// Which hosts a pack covers, within the acting tenant.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackScope {
    /// Only hosts whose primary or additional group is one of these (empty: all).
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// Only hosts of these asset classes (empty: all).
    #[serde(default)]
    pub asset_classes: Vec<AssetClass>,
}

/// An evidence pack request (`POST /api/v1/compliance/evidence-packs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PackRequest {
    /// Target maturity level (`ML1`, `ML2` or `ML3`). Default `ML2`.
    pub target_level: MaturityLevel,
    /// Strategies to include. Default: application control.
    pub strategies: Vec<Strategy>,
    /// Host scope within the tenant.
    pub scope: PackScope,
    /// The instant the evidence describes (RFC 3339). Default: now.
    pub as_of: Option<String>,
    /// Event sample window in days (1..=400). Default 30.
    pub sample_window_days: Option<u32>,
    /// Sampled events per category and asset class (1..=500). Default 50.
    pub sample_size: Option<u32>,
    /// Include raw events in the window (capped at [`MAX_RAW_EVENTS`]).
    pub include_raw_events: bool,
    /// Identity redaction profile.
    pub redaction_profile: RedactionProfile,
}

impl Default for PackRequest {
    fn default() -> Self {
        Self {
            target_level: MaturityLevel::ML2,
            strategies: Vec::new(),
            scope: PackScope::default(),
            as_of: None,
            sample_window_days: None,
            sample_size: None,
            include_raw_events: false,
            redaction_profile: RedactionProfile::default(),
        }
    }
}

/// Validated, defaulted request parameters, recorded in the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackParameters {
    /// The tenant the pack covers.
    pub tenant_id: String,
    /// Target maturity level.
    pub target_level: MaturityLevel,
    /// Strategies, sorted.
    pub strategies: Vec<Strategy>,
    /// Host scope, sorted.
    pub scope: PackScope,
    /// The instant the evidence describes (RFC 3339 UTC, whole seconds).
    pub as_of: String,
    /// `as_of` in Unix seconds.
    pub as_of_unix: i64,
    /// Event sample window in days.
    pub sample_window_days: u32,
    /// Sampled events per category and asset class.
    pub sample_size: u32,
    /// Whether raw events are included.
    pub include_raw_events: bool,
    /// Identity redaction profile.
    pub redaction_profile: RedactionProfile,
}

impl PackParameters {
    fn window_start(&self) -> i64 {
        self.as_of_unix - i64::from(self.sample_window_days) * DAY
    }
}

impl PackRequest {
    /// Validates the request for `tenant_id` at `now_secs` and fills defaults.
    pub fn resolve(
        &self,
        tenant_id: &str,
        now_secs: i64,
    ) -> Result<PackParameters, EvidenceBuildError> {
        let invalid = |msg: &str| EvidenceBuildError::InvalidRequest(msg.to_owned());
        if self.target_level == MaturityLevel::ML0 {
            return Err(invalid("target_level must be ML1, ML2 or ML3"));
        }
        let as_of_unix = match &self.as_of {
            None => now_secs,
            Some(raw) => parse_time(raw).ok_or_else(|| invalid("as_of must be RFC 3339"))?,
        };
        if as_of_unix > now_secs {
            return Err(invalid("as_of must not be in the future"));
        }
        let sample_window_days = self
            .sample_window_days
            .unwrap_or(DEFAULT_SAMPLE_WINDOW_DAYS);
        if !(1..=MAX_SAMPLE_WINDOW_DAYS).contains(&sample_window_days) {
            return Err(invalid("sample_window_days must be 1..=400"));
        }
        let sample_size = self.sample_size.unwrap_or(DEFAULT_SAMPLE_SIZE);
        if !(1..=MAX_SAMPLE_SIZE).contains(&sample_size) {
            return Err(invalid("sample_size must be 1..=500"));
        }
        let mut strategies = if self.strategies.is_empty() {
            vec![Strategy::ApplicationControl]
        } else {
            self.strategies.clone()
        };
        strategies.sort_unstable();
        strategies.dedup();
        let mut scope = self.scope.clone();
        scope.group_ids.sort_unstable();
        scope.group_ids.dedup();
        scope.asset_classes.sort_unstable();
        scope.asset_classes.dedup();
        Ok(PackParameters {
            tenant_id: tenant_id.to_owned(),
            target_level: self.target_level,
            strategies,
            scope,
            as_of: format_time(as_of_unix),
            as_of_unix,
            sample_window_days,
            sample_size,
            include_raw_events: self.include_raw_events,
            redaction_profile: self.redaction_profile,
        })
    }
}

/// One uploaded manual attestation document, hashed and included in packs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttestationDocument {
    /// File name (letters, digits, `.`, `-`, `_`; at most 100 characters).
    pub name: String,
    /// SHA-256 of the content.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// Document content (not serialised in listings).
    #[serde(skip)]
    #[schemars(skip)]
    pub content: Arc<Vec<u8>>,
}

/// An admin's manual attestation for a process control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Attestation {
    /// Attestation UUIDv7.
    pub id: String,
    /// Owning tenant.
    pub tenant_id: String,
    /// The process control attested.
    pub ism_id: String,
    /// The attester's outcome.
    pub outcome: Outcome,
    /// Who attested (principal ID).
    pub attester_id: String,
    /// Attester display name.
    pub attester: String,
    /// The attestation statement.
    pub statement: String,
    /// When it was attested (Unix seconds).
    pub attested_at_secs: i64,
    /// Supporting documents.
    pub documents: Vec<AttestationDocument>,
}

/// Validates an attestation document name.
#[must_use]
pub fn valid_document_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_DOCUMENT_NAME_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Everything a pack is built from: a snapshot of one tenant.
#[derive(Clone, Debug, Default)]
pub struct EvidenceInputs {
    /// Tenant ID.
    pub tenant_id: String,
    /// Tenant display name.
    pub tenant_name: String,
    /// Computer groups.
    pub groups: Vec<ComputerGroup>,
    /// Managed computers.
    pub computers: Vec<ManagedComputer>,
    /// Policies with every revision.
    pub policies: Vec<(ManagedPolicy, Vec<PolicyRevision>)>,
    /// Exception register.
    pub exceptions: Vec<PolicyExceptionRecord>,
    /// Stored execution events.
    pub events: Vec<Map<String, Value>>,
    /// Admin audit log chain.
    pub audit: Vec<AuditEntry>,
    /// Manual attestations.
    pub attestations: Vec<Attestation>,
}

impl EvidenceInputs {
    /// Snapshots `tenant_id` from the management state.
    #[must_use]
    pub fn snapshot(state: &MgmtState, tenant_id: &str) -> Self {
        let policies = state
            .policies
            .list_policies(tenant_id, false)
            .into_iter()
            .map(|p| {
                let revisions = state.policies.list_revisions(tenant_id, &p.id);
                (p, revisions)
            })
            .collect();
        Self {
            tenant_id: tenant_id.to_owned(),
            tenant_name: state
                .tenants
                .get(tenant_id)
                .map(|t| t.display_name)
                .unwrap_or_default(),
            groups: state.groups.list_groups(tenant_id),
            computers: state.groups.list_computers(tenant_id),
            policies,
            exceptions: state.m2_controls.list_exceptions(tenant_id),
            events: state.events.records_for_tenant(tenant_id),
            audit: state.audit.all_for_tenant(tenant_id),
            attestations: state.evidence.attestations(tenant_id),
        }
    }
}

/// Counts of in-scope items for one control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopeCounts {
    /// Items in scope.
    pub total: u64,
    /// Items passing.
    pub passing: u64,
    /// Items failing.
    pub failing: u64,
    /// Items whose state is unknown.
    pub unknown: u64,
}

/// One manual attestation referenced by an evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttestationRef {
    /// Attestation ID.
    pub id: String,
    /// Attester display name.
    pub attester: String,
    /// When attested (RFC 3339 UTC).
    pub attested_at: String,
    /// The attester's outcome.
    pub outcome: Outcome,
    /// The statement.
    pub statement: String,
    /// Pack paths of the attached documents.
    pub documents: Vec<String>,
}

/// The manual-attestation slot of a process control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttestationSlot {
    /// Palisade cannot observe the control; an attestation is required.
    pub required: bool,
    /// Attestations within the 12 months before `as_of`, newest first.
    pub attestations: Vec<AttestationRef>,
}

/// `controls/<ISM-ID>/evaluation.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    /// Must equal [`EVALUATION_SCHEMA`].
    pub schema: String,
    /// ISM identifier.
    pub ism_id: String,
    /// Short title.
    pub title: String,
    /// Summarised control wording.
    pub wording: String,
    /// Strategy.
    pub strategy: Strategy,
    /// Lowest maturity level requiring the control (`null` for supporting ISM controls).
    pub maturity_level: Option<MaturityLevel>,
    /// E8 or supporting ISM.
    pub baseline: Baseline,
    /// Palisade's role.
    pub product_role: ProductRole,
    /// The assessment guide outcome.
    pub outcome: Outcome,
    /// The evidence-quality grade.
    pub evidence_quality: EvidenceQuality,
    /// In-scope counts.
    pub scope_counts: ScopeCounts,
    /// Pack paths of the evidence for this control.
    pub evidence_refs: Vec<String>,
    /// The instant evaluated (`as_of`).
    pub computed_at: String,
    /// Why the outcome was reached.
    pub explanation: String,
    /// What an assessor tests.
    pub assessor_test: String,
    /// Manual-attestation slot, for process controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_attestation: Option<AttestationSlot>,
}

/// The result of [`build_pack`].
#[derive(Clone, Debug)]
pub struct BuiltPack {
    /// The assembled archive.
    pub pack: AssembledPack,
    /// Highest maturity level met, up to the target.
    pub achieved_level: MaturityLevel,
    /// Every control evaluation in the pack.
    pub evaluations: Vec<Evaluation>,
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

fn parse_time(raw: &str) -> Option<i64> {
    raw.trim()
        .parse::<jiff::Timestamp>()
        .ok()
        .map(jiff::Timestamp::as_second)
}

fn format_time(secs: i64) -> String {
    jiff::Timestamp::from_second(secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

fn format_date(secs: i64) -> String {
    let (y, m, d) = palisade_core::time::civil_from_days(secs.div_euclid(DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Parses `YYYY-MM-DD` (end of that day) or an RFC 3339 timestamp.
fn parse_review_date(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if let Some(secs) = parse_time(raw) {
        return Some(secs);
    }
    let mut parts = raw.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(palisade_core::time::days_from_civil(year, month, day) * DAY + DAY - 1)
}

fn event_time(event: &Map<String, Value>) -> Option<i64> {
    ["occurred_at", "time", "ts"]
        .iter()
        .find_map(|k| match event.get(*k)? {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => parse_time(s),
            _ => None,
        })
}

// ---------------------------------------------------------------------------
// Hosts and policies
// ---------------------------------------------------------------------------

/// The asset class of a managed computer (#209): servers tagged
/// `internet-facing` (or `internet_facing`) are internet-facing.
#[must_use]
pub fn asset_class(computer: &ManagedComputer) -> AssetClass {
    let server = matches!(
        computer.machine_type.to_ascii_lowercase().as_str(),
        "server" | "dc" | "domain_controller"
    ) || computer.os_edition.to_ascii_lowercase().contains("server");
    if !server {
        return AssetClass::Workstation;
    }
    let internet = computer.tags.iter().any(|t| {
        matches!(
            t.to_ascii_lowercase().as_str(),
            "internet-facing" | "internet_facing"
        )
    });
    if internet {
        AssetClass::InternetFacingServer
    } else {
        AssetClass::NonInternetFacingServer
    }
}

const fn mode_label(mode: EnforcementMode) -> &'static str {
    match mode {
        EnforcementMode::PassThrough => "pass_through",
        EnforcementMode::Audit => "audit",
        EnforcementMode::Enforce => "enforce",
    }
}

struct Host<'a> {
    computer: &'a ManagedComputer,
    class: AssetClass,
    group: Option<&'a ComputerGroup>,
    regulated: bool,
}

impl Host<'_> {
    /// Enforcing: managed and in enforce mode. Audit never passes.
    fn enforcing(&self) -> bool {
        self.regulated && self.computer.mode == EnforcementMode::Enforce
    }

    fn summary(&self) -> Value {
        json!({
            "id": self.computer.id,
            "hostname": self.computer.hostname,
            "asset_class": self.class.as_str(),
            "mode": mode_label(self.computer.mode),
            "regulated": self.regulated,
            "group": self.group.map(|g| g.name.as_str()),
        })
    }
}

struct ActivePolicy<'a> {
    policy: &'a ManagedPolicy,
    revision: &'a PolicyRevision,
}

impl ActivePolicy<'_> {
    /// Enabled rules, including resolved rule-group entries, with their
    /// effective action.
    fn rules(&self) -> Vec<(&PolicyRule, String)> {
        let mut out: Vec<(&PolicyRule, String)> = self
            .revision
            .document
            .rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| (r, r.action.to_ascii_lowercase()))
            .collect();
        for group in self.revision.resolved_rule_groups.values() {
            let group_action = match group.action {
                crate::mgmt::policy_lifecycle::RuleGroupAction::Allow => Some("allow"),
                crate::mgmt::policy_lifecycle::RuleGroupAction::Deny => Some("deny"),
                crate::mgmt::policy_lifecycle::RuleGroupAction::None => None,
            };
            for rule in group.entries.iter().filter(|r| r.enabled) {
                let action =
                    group_action.map_or_else(|| rule.action.to_ascii_lowercase(), str::to_owned);
                out.push((rule, action));
            }
        }
        out
    }

    fn setting_bool(&self, key: &str) -> Option<bool> {
        self.revision
            .document
            .settings
            .get(key)
            .and_then(Value::as_bool)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Decision {
    Allow,
    Block,
}

impl Decision {
    const fn label(self) -> &'static str {
        match self {
            Self::Allow => "allowed",
            Self::Block => "blocked",
        }
    }
}

fn event_decision(event: &Map<String, Value>) -> Option<Decision> {
    let raw = event
        .get("decision")
        .or_else(|| event.get("outcome"))
        .and_then(Value::as_str)?;
    match raw.to_ascii_lowercase().as_str() {
        "allow" | "allowed" => Some(Decision::Allow),
        "block" | "blocked" | "deny" | "denied" => Some(Decision::Block),
        _ => None,
    }
}

fn first_str<'a>(event: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| event.get(*k).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
}

/// ISM-0585 fields missing from an event record.
fn ism_0585_missing(event: &Map<String, Value>) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if event_time(event).is_none() {
        missing.push("date_time");
    }
    if first_str(
        event,
        &[
            "user_name",
            "user",
            "username",
            "user_sid",
            "process",
            "parent.path",
            "process.path",
        ],
    )
    .is_none()
    {
        missing.push("user_or_process");
    }
    if first_str(
        event,
        &["file_path", "file.path", "file_name", "file.name", "file"],
    )
    .is_none()
    {
        missing.push("filename");
    }
    if first_str(event, &["event_type", "description", "decision", "outcome"]).is_none() {
        missing.push("description");
    }
    if first_str(event, HOST_KEYS).is_none() {
        missing.push("host");
    }
    missing
}

struct WindowEvent<'a> {
    event: &'a Map<String, Value>,
    secs: i64,
    decision: Option<Decision>,
    class: Option<AssetClass>,
    canonical: String,
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

struct Redactor {
    profile: RedactionProfile,
    salt: String,
}

impl Redactor {
    fn pseudonym(&self, kind: &str, value: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.salt.as_bytes());
        hasher.update([0]);
        hasher.update(value.trim().to_lowercase().as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(16);
        for b in digest.iter().take(8) {
            let _ = write!(hex, "{b:02x}");
        }
        format!("{kind}-{hex}")
    }

    fn hashing(&self) -> bool {
        self.profile == RedactionProfile::HashIdentities
    }

    /// Redacts one event: pseudonymises identities (also inside other
    /// strings and profile paths) and always masks secrets.
    fn event(&self, event: &Map<String, Value>) -> Value {
        let mut value = Value::Object(event.clone());
        if self.hashing() {
            let mut identities: Vec<(String, String)> = Vec::new();
            if let Value::Object(map) = &mut value {
                for key in IDENTITY_KEYS {
                    if let Some(Value::String(s)) = map.get_mut(*key)
                        && !s.trim().is_empty()
                    {
                        let alias = self.pseudonym("user", s);
                        let raw = std::mem::replace(s, alias.clone());
                        // `DOMAIN\user` and `user@domain` also hide the bare name.
                        let bare = raw
                            .rsplit('\\')
                            .next()
                            .and_then(|s| s.split('@').next())
                            .unwrap_or_default()
                            .to_owned();
                        identities.push((raw, alias.clone()));
                        if bare.len() >= 2 {
                            identities.push((bare, alias));
                        }
                    }
                }
            }
            identities.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
            self.scrub(&mut value, &identities);
        }
        crate::redact::redact_value(&mut value);
        value
    }

    fn scrub(&self, value: &mut Value, identities: &[(String, String)]) {
        match value {
            Value::String(s) => {
                let mut out = s.clone();
                for (raw, alias) in identities {
                    out = replace_ascii_case_insensitive(&out, raw, alias);
                }
                *s = self.scrub_profile_paths(&out);
            }
            Value::Array(items) => {
                for item in items {
                    self.scrub(item, identities);
                }
            }
            Value::Object(map) => {
                for v in map.values_mut() {
                    self.scrub(v, identities);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Replaces the profile folder name after `\Users\`, `/Users/` or `/home/`.
    fn scrub_profile_paths(&self, text: &str) -> String {
        let lower = text.to_ascii_lowercase();
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        while cursor < text.len() {
            let next = PROFILE_ROOTS
                .iter()
                .filter_map(|root| {
                    lower
                        .get(cursor..)?
                        .find(root)
                        .map(|i| (cursor + i, root.len()))
                })
                .min();
            let Some((at, root_len)) = next else {
                break;
            };
            let seg_start = at + root_len;
            let rest = text.get(seg_start..).unwrap_or_default();
            let seg_len = rest
                .find(['\\', '/', '"', '\'', ' ', '\t', '\n', ';', ','])
                .unwrap_or(rest.len());
            let segment = rest.get(..seg_len).unwrap_or_default();
            out.push_str(text.get(cursor..seg_start).unwrap_or_default());
            let shared = SHARED_PROFILES.contains(&segment.to_ascii_lowercase().as_str());
            if segment.is_empty() || shared || segment.starts_with("user-") {
                out.push_str(segment);
            } else {
                out.push_str(&self.pseudonym("user", segment));
            }
            cursor = seg_start + seg_len;
        }
        out.push_str(text.get(cursor..).unwrap_or_default());
        out
    }

    fn audit_entry(&self, entry: &AuditEntry) -> Value {
        let mut value = serde_json::to_value(entry).unwrap_or(Value::Null);
        if self.hashing()
            && let Value::Object(map) = &mut value
        {
            for key in ["actor_display", "source_ip", "user_agent"] {
                if let Some(Value::String(s)) = map.get_mut(key)
                    && !s.is_empty()
                {
                    *s = self.pseudonym(key, s);
                }
            }
            // Snapshots may name users; keep their shape, drop their content.
            for key in ["before", "after", "diff"] {
                if map.get(key).is_some_and(|v| !v.is_null()) {
                    map.insert(key.to_owned(), json!("[OMITTED]"));
                }
            }
        }
        crate::redact::redact_value(&mut value);
        value
    }
}

/// Replaces every ASCII-case-insensitive occurrence of `needle` in `haystack`.
fn replace_ascii_case_insensitive(haystack: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() {
        return haystack.to_owned();
    }
    let lower_hay = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0;
    while let Some(i) = lower_hay.get(cursor..).and_then(|h| h.find(&lower_needle)) {
        let at = cursor + i;
        out.push_str(haystack.get(cursor..at).unwrap_or_default());
        out.push_str(with);
        cursor = at + lower_needle.len();
    }
    out.push_str(haystack.get(cursor..).unwrap_or_default());
    out
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

struct Ctx<'a> {
    inputs: &'a EvidenceInputs,
    params: &'a PackParameters,
    hosts: Vec<Host<'a>>,
    active: Vec<ActivePolicy<'a>>,
    exceptions: Vec<&'a PolicyExceptionRecord>,
    events: Vec<WindowEvent<'a>>,
    audit: Vec<&'a AuditEntry>,
    chain: ChainVerification,
    attestations: Vec<&'a Attestation>,
    redactor: Redactor,
}

impl<'a> Ctx<'a> {
    fn new(
        inputs: &'a EvidenceInputs,
        params: &'a PackParameters,
    ) -> Result<Self, EvidenceBuildError> {
        let as_of = params.as_of_unix;
        let groups: BTreeMap<&str, &ComputerGroup> =
            inputs.groups.iter().map(|g| (g.id.as_str(), g)).collect();
        if let Some(unknown) = params
            .scope
            .group_ids
            .iter()
            .find(|id| !groups.contains_key(id.as_str()))
        {
            return Err(EvidenceBuildError::InvalidRequest(format!(
                "unknown group `{unknown}` in scope"
            )));
        }

        let mut hosts: Vec<Host<'a>> = inputs
            .computers
            .iter()
            .map(|c| {
                let group = groups.get(c.primary_group_id.as_str()).copied();
                let unmanaged_group = group.is_some_and(|g| g.built_in && g.name == "Unmanaged");
                Host {
                    computer: c,
                    class: asset_class(c),
                    group,
                    regulated: !c.disabled
                        && !unmanaged_group
                        && c.mode != EnforcementMode::PassThrough,
                }
            })
            .filter(|h| {
                (params.scope.group_ids.is_empty()
                    || params.scope.group_ids.iter().any(|g| {
                        *g == h.computer.primary_group_id
                            || h.computer.additional_group_ids.contains(g)
                    }))
                    && (params.scope.asset_classes.is_empty()
                        || params.scope.asset_classes.contains(&h.class))
            })
            .collect();
        hosts.sort_by(|a, b| {
            (a.computer.hostname.as_str(), a.computer.id.as_str())
                .cmp(&(b.computer.hostname.as_str(), b.computer.id.as_str()))
        });

        let mut active: Vec<ActivePolicy<'a>> = inputs
            .policies
            .iter()
            .filter_map(|(policy, revisions)| {
                revisions
                    .iter()
                    .filter(|r| r.published_at_secs <= as_of)
                    .max_by_key(|r| r.revision_no)
                    .map(|revision| ActivePolicy { policy, revision })
            })
            .collect();
        active.sort_by(|a, b| a.policy.id.cmp(&b.policy.id));

        let mut exceptions: Vec<&PolicyExceptionRecord> = inputs
            .exceptions
            .iter()
            .filter(|e| e.created_at_unix_secs <= as_of)
            .collect();
        exceptions.sort_by(|a, b| a.id.cmp(&b.id));

        let scoped = !params.scope.group_ids.is_empty() || !params.scope.asset_classes.is_empty();
        let mut by_host: BTreeMap<String, AssetClass> = BTreeMap::new();
        for h in &hosts {
            by_host.insert(h.computer.hostname.to_ascii_lowercase(), h.class);
            by_host.insert(h.computer.id.to_ascii_lowercase(), h.class);
        }
        let all_hosts: BTreeMap<String, AssetClass> = inputs
            .computers
            .iter()
            .flat_map(|c| {
                let class = asset_class(c);
                [
                    (c.hostname.to_ascii_lowercase(), class),
                    (c.id.to_ascii_lowercase(), class),
                ]
            })
            .collect();
        let start = params.window_start();
        let mut events: Vec<WindowEvent<'a>> = inputs
            .events
            .iter()
            .filter_map(|event| {
                let secs = event_time(event)?;
                if secs <= start || secs > as_of {
                    return None;
                }
                let host = first_str(event, HOST_KEYS).map(str::to_ascii_lowercase);
                let class = match &host {
                    Some(h) if scoped => Some(*by_host.get(h)?),
                    Some(h) => all_hosts.get(h).copied(),
                    None if scoped => return None,
                    None => None,
                };
                Some(WindowEvent {
                    event,
                    secs,
                    decision: event_decision(event),
                    class,
                    canonical: crate::mgmt::audit::canonical_json(&Value::Object(event.clone())),
                })
            })
            .collect();
        events.sort_by(|a, b| {
            b.secs
                .cmp(&a.secs)
                .then_with(|| a.canonical.cmp(&b.canonical))
        });

        let mut audit: Vec<&AuditEntry> = inputs
            .audit
            .iter()
            .filter(|e| parse_time(&e.occurred_at).is_some_and(|t| t <= as_of))
            .collect();
        audit.sort_by_key(|e| e.seq);
        let chain_input: Vec<AuditEntry> = audit.iter().map(|e| (*e).clone()).collect();
        let chain = verify_chain(&inputs.tenant_id, &chain_input);

        let mut attestations: Vec<&Attestation> = inputs
            .attestations
            .iter()
            .filter(|a| a.attested_at_secs <= as_of && a.attested_at_secs > as_of - YEAR)
            .collect();
        attestations.sort_by(|a, b| {
            b.attested_at_secs
                .cmp(&a.attested_at_secs)
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(Self {
            inputs,
            params,
            hosts,
            active,
            exceptions,
            events,
            audit,
            chain,
            attestations,
            redactor: Redactor {
                profile: params.redaction_profile,
                salt: format!("palisade-evidence-v1:{}", inputs.tenant_id),
            },
        })
    }

    fn controls(&self) -> Vec<&'static Control> {
        CONTROLS
            .iter()
            .filter(|c| self.params.strategies.contains(&c.strategy))
            .filter(|c| c.in_target(self.params.target_level))
            .collect()
    }

    fn hosts_for(&self, control: &Control) -> Vec<&Host<'a>> {
        self.hosts
            .iter()
            .filter(|h| control.applies_to(h.class))
            .collect()
    }
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

struct Finding {
    outcome: Outcome,
    quality: EvidenceQuality,
    counts: ScopeCounts,
    refs: Vec<&'static str>,
    explanation: String,
    detail: Value,
    attestation: Option<AttestationSlot>,
}

fn enforcement_finding(ctx: &Ctx<'_>, control: &Control) -> Finding {
    let hosts = ctx.hosts_for(control);
    let (passing, failing): (Vec<&&Host<'_>>, Vec<&&Host<'_>>) =
        hosts.iter().partition(|h| h.enforcing());
    let counts = ScopeCounts {
        total: count(hosts.len()),
        passing: count(passing.len()),
        failing: count(failing.len()),
        unknown: 0,
    };
    let in_audit = failing
        .iter()
        .filter(|h| h.regulated && h.computer.mode == EnforcementMode::Audit)
        .count();
    let (outcome, explanation) = if hosts.is_empty() {
        (
            Outcome::NotApplicable,
            "No in-scope hosts of the asset classes this control applies to.".to_owned(),
        )
    } else if failing.is_empty() {
        (
            Outcome::Effective,
            format!(
                "All {} in-scope hosts are managed and enforcing.",
                hosts.len()
            ),
        )
    } else {
        (
            Outcome::Ineffective,
            format!(
                "{} of {} in-scope hosts are not enforcing ({} in audit mode, which never counts as passing; {} unregulated).",
                failing.len(),
                hosts.len(),
                in_audit,
                failing.iter().filter(|h| !h.regulated).count()
            ),
        )
    };
    Finding {
        outcome,
        quality: EvidenceQuality::Good,
        counts,
        refs: vec![
            "coverage/hosts.json",
            "coverage/groups.json",
            "coverage/unregulated.json",
        ],
        explanation,
        detail: json!({
            "asset_classes": if control.asset_classes.is_empty() {
                AssetClass::ALL.iter().map(|c| c.as_str()).collect::<Vec<_>>()
            } else {
                control.asset_classes.iter().map(|c| c.as_str()).collect()
            },
            "failing_hosts": failing.iter().take(MAX_LISTED_HOSTS).map(|h| h.summary()).collect::<Vec<_>>(),
            "failing_hosts_truncated": failing.len() > MAX_LISTED_HOSTS,
        }),
        attestation: None,
    }
}

fn has_driver_rule(ctx: &Ctx<'_>, deny_only: bool) -> Vec<String> {
    let mut sources = Vec::new();
    for p in &ctx.active {
        for (rule, action) in p.rules() {
            if rule.rule_type.eq_ignore_ascii_case("driver") && (!deny_only || action == "deny") {
                sources.push(format!("{} rule {}", p.policy.name, rule.id));
            }
        }
        if deny_only && p.setting_bool("vulnerable_driver_blocklist") == Some(true) {
            sources.push(format!(
                "{} setting vulnerable_driver_blocklist",
                p.policy.name
            ));
        }
    }
    sources
}

fn rule_review_findings(ctx: &Ctx<'_>) -> (Vec<Value>, Vec<Value>) {
    let as_of = ctx.params.as_of_unix;
    let (mut ok, mut stale) = (Vec::new(), Vec::new());
    for p in &ctx.active {
        for (rule, _) in p.rules() {
            let review = rule.review_by.as_deref().map(|r| (r, parse_review_date(r)));
            let status = match review {
                None => "never_validated",
                Some((_, None)) => "invalid_review_date",
                Some((_, Some(t))) if t < as_of => "overdue",
                Some((_, Some(t))) if t > as_of + YEAR + DAY => "review_beyond_12_months",
                Some(_) => "current",
            };
            let row = json!({
                "policy_id": p.policy.id,
                "policy": p.policy.name,
                "revision_no": p.revision.revision_no,
                "rule_id": rule.id,
                "rule": rule.name,
                "owner": rule.owner,
                "review_by": rule.review_by,
                "status": status,
            });
            if status == "current" {
                ok.push(row);
            } else {
                stale.push(row);
            }
        }
    }
    for e in &ctx.exceptions {
        let active = e.expires_at_unix_secs.is_none_or(|t| t > as_of);
        if !active {
            continue;
        }
        let status = if e.next_review_at_unix_secs < as_of {
            "overdue"
        } else if e.next_review_at_unix_secs > as_of + YEAR + DAY {
            "review_beyond_12_months"
        } else {
            "current"
        };
        let row = json!({
            "exception_id": e.id,
            "object_ref": e.object_ref,
            "next_review_at": format_time(e.next_review_at_unix_secs),
            "status": status,
        });
        if status == "current" {
            ok.push(row);
        } else {
            stale.push(row);
        }
    }
    (ok, stale)
}

fn evaluate(ctx: &Ctx<'_>, control: &'static Control) -> Finding {
    match control.evaluator {
        Evaluator::EnforcementCoverage => {
            let mut f = enforcement_finding(ctx, control);
            if control.ism_id == "ISM-1658"
                && f.outcome != Outcome::NotApplicable
                && has_driver_rule(ctx, false).is_empty()
            {
                f.outcome = Outcome::NotImplemented;
                f.explanation = "No published policy restricts drivers to an approved set.".into();
            }
            if control.ism_id == "ISM-1658" {
                f.refs.push("policy/index.json");
            }
            f
        }
        Evaluator::RecommendedBlocklist => {
            let mut f = enforcement_finding(ctx, control);
            f.refs.push("policy/content_packs.json");
            let disabled: Vec<&str> = ctx
                .active
                .iter()
                .filter(|p| p.setting_bool("recommended_blocklist") == Some(false))
                .map(|p| p.policy.name.as_str())
                .collect();
            if !disabled.is_empty() {
                f.outcome = Outcome::Ineffective;
                f.explanation = format!(
                    "The recommended application blocklist is disabled by: {}.",
                    disabled.join(", ")
                );
            } else if f.outcome == Outcome::Effective {
                f.explanation = format!(
                    "The managed recommended blocklist (pack {}) applies on all {} enforcing hosts.",
                    palisade_policy::scripts::lolbin::LOLBIN_PACK_VERSION,
                    f.counts.total
                );
            }
            f
        }
        Evaluator::DriverBlocklist => {
            let mut f = enforcement_finding(ctx, control);
            f.refs.push("policy/content_packs.json");
            let sources = has_driver_rule(ctx, true);
            if f.outcome != Outcome::NotApplicable && sources.is_empty() {
                f.outcome = Outcome::NotImplemented;
                f.explanation =
                    "No published policy blocks drivers on the vulnerable driver blocklist.".into();
            }
            f.detail["blocklist_sources"] = json!(sources);
            f
        }
        Evaluator::AnnualReview => {
            let (ok, stale) = rule_review_findings(ctx);
            let counts = ScopeCounts {
                total: count(ok.len() + stale.len()),
                passing: count(ok.len()),
                failing: count(stale.len()),
                unknown: 0,
            };
            let (outcome, explanation) = if ctx.active.is_empty() {
                (
                    Outcome::NotImplemented,
                    "No published policy exists at as_of.".to_owned(),
                )
            } else if counts.total == 0 {
                (
                    Outcome::NotApplicable,
                    "Published policies hold no enabled rules or active exceptions.".to_owned(),
                )
            } else if stale.is_empty() {
                (
                    Outcome::Effective,
                    format!(
                        "All {} rules and active exceptions have a current review date within 12 months.",
                        counts.total
                    ),
                )
            } else {
                (
                    Outcome::Ineffective,
                    format!(
                        "{} of {} rules or exceptions are not validated within 12 months.",
                        stale.len(),
                        counts.total
                    ),
                )
            };
            Finding {
                outcome,
                quality: EvidenceQuality::Good,
                counts,
                refs: vec![
                    "governance/stale_rules.json",
                    "governance/exceptions.json",
                    "governance/policy_changes.json",
                ],
                explanation,
                detail: json!({ "stale": stale.iter().take(MAX_LISTED_HOSTS).collect::<Vec<_>>() }),
                attestation: None,
            }
        }
        Evaluator::CentralLogging => {
            let allowed = ctx
                .events
                .iter()
                .filter(|e| e.decision == Some(Decision::Allow))
                .count();
            let blocked = ctx
                .events
                .iter()
                .filter(|e| e.decision == Some(Decision::Block))
                .count();
            let present = usize::from(allowed > 0) + usize::from(blocked > 0);
            let (outcome, explanation) = if present == 2 {
                (
                    Outcome::Effective,
                    format!(
                        "{allowed} allowed and {blocked} blocked events are stored centrally in the window."
                    ),
                )
            } else {
                (
                    Outcome::NoVisibility,
                    format!(
                        "The central store holds {allowed} allowed and {blocked} blocked events in the window; both kinds are needed to show central logging."
                    ),
                )
            };
            Finding {
                outcome,
                quality: EvidenceQuality::Fair,
                counts: ScopeCounts {
                    total: 2,
                    passing: count(present),
                    failing: count(2 - present),
                    unknown: 0,
                },
                refs: vec![
                    "events/sample_allowed.json",
                    "events/sample_blocked.json",
                    "events/daily_counts.json",
                    "events/destinations.json",
                ],
                explanation,
                detail: json!({ "allowed": allowed, "blocked": blocked }),
                attestation: None,
            }
        }
        Evaluator::LogIntegrity => {
            let (outcome, explanation) = if ctx.chain.valid {
                (
                    Outcome::Effective,
                    format!(
                        "The admin audit hash chain verifies over {} entries up to as_of.",
                        ctx.chain.checked_count
                    ),
                )
            } else {
                (
                    Outcome::Ineffective,
                    format!(
                        "The admin audit hash chain is broken: {}.",
                        ctx.chain.error.as_deref().unwrap_or("unknown error")
                    ),
                )
            };
            Finding {
                outcome,
                quality: EvidenceQuality::Good,
                counts: ScopeCounts {
                    total: ctx.chain.checked_count,
                    passing: if ctx.chain.valid {
                        ctx.chain.checked_count
                    } else {
                        0
                    },
                    failing: u64::from(!ctx.chain.valid),
                    unknown: 0,
                },
                refs: vec!["logging/integrity.json", "logging/retention.json"],
                explanation,
                detail: serde_json::to_value(&ctx.chain).unwrap_or(Value::Null),
                attestation: None,
            }
        }
        Evaluator::EventFields => {
            let incomplete: Vec<_> = ctx
                .events
                .iter()
                .filter_map(|e| {
                    let missing = ism_0585_missing(e.event);
                    (!missing.is_empty())
                        .then(|| json!({ "time": format_time(e.secs), "missing": missing }))
                })
                .collect();
            let total = ctx.events.len();
            let (outcome, explanation) = if total == 0 {
                (Outcome::NoVisibility, "No events in the window.".to_owned())
            } else if incomplete.is_empty() {
                (
                    Outcome::Effective,
                    format!("All {total} events in the window carry every ISM-0585 field."),
                )
            } else {
                (
                    Outcome::Ineffective,
                    format!(
                        "{} of {total} events lack an ISM-0585 field.",
                        incomplete.len()
                    ),
                )
            };
            Finding {
                outcome,
                quality: EvidenceQuality::Fair,
                counts: ScopeCounts {
                    total: count(total),
                    passing: count(total - incomplete.len()),
                    failing: count(incomplete.len()),
                    unknown: 0,
                },
                refs: vec!["events/sample_allowed.json", "events/sample_blocked.json"],
                explanation,
                detail: json!({ "incomplete": incomplete.iter().take(MAX_LISTED_HOSTS).collect::<Vec<_>>() }),
                attestation: None,
            }
        }
        Evaluator::RuleMethods => {
            let mut total = 0usize;
            let mut other = Vec::new();
            for p in &ctx.active {
                for (rule, action) in p.rules() {
                    if action != "allow" {
                        continue;
                    }
                    total += 1;
                    if !ALLOW_METHODS.contains(&rule.rule_type.to_ascii_lowercase().as_str()) {
                        other.push(json!({ "policy": p.policy.name, "rule_id": rule.id, "rule_type": rule.rule_type }));
                    }
                }
            }
            let (outcome, explanation) = if total == 0 {
                (
                    Outcome::NotImplemented,
                    "No enabled allow rules in published policies.".to_owned(),
                )
            } else if other.is_empty() {
                (
                    Outcome::Effective,
                    format!("All {total} allow rules use hash, publisher or path methods."),
                )
            } else {
                (
                    Outcome::Ineffective,
                    format!("{} of {total} allow rules use another method.", other.len()),
                )
            };
            Finding {
                outcome,
                quality: EvidenceQuality::Good,
                counts: ScopeCounts {
                    total: count(total),
                    passing: count(total - other.len()),
                    failing: count(other.len()),
                    unknown: 0,
                },
                refs: vec!["policy/rule_methods.json", "policy/index.json"],
                explanation,
                detail: json!({ "other_methods": other }),
                attestation: None,
            }
        }
        Evaluator::ManualAttestation => {
            let refs: Vec<AttestationRef> = ctx
                .attestations
                .iter()
                .filter(|a| a.ism_id == control.ism_id)
                .map(|a| AttestationRef {
                    id: a.id.clone(),
                    attester: if ctx.redactor.hashing() {
                        ctx.redactor.pseudonym("attester", &a.attester)
                    } else {
                        a.attester.clone()
                    },
                    attested_at: format_time(a.attested_at_secs),
                    outcome: a.outcome,
                    statement: a.statement.clone(),
                    documents: a
                        .documents
                        .iter()
                        .map(|d| attestation_path(control.ism_id, &a.id, &d.name))
                        .collect(),
                })
                .collect();
            let (outcome, explanation) = match refs.first() {
                Some(latest) => (latest.outcome, format!("Palisade cannot observe this process control; outcome from the manual attestation of {}.", latest.attested_at)),
                None => (Outcome::NoVisibility, "Palisade cannot observe this process control and no manual attestation was made in the 12 months before as_of.".to_owned()),
            };
            Finding {
                outcome,
                quality: EvidenceQuality::Poor,
                counts: ScopeCounts::default(),
                refs: vec!["governance/attestations.json"],
                explanation,
                detail: json!({ "checklist": control.assessor_test }),
                attestation: Some(AttestationSlot {
                    required: true,
                    attestations: refs,
                }),
            }
        }
    }
}

fn attestation_path(ism_id: &str, attestation_id: &str, name: &str) -> String {
    format!("controls/{ism_id}/attestations/{attestation_id}/{name}")
}

/// Highest level up to `target` at which every E8 control meets.
#[must_use]
pub fn achieved_level(evaluations: &[Evaluation], target: MaturityLevel) -> MaturityLevel {
    let mut achieved = MaturityLevel::ML0;
    for level in [MaturityLevel::ML1, MaturityLevel::ML2, MaturityLevel::ML3] {
        if level > target {
            break;
        }
        let met = evaluations
            .iter()
            .filter(|e| e.maturity_level.is_some_and(|l| l <= level))
            .all(|e| e.outcome.meets());
        if !met {
            break;
        }
        achieved = level;
    }
    achieved
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

fn json_file(
    name: impl Into<String>,
    value: &impl Serialize,
) -> Result<ZipEntry, EvidenceBuildError> {
    let mut data =
        serde_json::to_vec_pretty(value).map_err(|e| EvidenceBuildError::Build(e.to_string()))?;
    data.push(b'\n');
    Ok(ZipEntry {
        name: name.into(),
        data,
    })
}

fn not_collected(what: &str, issue: u32) -> Value {
    json!({
        "collected": false,
        "reason": format!("{what} are not yet recorded by this server (#{issue}); this section is empty, not passing."),
    })
}

fn coverage_files(ctx: &Ctx<'_>, files: &mut Vec<ZipEntry>) -> Result<(), EvidenceBuildError> {
    let hosts: Vec<Value> = ctx
        .hosts
        .iter()
        .map(|h| {
            let c = h.computer;
            json!({
                "id": c.id,
                "hostname": c.hostname,
                "asset_class": h.class.as_str(),
                "machine_type": c.machine_type,
                "os_edition": c.os_edition,
                "os_build": c.os_build,
                "agent_version": c.agent_version,
                "mode": mode_label(c.mode),
                "regulated": h.regulated,
                "disabled": c.disabled,
                "primary_group": h.group.map(|g| json!({ "id": g.id, "name": g.name, "mode": mode_label(g.mode) })),
                "policy_versions": c.applied_revisions,
                "desired_policy_versions": c.desired_revisions,
                "policy_in_sync": c.applied_revisions == c.desired_revisions,
                "blocklist_version": palisade_policy::scripts::lolbin::LOLBIN_PACK_VERSION,
                "last_check_in": Value::Null,
            })
        })
        .collect();
    files.push(json_file("coverage/hosts.json", &hosts)?);

    let unregulated: Vec<Value> = ctx
        .hosts
        .iter()
        .filter(|h| !h.regulated)
        .map(Host::summary)
        .collect();
    files.push(json_file("coverage/unregulated.json", &unregulated)?);

    let mut groups: Vec<&ComputerGroup> = ctx
        .inputs
        .groups
        .iter()
        .filter(|g| !g.staging_only)
        .collect();
    groups.sort_by(|a, b| (a.name.as_str(), a.id.as_str()).cmp(&(b.name.as_str(), b.id.as_str())));
    let groups: Vec<Value> = groups
        .iter()
        .map(|g| {
            let members: Vec<&Host<'_>> = ctx
                .hosts
                .iter()
                .filter(|h| h.computer.primary_group_id == g.id)
                .collect();
            let by_mode = |m| members.iter().filter(|h| h.computer.mode == m).count();
            json!({
                "id": g.id,
                "name": g.name,
                "kind": g.kind,
                "platform": g.platform,
                "built_in": g.built_in,
                "group_mode": mode_label(g.mode),
                "assigned_policy_ids": g.assigned_policy_ids,
                "members": members.len(),
                "members_enforcing": by_mode(EnforcementMode::Enforce),
                "members_audit": by_mode(EnforcementMode::Audit),
                "members_pass_through": by_mode(EnforcementMode::PassThrough),
                "members_unregulated": members.iter().filter(|h| !h.regulated).count(),
            })
        })
        .collect();
    files.push(json_file("coverage/groups.json", &groups)?);

    let mut by_class = BTreeMap::new();
    for class in AssetClass::ALL {
        let of: Vec<&Host<'_>> = ctx.hosts.iter().filter(|h| h.class == class).collect();
        by_class.insert(
            class.as_str(),
            json!({
                "hosts": of.len(),
                "enforcing": of.iter().filter(|h| h.enforcing()).count(),
                "audit": of.iter().filter(|h| h.regulated && h.computer.mode == EnforcementMode::Audit).count(),
                "unregulated": of.iter().filter(|h| !h.regulated).count(),
            }),
        );
    }
    files.push(json_file("coverage/summary.json", &by_class)?);
    Ok(())
}

fn policy_files(ctx: &Ctx<'_>, files: &mut Vec<ZipEntry>) -> Result<(), EvidenceBuildError> {
    let mut index = Vec::new();
    for p in &ctx.active {
        let path = format!(
            "policy/{}/revision-{}.json",
            p.policy.id, p.revision.revision_no
        );
        index.push(json!({
            "policy_id": p.policy.id,
            "name": p.policy.name,
            "platform": p.policy.platform,
            "scope_level": p.policy.scope_level,
            "revision_no": p.revision.revision_no,
            "content_sha256": p.revision.content_sha256,
            "published_at": format_time(p.revision.published_at_secs),
            "mode": mode_label(p.revision.document.mode),
            "snapshot": path,
        }));
        files.push(json_file(path, p.revision)?);
    }
    files.push(json_file("policy/index.json", &index)?);

    let pack = palisade_policy::scripts::lolbin::LolbinPack::builtin();
    let pack_value =
        serde_json::to_value(&pack).map_err(|e| EvidenceBuildError::Build(e.to_string()))?;
    let sub_packs: Vec<Value> = pack
        .sub_packs
        .iter()
        .map(|s| json!({ "id": s.id, "version": s.version, "name": s.display_name, "entries": s.entries.len() }))
        .collect();
    let driver_sources = has_driver_rule(ctx, true);
    files.push(json_file(
        "policy/content_packs.json",
        &json!({
            "recommended_blocklist": {
                "pack_id": pack.id,
                "version": pack.version,
                "sha256": canonical_sha256(&pack_value),
                "sub_packs": sub_packs,
                "disabled_by": ctx.active.iter().filter(|p| p.setting_bool("recommended_blocklist") == Some(false)).map(|p| &p.policy.id).collect::<Vec<_>>(),
            },
            "vulnerable_driver_blocklist": {
                "present": !driver_sources.is_empty(),
                "sources": driver_sources,
            },
        }),
    )?);

    let mut methods: BTreeMap<String, u64> = BTreeMap::new();
    for p in &ctx.active {
        for (rule, action) in p.rules() {
            let key = format!("{action}:{}", rule.rule_type.to_ascii_lowercase());
            *methods.entry(key).or_default() += 1;
        }
    }
    files.push(json_file(
        "policy/rule_methods.json",
        &json!({
            "ism": ["ISM-0955", "ISM-1471"],
            "counts_by_action_and_method": methods,
            "approved_allow_methods": ALLOW_METHODS,
        }),
    )?);
    Ok(())
}

fn event_files(ctx: &Ctx<'_>, files: &mut Vec<ZipEntry>) -> Result<(), EvidenceBuildError> {
    let n = usize::try_from(ctx.params.sample_size).unwrap_or(usize::MAX);
    for decision in [Decision::Allow, Decision::Block] {
        // Events are newest first; take N per asset class (and unknown class).
        let mut per_class: BTreeMap<Option<AssetClass>, usize> = BTreeMap::new();
        let mut sample = Vec::new();
        for e in ctx.events.iter().filter(|e| e.decision == Some(decision)) {
            let taken = per_class.entry(e.class).or_default();
            if *taken >= n {
                continue;
            }
            *taken += 1;
            sample.push(json!({
                "asset_class": e.class.map(AssetClass::as_str),
                "ism_0585_missing": ism_0585_missing(e.event),
                "event": ctx.redactor.event(e.event),
            }));
        }
        let classes: BTreeMap<&str, usize> = per_class
            .iter()
            .map(|(c, n)| (c.map_or("unknown", AssetClass::as_str), *n))
            .collect();
        files.push(json_file(
            format!("events/sample_{}.json", decision.label()),
            &json!({
                "decision": decision.label(),
                "window_start": format_time(ctx.params.window_start()),
                "window_end": ctx.params.as_of,
                "per_class_limit": n,
                "per_class": classes,
                "redaction_profile": ctx.params.redaction_profile,
                "events": sample,
            }),
        )?);
    }

    let mut days: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut day = ctx.params.window_start() + 1;
    while day <= ctx.params.as_of_unix {
        days.insert(format_date(day), (0, 0));
        day += DAY;
    }
    days.entry(format_date(ctx.params.as_of_unix)).or_default();
    for e in &ctx.events {
        let entry = days.entry(format_date(e.secs)).or_default();
        match e.decision {
            Some(Decision::Allow) => entry.0 += 1,
            Some(Decision::Block) => entry.1 += 1,
            None => {}
        }
    }
    let counts: Vec<Value> = days
        .into_iter()
        .map(|(date, (a, b))| json!({ "date": date, "allowed": a, "blocked": b }))
        .collect();
    files.push(json_file("events/daily_counts.json", &counts)?);

    files.push(json_file(
        "events/destinations.json",
        &json!({
            "central_store": "palisade-server event store",
            "forwarding": [],
            "note": "SIEM forwarding destinations (#198, #217) are not recorded by this server. Any secret in a destination is redacted.",
        }),
    )?);

    if ctx.params.include_raw_events {
        let mut raw = Vec::new();
        for e in ctx.events.iter().take(MAX_RAW_EVENTS) {
            let line = serde_json::to_vec(&ctx.redactor.event(e.event))
                .map_err(|err| EvidenceBuildError::Build(err.to_string()))?;
            raw.extend_from_slice(&line);
            raw.push(b'\n');
        }
        files.push(ZipEntry {
            name: "events/raw.jsonl".into(),
            data: raw,
        });
        files.push(json_file(
            "events/raw_summary.json",
            &json!({
                "events_in_window": ctx.events.len(),
                "included": ctx.events.len().min(MAX_RAW_EVENTS),
                "truncated": ctx.events.len() > MAX_RAW_EVENTS,
                "note": "Raw events are capped; the full set is available on request.",
            }),
        )?);
    }
    Ok(())
}

fn logging_files(ctx: &Ctx<'_>, files: &mut Vec<ZipEntry>) -> Result<(), EvidenceBuildError> {
    let times: Vec<i64> = ctx
        .inputs
        .events
        .iter()
        .filter_map(event_time)
        .filter(|t| *t <= ctx.params.as_of_unix)
        .collect();
    let oldest = times.iter().min().copied();
    files.push(json_file(
        "logging/retention.json",
        &json!({
            "stored_events_up_to_as_of": times.len(),
            "oldest_searchable_event": oldest.map(format_time),
            "newest_event": times.iter().max().copied().map(format_time),
            "covers_12_months": oldest.is_some_and(|t| t <= ctx.params.as_of_unix - YEAR),
            "requirement": "ISM-1988: event logs retained and searchable for at least 12 months",
        }),
    )?);
    let window_entries = ctx
        .audit
        .iter()
        .filter(|e| parse_time(&e.occurred_at).is_some_and(|t| t > ctx.params.window_start()))
        .count();
    files.push(json_file(
        "logging/integrity.json",
        &json!({
            "admin_audit_chain": ctx.chain,
            "entries_in_window": window_entries,
            "method": "SHA-256 hash chain from the genesis entry to as_of, recomputed when the pack is generated",
            "siem_forwarding_health": not_collected("SIEM forwarding health checks", 217),
        }),
    )?);
    Ok(())
}

fn governance_files(ctx: &Ctx<'_>, files: &mut Vec<ZipEntry>) -> Result<(), EvidenceBuildError> {
    files.push(json_file("governance/exceptions.json", &ctx.exceptions)?);
    let (_, stale) = rule_review_findings(ctx);
    files.push(json_file("governance/stale_rules.json", &stale)?);

    let start = ctx.params.window_start();
    let mut changes = Vec::new();
    for (policy, revisions) in &ctx.inputs.policies {
        for r in revisions {
            if r.published_at_secs > start && r.published_at_secs <= ctx.params.as_of_unix {
                changes.push((
                    r.published_at_secs,
                    json!({
                        "policy_id": policy.id,
                        "policy": policy.name,
                        "revision_no": r.revision_no,
                        "content_sha256": r.content_sha256,
                        "published_at": format_time(r.published_at_secs),
                        "published_by": r.published_by,
                        "approvers": r.approvers,
                        "reason": r.reason,
                        "ticket_ref": r.ticket_ref,
                        "source": r.source,
                    }),
                ));
            }
        }
    }
    changes.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.to_string().cmp(&b.1.to_string()))
    });
    let changes: Vec<Value> = changes.into_iter().map(|(_, v)| v).collect();
    files.push(json_file("governance/policy_changes.json", &changes)?);

    let excerpt: Vec<Value> = ctx
        .audit
        .iter()
        .filter(|e| parse_time(&e.occurred_at).is_some_and(|t| t > start))
        .filter(|e| AUDIT_EXCERPT_CATEGORIES.contains(&e.category.as_str()))
        .take(MAX_AUDIT_EXCERPT)
        .map(|e| ctx.redactor.audit_entry(e))
        .collect();
    files.push(json_file(
        "governance/audit_excerpt.json",
        &json!({
            "categories": AUDIT_EXCERPT_CATEGORIES,
            "limit": MAX_AUDIT_EXCERPT,
            "entries": excerpt,
        }),
    )?);

    let checklist: Vec<Value> = attestation_controls()
        .filter(|c| c.in_target(ctx.params.target_level))
        .map(|c| {
            let atts: Vec<Value> = ctx
                .attestations
                .iter()
                .filter(|a| a.ism_id == c.ism_id)
                .map(|a| {
                    json!({
                        "id": a.id,
                        "attested_at": format_time(a.attested_at_secs),
                        "outcome": a.outcome,
                        "documents": a.documents.iter().map(|d| json!({
                            "path": attestation_path(c.ism_id, &a.id, &d.name),
                            "sha256": d.sha256,
                            "size": d.size,
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            json!({
                "ism_id": c.ism_id,
                "title": c.title,
                "assessor_checklist": c.assessor_test,
                "attested": !atts.is_empty(),
                "attestations": atts,
            })
        })
        .collect();
    files.push(json_file("governance/attestations.json", &checklist)?);

    for a in &ctx.attestations {
        if !ctx.controls().iter().any(|c| c.ism_id == a.ism_id) {
            continue;
        }
        for d in &a.documents {
            files.push(ZipEntry {
                name: attestation_path(&a.ism_id, &a.id, &d.name),
                data: d.content.as_ref().clone(),
            });
        }
    }
    Ok(())
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn index_html(ctx: &Ctx<'_>, evaluations: &[Evaluation], achieved: MaturityLevel) -> String {
    let mut rows = String::new();
    for e in evaluations {
        let refs: Vec<String> = std::iter::once(format!("controls/{}/evaluation.json", e.ism_id))
            .chain(e.evidence_refs.iter().cloned())
            .map(|r| format!("<a href=\"{0}\">{0}</a>", html_escape(&r)))
            .collect();
        let _ = writeln!(
            rows,
            "<tr class=\"{cls}\"><td>{id}</td><td>{level}</td><td>{title}<div class=\"w\">{wording}</div></td><td>{outcome}</td><td>{quality:?}</td><td>{expl}</td><td>{refs}</td></tr>",
            cls = if e.outcome.meets() { "ok" } else { "bad" },
            id = html_escape(&e.ism_id),
            level = e
                .maturity_level
                .map_or_else(|| "ISM".to_owned(), |l| l.to_string()),
            title = html_escape(&e.title),
            wording = html_escape(&e.wording),
            outcome = html_escape(e.outcome.label()),
            quality = e.evidence_quality,
            expl = html_escape(&e.explanation),
            refs = refs.join("<br>"),
        );
    }
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
<title>Assessor evidence pack: {tenant}</title>\n\
<style>body{{font-family:sans-serif;margin:2em;color:#111}}table{{border-collapse:collapse;width:100%}}\
td,th{{border:1px solid #999;padding:4px;vertical-align:top;font-size:13px}}th{{background:#eee}}\
tr.bad td:nth-child(4){{color:#a00;font-weight:bold}}tr.ok td:nth-child(4){{color:#060}}.w{{color:#555;font-size:12px}}</style>\n\
</head>\n<body>\n<h1>Assessor evidence pack</h1>\n\
<p><b>Tenant:</b> {tenant} ({tenant_id})<br><b>Strategy:</b> application control<br>\
<b>Target maturity level:</b> {target}<br><b>Achieved maturity level:</b> {achieved}<br>\
<b>As of:</b> {as_of}<br><b>Event sample window:</b> {window} days<br>\
<b>Catalogue:</b> {catalogue_name} {catalogue}</p>\n\
<p>Outcomes use the assessment process guide vocabulary. Every file is listed with its SHA-256 in \
<a href=\"manifest.json\">manifest.json</a>; verify the pack with <code>pal evidence verify</code>. \
This page is offline and loads no external assets.</p>\n\
<table>\n<tr><th>ISM</th><th>Level</th><th>Control</th><th>Outcome</th><th>Evidence quality</th><th>Notes</th><th>Evidence</th></tr>\n\
{rows}</table>\n\
<h2>Sections</h2>\n<ul>\n<li><a href=\"summary.pdf\">summary.pdf</a>: executive and assessor summary</li>\n\
<li><a href=\"policy/index.json\">policy/</a>: effective policy snapshots, content packs, rule methods</li>\n\
<li><a href=\"coverage/hosts.json\">coverage/</a>: hosts, groups and unregulated hosts</li>\n\
<li><a href=\"events/sample_blocked.json\">events/</a>: allowed and blocked samples, daily counts</li>\n\
<li><a href=\"logging/integrity.json\">logging/</a>: retention and integrity</li>\n\
<li><a href=\"governance/exceptions.json\">governance/</a>: exceptions, attestations, stale rules, changes</li>\n\
</ul>\n</body>\n</html>\n",
        tenant = html_escape(&ctx.inputs.tenant_name),
        tenant_id = html_escape(&ctx.inputs.tenant_id),
        target = ctx.params.target_level,
        as_of = html_escape(&ctx.params.as_of),
        window = ctx.params.sample_window_days,
        catalogue_name = CATALOGUE_NAME,
        catalogue = CATALOGUE_VERSION,
    )
}

fn summary_pdf(
    ctx: &Ctx<'_>,
    evaluations: &[Evaluation],
    achieved: MaturityLevel,
) -> Result<Vec<u8>, EvidenceBuildError> {
    let mut doc = crate::baseline::pdf::document::Document::with_title(b"Assessor evidence pack")
        .map_err(|e| EvidenceBuildError::Build(e.to_owned()))?;
    doc.line(&format!(
        "Tenant: {} ({})",
        ctx.inputs.tenant_name, ctx.inputs.tenant_id
    ));
    doc.line("Strategy: application control");
    doc.line(&format!(
        "Target: {}   Achieved: {}   As of: {}",
        ctx.params.target_level, achieved, ctx.params.as_of
    ));
    doc.line(&format!("Catalogue: {CATALOGUE_NAME} {CATALOGUE_VERSION}"));
    doc.line(&format!(
        "Hosts in scope: {}   Enforcing: {}   Unregulated: {}",
        ctx.hosts.len(),
        ctx.hosts.iter().filter(|h| h.enforcing()).count(),
        ctx.hosts.iter().filter(|h| !h.regulated).count()
    ));
    doc.line("");
    doc.line("ISM       Level  Outcome            Quality    Control");
    for e in evaluations {
        doc.line(&format!(
            "{:<9} {:<6} {:<18} {:<10} {}",
            e.ism_id,
            e.maturity_level
                .map_or_else(|| "ISM".to_owned(), |l| l.to_string()),
            e.outcome.label(),
            format!("{:?}", e.evidence_quality),
            e.title
        ));
    }
    doc.line("");
    for e in evaluations {
        doc.line(&format!("{}: {}", e.ism_id, e.wording));
        doc.line(&format!(
            "  Outcome: {} ({:?})",
            e.outcome.label(),
            e.evidence_quality
        ));
        doc.line(&format!("  Notes: {}", e.explanation));
        doc.line(&format!(
            "  Evidence: controls/{}/evaluation.json, {}",
            e.ism_id,
            e.evidence_refs.join(", ")
        ));
    }
    doc.finish()
        .map_err(|e| EvidenceBuildError::Build(e.to_owned()))
}

/// Builds every evidence file and the evaluations: deterministic in the
/// inputs and parameters.
pub fn build_files(
    inputs: &EvidenceInputs,
    params: &PackParameters,
) -> Result<(Vec<ZipEntry>, Vec<Evaluation>, MaturityLevel), EvidenceBuildError> {
    let ctx = Ctx::new(inputs, params)?;
    let mut files = Vec::new();
    let mut evaluations = Vec::new();
    for control in ctx.controls() {
        let finding = evaluate(&ctx, control);
        let evidence_path = format!("controls/{}/evidence.json", control.ism_id);
        let mut refs = vec![evidence_path.clone()];
        refs.extend(finding.refs.iter().map(|r| (*r).to_owned()));
        if let Some(slot) = &finding.attestation {
            for a in &slot.attestations {
                refs.extend(a.documents.iter().cloned());
            }
        }
        let evaluation = Evaluation {
            schema: EVALUATION_SCHEMA.to_owned(),
            ism_id: control.ism_id.to_owned(),
            title: control.title.to_owned(),
            wording: control.wording.to_owned(),
            strategy: control.strategy,
            maturity_level: control.level,
            baseline: control.baseline,
            product_role: control.product_role,
            outcome: finding.outcome,
            evidence_quality: finding.quality,
            scope_counts: finding.counts,
            evidence_refs: refs,
            computed_at: params.as_of.clone(),
            explanation: finding.explanation,
            assessor_test: control.assessor_test.to_owned(),
            manual_attestation: finding.attestation,
        };
        files.push(json_file(
            format!("controls/{}/evaluation.json", control.ism_id),
            &evaluation,
        )?);
        files.push(json_file(
            evidence_path,
            &json!({ "ism_id": control.ism_id, "evaluator": control.evaluator, "detail": finding.detail }),
        )?);
        evaluations.push(evaluation);
    }
    let achieved = achieved_level(&evaluations, params.target_level);

    policy_files(&ctx, &mut files)?;
    coverage_files(&ctx, &mut files)?;
    event_files(&ctx, &mut files)?;
    logging_files(&ctx, &mut files)?;
    governance_files(&ctx, &mut files)?;
    files.push(json_file(
        "harness/status.json",
        &not_collected("Harness runs", 213),
    )?);
    files.push(json_file(
        "acl/status.json",
        &not_collected("Writable-path scans", 212),
    )?);
    files.push(json_file(
        "probes/status.json",
        &not_collected("Probe results", 210),
    )?);

    let mut outcomes: BTreeMap<&str, u64> = BTreeMap::new();
    for e in &evaluations {
        *outcomes.entry(e.outcome.label()).or_default() += 1;
    }
    files.push(json_file(
        "summary.json",
        &json!({
            "tenant_id": inputs.tenant_id,
            "tenant": inputs.tenant_name,
            "target_level": params.target_level,
            "achieved_level": achieved,
            "as_of": params.as_of,
            "outcomes": outcomes,
            "controls": evaluations.iter().map(|e| json!({
                "ism_id": e.ism_id,
                "maturity_level": e.maturity_level,
                "outcome": e.outcome,
                "evidence_quality": e.evidence_quality,
            })).collect::<Vec<_>>(),
        }),
    )?);
    files.push(ZipEntry {
        name: "index.html".into(),
        data: index_html(&ctx, &evaluations, achieved).into_bytes(),
    });
    files.push(ZipEntry {
        name: "summary.pdf".into(),
        data: summary_pdf(&ctx, &evaluations, achieved)?,
    });
    Ok((files, evaluations, achieved))
}

/// Builds and assembles a complete pack. `generated_at_secs` only reaches
/// the manifest.
pub fn build_pack(
    inputs: &EvidenceInputs,
    params: &PackParameters,
    generated_at_secs: i64,
    signer: Option<&PackSigner<'_>>,
) -> Result<BuiltPack, EvidenceBuildError> {
    let (files, evaluations, achieved_level) = build_files(inputs, params)?;
    let parameters =
        serde_json::to_value(params).map_err(|e| EvidenceBuildError::Build(e.to_string()))?;
    let meta = PackMeta {
        generator: Component {
            name: "palisade-server".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        catalogue: Component {
            name: CATALOGUE_NAME.into(),
            version: CATALOGUE_VERSION.into(),
        },
        parameters,
        as_of: params.as_of.clone(),
        generated_at: format_time(generated_at_secs),
        zip_time_unix: params.as_of_unix,
    };
    let pack = evidence_pack::assemble(files, meta, signer)
        .map_err(|e| EvidenceBuildError::Build(e.to_string()))?;
    Ok(BuiltPack {
        pack,
        achieved_level,
        evaluations,
    })
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// Listing metadata of a stored pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoredPackInfo {
    /// Pack UUIDv7.
    pub id: String,
    /// Owning tenant.
    pub tenant_id: String,
    /// SHA-256 of the ZIP.
    pub sha256: String,
    /// Manifest content digest (stable across regenerations).
    pub content_sha256: String,
    /// ZIP size in bytes.
    pub size: u64,
    /// Target level.
    pub target_level: MaturityLevel,
    /// Achieved level.
    pub achieved_level: MaturityLevel,
    /// `as_of` (RFC 3339 UTC).
    pub as_of: String,
    /// When generated (Unix seconds).
    pub created_at_secs: i64,
    /// When the pack expires from storage (Unix seconds).
    pub expires_at_secs: i64,
    /// Who generated it.
    pub created_by: String,
    /// Signing key ID, when signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_kid: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredPack {
    info: StoredPackInfo,
    /// The file, while there is no database to hold it.
    #[serde(skip)]
    zip: Option<Arc<Vec<u8>>>,
}

/// The evidence signing key.
pub struct EvidenceSigner {
    /// Signer holding a `content-signing` key.
    pub signer: Arc<dyn Signer + Send + Sync>,
    /// The key to sign with.
    pub kid: Kid,
}

impl fmt::Debug for EvidenceSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EvidenceSigner(kid {})", self.kid)
    }
}

/// Loads a P-384 `content-signing` private key (PKCS#8, PEM or DER) from a
/// secret file for signing evidence packs.
pub fn load_signer(path: &std::path::Path) -> Result<EvidenceSigner, String> {
    use base64::Engine as _;
    use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, SoftwareSigner};
    let secret = crate::secret::read_secret_file(path, 64 * 1024)?;
    let der = if secret.expose().starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(secret.expose())
            .map_err(|_| format!("{}: private key is not UTF-8 PEM", path.display()))?;
        let body = zeroize::Zeroizing::new(
            text.lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with("-----"))
                .map(str::trim)
                .collect::<String>(),
        );
        zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(body.as_bytes())
                .map_err(|_| format!("{}: invalid PEM private key", path.display()))?,
        )
    } else {
        zeroize::Zeroizing::new(secret.expose().clone())
    };
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .import_pkcs8(
            KeyPurpose::ContentSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
            &der,
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(EvidenceSigner {
        signer: Arc::new(signer),
        kid,
    })
}

/// Store of generated packs and manual attestations.
#[derive(Debug)]
pub struct EvidenceStore {
    packs: Tracked<BTreeMap<String, StoredPack>>,
    attestations: Tracked<BTreeMap<String, Attestation>>,
    retention_days: u32,
    signer: OnceLock<EvidenceSigner>,
}

impl fmt::Debug for StoredPack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPack")
            .field("info", &self.info)
            .finish()
    }
}

impl Default for EvidenceStore {
    fn default() -> Self {
        Self::with_retention_days(DEFAULT_RETENTION_DAYS)
    }
}

impl EvidenceStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.attestations, "attestation", self, |_, _| None).readable(),
            // What a pack is. The pack itself is an encrypted `mgmt_blob`.
            part!(self.packs, "evidence_pack", self, |_, v| Some(
                v.info.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    /// A store keeping packs for `days` (at least 1).
    #[must_use]
    pub fn with_retention_days(days: u32) -> Self {
        Self {
            packs: Tracked::new(BTreeMap::new()),
            attestations: Tracked::new(BTreeMap::new()),
            retention_days: days.max(1),
            signer: OnceLock::new(),
        }
    }

    /// Pack retention in days.
    #[must_use]
    pub const fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// Installs the signing key once. Returns `false` if one is already set.
    pub fn set_signer(&self, signer: EvidenceSigner) -> bool {
        self.signer.set(signer).is_ok()
    }

    /// The signing key, if configured.
    #[must_use]
    pub fn signer(&self) -> Option<&EvidenceSigner> {
        self.signer.get()
    }

    /// Stores a built pack and returns its listing metadata.
    pub fn insert(
        &self,
        id: String,
        tenant_id: &str,
        built: &BuiltPack,
        params: &PackParameters,
        created_by: &str,
        now_secs: i64,
    ) -> StoredPackInfo {
        let info = StoredPackInfo {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            sha256: built.pack.sha256.to_string(),
            content_sha256: built.pack.manifest.content_sha256.to_string(),
            size: count(built.pack.zip.len()),
            target_level: params.target_level,
            achieved_level: built.achieved_level,
            as_of: params.as_of.clone(),
            created_at_secs: now_secs,
            expires_at_secs: now_secs + i64::from(self.retention_days) * DAY,
            created_by: created_by.to_owned(),
            signing_kid: built
                .pack
                .manifest
                .signing_key
                .as_ref()
                .map(|k| k.kid.clone()),
        };
        let mut packs = lock_tracked(&self.packs);
        packs.retain(|_, p| p.info.expires_at_secs > now_secs);
        // Enforce a hard per-tenant bound on stored packs even under races.
        let mut tenant_packs: Vec<(i64, String)> = packs
            .values()
            .filter(|p| p.info.tenant_id == tenant_id && p.info.id != id)
            .map(|p| (p.info.created_at_secs, p.info.id.clone()))
            .collect();
        if tenant_packs.len() >= MAX_PACKS_PER_TENANT {
            tenant_packs.sort();
            let evict = tenant_packs.len() - MAX_PACKS_PER_TENANT + 1;
            for (_, old_id) in tenant_packs.into_iter().take(evict) {
                packs.remove(&old_id);
            }
        }
        packs.insert(
            id,
            StoredPack {
                info: info.clone(),
                zip: Some(Arc::new(built.pack.zip.clone())),
            },
        );
        info
    }

    /// Number of unexpired evidence packs currently stored for `tenant_id`.
    #[must_use]
    pub fn active_pack_count(&self, tenant_id: &str, now_secs: i64) -> usize {
        lock_tracked(&self.packs)
            .values()
            .filter(|p| p.info.tenant_id == tenant_id && p.info.expires_at_secs > now_secs)
            .count()
    }

    /// Lets go of a pack's file, once the database holds it.
    fn drop_file(&self, id: &str) {
        if let Some(p) = lock_tracked(&self.packs).get_mut(id) {
            p.zip = None;
        }
    }

    /// One unexpired pack's listing metadata.
    fn info(&self, tenant_id: &str, id: &str, now_secs: i64) -> Option<StoredPackInfo> {
        lock_tracked(&self.packs)
            .get(id)
            .filter(|p| p.info.tenant_id == tenant_id && p.info.expires_at_secs > now_secs)
            .map(|p| p.info.clone())
    }

    /// Unexpired packs of `tenant_id`, newest first.
    #[must_use]
    pub fn list(&self, tenant_id: &str, now_secs: i64) -> Vec<StoredPackInfo> {
        let mut out: Vec<StoredPackInfo> = lock_tracked(&self.packs)
            .values()
            .filter(|p| p.info.tenant_id == tenant_id && p.info.expires_at_secs > now_secs)
            .map(|p| p.info.clone())
            .collect();
        out.sort_by(|a, b| {
            b.created_at_secs
                .cmp(&a.created_at_secs)
                .then_with(|| b.id.cmp(&a.id))
        });
        out
    }

    /// One unexpired pack with its bytes, while there is no database. See
    /// `load_pack`.
    #[must_use]
    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
        now_secs: i64,
    ) -> Option<(StoredPackInfo, Arc<Vec<u8>>)> {
        lock_tracked(&self.packs)
            .get(id)
            .filter(|p| p.info.tenant_id == tenant_id && p.info.expires_at_secs > now_secs)
            .and_then(|p| Some((p.info.clone(), Arc::clone(p.zip.as_ref()?))))
    }

    /// Checks whether adding an attestation with `incoming_bytes` of document
    /// data fits within the tenant's per-tenant count and byte limits.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceQuotaError`] when the tenant has reached
    /// [`MAX_ATTESTATIONS_PER_TENANT`] or would exceed
    /// [`MAX_TENANT_ATTESTATION_BYTES`].
    pub fn check_attestation_quota(
        &self,
        tenant_id: &str,
        incoming_bytes: usize,
    ) -> Result<(), EvidenceQuotaError> {
        let guard = lock_tracked(&self.attestations);
        let mut count = 0usize;
        let mut total_bytes = 0usize;
        for existing in guard.values().filter(|a| a.tenant_id == tenant_id) {
            count = count.saturating_add(1);
            for doc in &existing.documents {
                total_bytes = total_bytes.saturating_add(doc.content.len());
            }
        }
        if count >= MAX_ATTESTATIONS_PER_TENANT {
            return Err(EvidenceQuotaError::TooManyAttestations {
                max: MAX_ATTESTATIONS_PER_TENANT,
            });
        }
        if total_bytes.saturating_add(incoming_bytes) > MAX_TENANT_ATTESTATION_BYTES {
            return Err(EvidenceQuotaError::AttestationBytesExceeded {
                max_bytes: MAX_TENANT_ATTESTATION_BYTES,
            });
        }
        Ok(())
    }

    /// Records a manual attestation, enforcing [`MAX_ATTESTATIONS_PER_TENANT`]
    /// and [`MAX_TENANT_ATTESTATION_BYTES`] atomically.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceQuotaError`] when adding `attestation` would exceed
    /// either per-tenant quota.
    pub fn try_add_attestation(&self, attestation: Attestation) -> Result<(), EvidenceQuotaError> {
        let mut guard = lock_tracked(&self.attestations);
        let mut count = 0usize;
        let mut total_bytes = 0usize;
        for existing in guard
            .values()
            .filter(|a| a.tenant_id == attestation.tenant_id)
        {
            count = count.saturating_add(1);
            for doc in &existing.documents {
                total_bytes = total_bytes.saturating_add(doc.content.len());
            }
        }
        if count >= MAX_ATTESTATIONS_PER_TENANT {
            return Err(EvidenceQuotaError::TooManyAttestations {
                max: MAX_ATTESTATIONS_PER_TENANT,
            });
        }
        let incoming_bytes: usize = attestation
            .documents
            .iter()
            .fold(0usize, |acc, d| acc.saturating_add(d.content.len()));
        if total_bytes.saturating_add(incoming_bytes) > MAX_TENANT_ATTESTATION_BYTES {
            return Err(EvidenceQuotaError::AttestationBytesExceeded {
                max_bytes: MAX_TENANT_ATTESTATION_BYTES,
            });
        }
        guard.insert(attestation.id.clone(), attestation);
        Ok(())
    }

    /// Records a manual attestation if within per-tenant count and byte limits.
    pub fn add_attestation(&self, attestation: Attestation) {
        let _ = self.try_add_attestation(attestation);
    }

    /// Every attestation of `tenant_id`, by ID.
    #[must_use]
    pub fn attestations(&self, tenant_id: &str) -> Vec<Attestation> {
        lock_tracked(&self.attestations)
            .values()
            .filter(|a| a.tenant_id == tenant_id)
            .cloned()
            .collect()
    }
}

/// The kind of a pack's file in `palisade.mgmt_blob`.
const PACK_FILE: &str = "evidence_pack";

/// Stores a built pack and finishes the job that built it, together.
pub(crate) async fn save_pack(
    state: &MgmtState,
    id: String,
    tenant_id: &str,
    built: &BuiltPack,
    params: &PackParameters,
    created_by: &str,
    job_id: &str,
) -> Result<(), DbError> {
    state
        .change(async {
            let now = state.now_secs();
            let info = state
                .evidence
                .insert(id.clone(), tenant_id, built, params, created_by, now);
            if let Some(vault) = state.vault() {
                let (zip, until) = (&built.pack.zip, info.expires_at_secs);
                put_blob(state, vault, tenant_id, PACK_FILE, &id, zip, until).await?;
                state.evidence.drop_file(&id);
            }
            let result = serde_json::to_value(&info).unwrap_or(Value::Null);
            state.jobs.complete(job_id, result, now);
            Ok(())
        })
        .await
}

/// One unexpired pack with its bytes.
pub(crate) async fn load_pack(
    state: &MgmtState,
    tenant_id: &str,
    id: &str,
) -> Result<Option<(StoredPackInfo, Vec<u8>)>, DbError> {
    let now = state.now_secs();
    let Some(vault) = state.vault() else {
        let pack = state.evidence.get(tenant_id, id, now);
        return Ok(pack.map(|(info, zip)| (info, Arc::unwrap_or_clone(zip))));
    };
    let Some(info) = state.evidence.info(tenant_id, id, now) else {
        return Ok(None);
    };
    let zip = get_blob(state, vault, tenant_id, PACK_FILE, id).await?;
    Ok(zip.map(|zip| (info, zip)))
}

#[cfg(test)]
mod tests;
