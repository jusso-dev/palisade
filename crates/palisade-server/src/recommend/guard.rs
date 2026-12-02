//! Recommendation guardrails (#75): the checks a rule must pass before it
//! can be applied, whatever produced it.
//!
//! [`check_rule`] looks at one policy-model [`Rule`] on its own, so it runs
//! the same for a recommendation, a learned rule, a rule an administrator
//! writes and an imported one. [`check`] adds what only a recommendation
//! has: its evidence, what else its rules would allow, the policy in force
//! and, when recorded events are available, a lookback replay
//! ([`simulate`]) of the change.
//!
//! Every [`GuardrailResult`] has a stable [`GuardId`], a [`Severity`] and a
//! message. A `Block` result means the rule cannot be applied at all; a
//! `Hold` result means it needs a second approver in review; a
//! `Warn` result is shown and changes nothing. A tenant may change a
//! guardrail's severity ([`Settings::set_severity`]), never below its
//! floor ([`GuardId::floor`]): the guardrails that keep a rule from being
//! broader than its evidence cannot be lowered at all.
//!
//! # Fail closed
//!
//! A fact the server does not have counts against the rule: a path whose
//! ACL was not proven is user-writable, a sighting off a known fixed disk
//! is removable, and a change that could not be replayed is held. A
//! replayed event that the change would newly allow is outside the
//! recommendation's own scope unless it names one of the recommendation's
//! own files by hash.
//!
//! `G003` blocks shells, script interpreters and generic launchers as parent
//! or grandparent trust criteria, custom tenant guardrails evaluate
//! organisation-defined E02 match trees and catalogue categories, and
//! [`Settings::require_dual_approval_for`] configures two-person review per
//! guardrail ID. External advisory reputation providers arrive with E16
//! (`G006` checks the masquerade score today).

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::path::{PathKind, normalize};
use palisade_fileid::authenticode::SignerIssue;
use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::analysis::identity::{Guaranteed, weakest_identity};
use palisade_policy::decision::{Outcome, ReasonCode, TraceId};
use palisade_policy::evaluate::{self, Evaluator};
use palisade_policy::facts::PathVariables;
use palisade_policy::model::{Criterion, Field, Match, ObjectType, Operator, PolicyDocument, Rule};
use palisade_policy::trace::simulate::{Candidate, EventResult, FactsSnapshot, Simulator};
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, Sha256Hex, Uuid7};
use serde::{Deserialize, Serialize};

use super::{Proposal, Recommendation, draft};
use crate::apps::{Evidence, FileKind};

/// How serious a guardrail result is, mildest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Shown; changes nothing.
    Warn,
    /// Held for review: applying it needs a second approver.
    Hold,
    /// Never applied.
    Block,
}

/// A guardrail's stable ID. The `snake_case` name is part of the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardId {
    /// `G001`: a path rule on a path users can write, or whose ACL is not
    /// proven on every device.
    UserWritablePath,
    /// `G002`: a path rule with a wildcard or prefix near the root, a drive
    /// or share root, or a path seen off a fixed disk.
    BroadPath,
    /// `G003`: parent or grandparent trust naming a shell, script interpreter,
    /// browser or generic launcher.
    ShellOrInterpreterParent,
    /// `G004`: a rule whose only identity is a name or version-resource
    /// text.
    NameOnly,
    /// `G005`: a publisher rule without a product.
    BarePublisher,
    /// `G005b`: a publisher rule without a product for a restricted
    /// publisher.
    RestrictedPublisher,
    /// `G006`: a covered file looks like a masquerade.
    ReputationRisk,
    /// `G007`: the rule would allow something the policy in force denies.
    BlocklistConflict,
    /// `G008`: the rule would allow many other files, or files of another
    /// product.
    OverMatch,
    /// `G009`: a hash rule on SHA-1 or MD5 only.
    WeakHash,
    /// `G010`: the rule trusts a revoked or expired signer.
    RevokedOrExpiredSigner,
    /// `G011`: a path rule that applies to drivers.
    KernelPath,
    /// `G012`: a fleet-wide destination for evidence from few devices.
    ExcessiveScope,
    /// `G013`: too little evidence.
    LowEvidence,
    /// `G014`: files in build output folders.
    DeveloperArtifacts,
    /// `G015`: replaying recorded events, the change would allow more than
    /// the recommendation's own files.
    SimulationRelaxes,
    /// `G016`: the change could not be replayed against recorded events.
    SimulationUnavailable,
    /// `G017`: the catalogue (#78) rates the application risky: a
    /// priority-review category, end of life, files below the supported
    /// version, or a combined rating at or over the threshold.
    CatalogueRisk,
    /// `G018`: the catalogue lists the application as a known malicious
    /// tool.
    KnownMalicious,
    /// `G019`: at least one file of the recommendation has imported or
    /// offline evidence only, with no agent evidence (#475).
    ImportedOnlyEvidence,
    /// `G900`: an organisation-defined custom guardrail expressed in the E02
    /// condition language or by catalogue category (#75).
    Custom,
    /// `G020`: proposal came from an imported or partial baseline capture
    /// (#77, #481).
    UnverifiedBaseline,
}

impl GuardId {
    /// Every guardrail.
    pub const ALL: [Self; 22] = [
        Self::UserWritablePath,
        Self::BroadPath,
        Self::ShellOrInterpreterParent,
        Self::NameOnly,
        Self::BarePublisher,
        Self::RestrictedPublisher,
        Self::ReputationRisk,
        Self::BlocklistConflict,
        Self::OverMatch,
        Self::WeakHash,
        Self::RevokedOrExpiredSigner,
        Self::KernelPath,
        Self::ExcessiveScope,
        Self::LowEvidence,
        Self::DeveloperArtifacts,
        Self::SimulationRelaxes,
        Self::SimulationUnavailable,
        Self::CatalogueRisk,
        Self::KnownMalicious,
        Self::ImportedOnlyEvidence,
        Self::Custom,
        Self::UnverifiedBaseline,
    ];

    /// The issue's short code, such as `G001`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UserWritablePath => "G001",
            Self::BroadPath => "G002",
            Self::ShellOrInterpreterParent => "G003",
            Self::NameOnly => "G004",
            Self::BarePublisher => "G005",
            Self::RestrictedPublisher => "G005b",
            Self::ReputationRisk => "G006",
            Self::BlocklistConflict => "G007",
            Self::OverMatch => "G008",
            Self::WeakHash => "G009",
            Self::RevokedOrExpiredSigner => "G010",
            Self::KernelPath => "G011",
            Self::ExcessiveScope => "G012",
            Self::LowEvidence => "G013",
            Self::DeveloperArtifacts => "G014",
            Self::SimulationRelaxes => "G015",
            Self::SimulationUnavailable => "G016",
            Self::CatalogueRisk => "G017",
            Self::KnownMalicious => "G018",
            Self::ImportedOnlyEvidence => "G019",
            Self::Custom => "G900",
            Self::UnverifiedBaseline => "G020",
        }
    }

    /// The default severity.
    #[must_use]
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::UserWritablePath
            | Self::BroadPath
            | Self::ShellOrInterpreterParent
            | Self::NameOnly
            | Self::RestrictedPublisher
            | Self::BlocklistConflict
            | Self::WeakHash
            | Self::KernelPath
            | Self::SimulationRelaxes
            | Self::KnownMalicious => Severity::Block,
            Self::BarePublisher
            | Self::ReputationRisk
            | Self::OverMatch
            | Self::RevokedOrExpiredSigner
            | Self::LowEvidence
            | Self::SimulationUnavailable
            | Self::CatalogueRisk
            | Self::ImportedOnlyEvidence
            | Self::UnverifiedBaseline
            | Self::Custom => Severity::Hold,
            Self::ExcessiveScope | Self::DeveloperArtifacts => Severity::Warn,
        }
    }

    /// The lowest severity a tenant may set. The guardrails that keep a
    /// rule within its evidence, keep blocklists authoritative or keep weak
    /// identities out cannot be lowered at all; the review guardrails
    /// cannot be lowered below `Hold`, except over-match, low evidence and
    /// custom guardrails, which a tenant with good reason may make warnings.
    #[must_use]
    pub const fn floor(self) -> Severity {
        match self {
            Self::BroadPath => Severity::Hold,
            Self::OverMatch | Self::LowEvidence | Self::Custom => Severity::Warn,
            other => other.default_severity(),
        }
    }

    /// Why the guardrail exists, for the console and the docs.
    #[must_use]
    pub const fn rationale(self) -> &'static str {
        match self {
            Self::UserWritablePath => {
                "anyone who can write the folder can run anything there (ISM-1392, ISM-1746)"
            }
            Self::BroadPath => {
                "a wildcard near the root or a share root allows far more than the evidence"
            }
            Self::ShellOrInterpreterParent => {
                "shells, script interpreters and generic launchers can run arbitrary payloads"
            }
            Self::NameOnly => {
                "a file name or version-resource text is set by whoever builds the file (ISM-0955)"
            }
            Self::BarePublisher => "a publisher alone allows every product it signs (ISM-1471)",
            Self::RestrictedPublisher => {
                "this publisher signs system tools that can run arbitrary code"
            }
            Self::ReputationRisk => "a covered file looks like it imitates another",
            Self::BlocklistConflict => {
                "blocklists win anyway; an allow that overlaps one only confuses (ISM-1544)"
            }
            Self::OverMatch => "the rule would allow files nobody asked for",
            Self::WeakHash => "SHA-1 and MD5 collisions can be made (ISM-0955)",
            Self::RevokedOrExpiredSigner => {
                "a covered signer or a listed publisher requires review"
            }
            Self::KernelPath => "drivers are allowed by signer and hash only (ISM-1746)",
            Self::ExcessiveScope => "evidence from a few devices applied to the whole fleet",
            Self::LowEvidence => "seen on too few devices or days to be sure",
            Self::DeveloperArtifacts => {
                "build output changes on every build; developer handling suits it better"
            }
            Self::SimulationRelaxes => {
                "replayed events show the change allowing more than the recommendation's own files"
            }
            Self::SimulationUnavailable => {
                "no recorded events could show what the change would allow"
            }
            Self::CatalogueRisk => "the catalogue rates this application for review first",
            Self::KnownMalicious => "the catalogue lists this application as a malicious tool",
            Self::ImportedOnlyEvidence => {
                "imported or offline evidence alone cannot authorise a rule automatically"
            }
            Self::Custom => "matched an organisation-defined guardrail",
            Self::UnverifiedBaseline => {
                "proposals from an imported or partial baseline require manual review"
            }
        }
    }
}

/// One guardrail's finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailResult {
    /// The guardrail.
    pub id: GuardId,
    /// Its severity, after the tenant's settings.
    pub severity: Severity,
    /// For reading.
    pub message: String,
    /// For [`GuardId::Custom`], the tenant-defined guardrail identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_id: Option<String>,
}

/// The most severe result, if any.
#[must_use]
pub fn worst(results: &[GuardrailResult]) -> Option<Severity> {
    results.iter().map(|r| r.severity).max()
}

/// A setting that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsError {
    /// The severity is below the guardrail's floor.
    BelowFloor {
        /// The guardrail.
        id: GuardId,
        /// Its floor.
        floor: Severity,
    },
    /// The blocked parent/interpreter list (`G003`) cannot be emptied.
    EmptyBlockedParents,
    /// A custom tenant guardrail is malformed or failed E02 compilation.
    InvalidCustomGuardrail {
        /// Custom guardrail identifier.
        id: String,
        /// What is wrong with it.
        detail: String,
    },
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BelowFloor { id, floor } => write!(
                f,
                "guardrail {} ({id:?}) cannot be set below {floor:?}",
                id.code()
            ),
            Self::EmptyBlockedParents => {
                f.write_str("guardrail G003 blocked_parents list cannot be empty")
            }
            Self::InvalidCustomGuardrail { id, detail } => {
                write!(f, "custom guardrail `{id}` is invalid: {detail}")
            }
        }
    }
}

impl std::error::Error for SettingsError {}

/// Default shells, script interpreters and generic launchers that `G003`
/// refuses as parent or grandparent trust criteria (lower case).
pub const DEFAULT_BLOCKED_PARENTS: &[&str] = &[
    "explorer.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "iexplore.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "wsmprovhost.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "python.exe",
    "python3.exe",
    "pythonw.exe",
    "node.exe",
    "ruby.exe",
    "perl.exe",
    "bash.exe",
    "sh.exe",
    "wsl.exe",
    "java.exe",
    "javaw.exe",
    "msiexec.exe",
    "wmic.exe",
    "schtasks.exe",
    "svchost.exe",
    "winrm.exe",
    "ssh.exe",
    "mstsc.exe",
    "hh.exe",
    "forfiles.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

/// Whether `path_or_name` names (or wildcard-matches) a blocked shell,
/// script interpreter or generic launcher (`G003`).
#[must_use]
pub fn is_blocked_parent(path_or_name: &str, blocked: &BTreeSet<String>) -> bool {
    let trimmed = path_or_name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let last = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let name = palisade_policy::ops::fold(last, false);
    if matches!(name.as_str(), "*" | "*.*" | "*.EXE" | "**") {
        return true;
    }
    let stripped = name.trim_matches(['*', '?']);
    if stripped.is_empty() {
        return true;
    }
    let candidate_stem = stripped.strip_suffix(".EXE").unwrap_or(stripped);
    let wildcard = if name.contains(['*', '?']) {
        let Ok(pattern) = palisade_policy::scope::text::Wildcard::new(&name, false) else {
            return true;
        };
        Some(pattern)
    } else {
        None
    };
    blocked.iter().any(|entry| {
        let entry_name = palisade_policy::ops::fold(entry.trim(), false);
        let entry_stem = entry_name.strip_suffix(".EXE").unwrap_or(&entry_name);
        stripped == entry_name
            || candidate_stem == entry_stem
            || wildcard
                .as_ref()
                .is_some_and(|w| w.matches(entry_stem) || w.matches(&format!("{entry_stem}.exe")))
    })
}

/// An organisation-defined custom guardrail expressed using the policy E02
/// condition language and/or catalogue categories (#75).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomGuardrail {
    /// Stable tenant-chosen identifier, e.g. `no-remote-access`.
    pub id: String,
    /// Optional human-readable description shown in review findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Severity when the guardrail triggers.
    pub severity: Severity,
    /// Optional E02 condition tree evaluated against covered files and context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Match>,
    /// Optional catalogue categories that trigger this guardrail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<crate::catalogue::Category>,
}

/// Folders users can write on a standard Windows install, below the
/// system root or a profile. Lower case, without the drive. `G001` refuses
/// a path rule at or under any of them. The OS's machine-keys folder under
/// `System32` is also writable; its path names the OS publisher, which the
/// banned-terms check keeps out of the repository, so the writable-path
/// scanner (#54) reports it through [`Settings::writable_dirs`] instead.
pub const KNOWN_WRITABLE: &[&str] = &[
    r"\users",
    r"\programdata",
    r"\windows\temp",
    r"\windows\tasks",
    r"\windows\tracing",
    r"\windows\registration\crmlog",
    r"\windows\system32\tasks",
    r"\windows\system32\spool\drivers\color",
    r"\windows\system32\spool\printers",
    r"\windows\system32\spool\servers",
    r"\windows\system32\com\dmp",
    r"\windows\system32\fxstmp",
    r"\windows\syswow64\tasks",
    r"\windows\syswow64\com\dmp",
    r"\windows\syswow64\fxstmp",
    r"\$recycle.bin",
    r"\temp",
    r"\tmp",
];

/// Folder names that hold build output (`G014`), lower case.
const BUILD_FOLDERS: &[&str] = &["bin", "obj", "target", "node_modules", "build", "out"];

/// A tenant's guardrail settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Severities changed from the default. Set through
    /// [`Settings::set_severity`] or checked with [`Settings::check`].
    #[serde(deserialize_with = "read_severities")]
    pub severities: BTreeMap<GuardId, Severity>,
    /// Publishers a bare publisher rule may name without a hold (`G005`).
    pub broad_trust_publishers: BTreeSet<String>,
    /// Publishers a bare publisher rule may never name (`G005b`): the OS
    /// publisher and platform publishers whose signatures cover
    /// living-off-the-land binaries. Empty until the tenant or a catalogue
    /// (#78) fills it.
    pub restricted_publishers: BTreeSet<String>,
    /// Tenant-configured publisher names requiring review (`G010`).
    pub revoked_publishers: BTreeSet<String>,
    /// Folders the writable-path scanner (#54) found writable on some
    /// device in scope (`G001`).
    pub writable_dirs: Vec<String>,
    /// Share roots an administrator vouches for (`G002`), such as
    /// `\\files\apps`.
    pub trusted_shares: Vec<String>,
    /// More other repository files than this is over-match (`G008`).
    pub over_match_limit: usize,
    /// Fewer devices than this is low evidence (`G013`).
    pub min_devices: usize,
    /// Fewer days between first and last sighting is low evidence (`G013`).
    pub min_days_observed: i64,
    /// A global destination whose evidence covers less than this share of
    /// its devices, in percent, is excessive (`G012`).
    pub excessive_scope_percent: u8,
    /// A catalogue combined rating at or over this is held (`G017`).
    pub catalogue_risk_threshold: u8,
    /// Shells, script interpreters and generic launchers refused as parent or
    /// grandparent trust criteria (`G003`). Ships with [`DEFAULT_BLOCKED_PARENTS`]
    /// and cannot be emptied.
    #[serde(
        default = "default_blocked_parents",
        deserialize_with = "read_blocked_parents"
    )]
    pub blocked_parents: BTreeSet<String>,
    /// Guardrail IDs whose findings require two distinct approvers in review (#75).
    /// Defaults to every guardrail whose default severity is [`Severity::Hold`].
    #[serde(default = "default_dual_approval")]
    pub require_dual_approval_for: BTreeSet<GuardId>,
    /// Organisation-defined guardrails expressed in the policy E02 condition
    /// language or by catalogue category (#75).
    #[serde(default, deserialize_with = "read_custom_guardrails")]
    pub custom_guardrails: Vec<CustomGuardrail>,
}

fn default_blocked_parents() -> BTreeSet<String> {
    DEFAULT_BLOCKED_PARENTS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_dual_approval() -> BTreeSet<GuardId> {
    GuardId::ALL
        .into_iter()
        .filter(|id| id.default_severity() == Severity::Hold)
        .collect()
}

fn read_blocked_parents<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<BTreeSet<String>, D::Error> {
    let values = BTreeSet::<String>::deserialize(input)?;
    check_blocked_parents(&values).map_err(serde::de::Error::custom)?;
    Ok(values)
}

fn read_custom_guardrails<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Vec<CustomGuardrail>, D::Error> {
    let values = Vec::<CustomGuardrail>::deserialize(input)?;
    check_custom_guardrails(&values).map_err(serde::de::Error::custom)?;
    Ok(values)
}

fn check_blocked_parents(values: &BTreeSet<String>) -> Result<(), SettingsError> {
    if values.iter().all(|v| v.trim().is_empty()) {
        return Err(SettingsError::EmptyBlockedParents);
    }
    Ok(())
}

fn check_custom_guardrails(values: &[CustomGuardrail]) -> Result<(), SettingsError> {
    let mut seen = BTreeSet::new();
    for cg in values {
        let id = cg.id.trim();
        if id.is_empty() || id.chars().any(char::is_control) {
            return Err(SettingsError::InvalidCustomGuardrail {
                id: cg.id.clone(),
                detail: "id must be non-empty without control characters".to_owned(),
            });
        }
        if !seen.insert(id.to_owned()) {
            return Err(SettingsError::InvalidCustomGuardrail {
                id: cg.id.clone(),
                detail: "duplicate custom guardrail id".to_owned(),
            });
        }
        if cg.condition.is_none() && cg.categories.is_empty() {
            return Err(SettingsError::InvalidCustomGuardrail {
                id: cg.id.clone(),
                detail: "must specify a condition tree, categories, or both".to_owned(),
            });
        }
        if let Some(tree) = &cg.condition
            && let Err(errs) = palisade_policy::condition::CompiledMatch::compile(tree)
        {
            let detail = errs
                .into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(SettingsError::InvalidCustomGuardrail {
                id: cg.id.clone(),
                detail,
            });
        }
    }
    Ok(())
}

fn read_severities<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<GuardId, Severity>, D::Error> {
    let values = BTreeMap::deserialize(input)?;
    check_floors(&values).map_err(serde::de::Error::custom)?;
    Ok(values)
}

fn check_floors(values: &BTreeMap<GuardId, Severity>) -> Result<(), SettingsError> {
    for (&id, &severity) in values {
        if severity < id.floor() {
            return Err(SettingsError::BelowFloor {
                id,
                floor: id.floor(),
            });
        }
    }
    Ok(())
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            severities: BTreeMap::new(),
            broad_trust_publishers: BTreeSet::new(),
            restricted_publishers: BTreeSet::new(),
            revoked_publishers: BTreeSet::new(),
            writable_dirs: Vec::new(),
            trusted_shares: Vec::new(),
            over_match_limit: 50,
            min_devices: 2,
            min_days_observed: 2,
            excessive_scope_percent: 10,
            catalogue_risk_threshold: 8,
            blocked_parents: default_blocked_parents(),
            require_dual_approval_for: default_dual_approval(),
            custom_guardrails: Vec::new(),
        }
    }
}

impl Settings {
    /// The severity of `id` under these settings: the tenant's, never below
    /// the floor.
    #[must_use]
    pub fn severity(&self, id: GuardId) -> Severity {
        self.severities
            .get(&id)
            .copied()
            .unwrap_or(id.default_severity())
            .max(id.floor())
    }

    /// Sets the severity of `id`.
    ///
    /// # Errors
    ///
    /// [`SettingsError::BelowFloor`] if `severity` is below the floor;
    /// nothing changes then.
    pub fn set_severity(&mut self, id: GuardId, severity: Severity) -> Result<(), SettingsError> {
        if severity < id.floor() {
            return Err(SettingsError::BelowFloor {
                id,
                floor: id.floor(),
            });
        }
        self.severities.insert(id, severity);
        Ok(())
    }

    /// Whether a finding from `id` requires two distinct approvers in review.
    #[must_use]
    pub fn requires_dual_approval(&self, id: GuardId) -> bool {
        self.require_dual_approval_for.contains(&id)
    }

    /// Checks settings read from storage or an API call.
    ///
    /// # Errors
    ///
    /// The first [`SettingsError`].
    pub fn check(&self) -> Result<(), SettingsError> {
        check_floors(&self.severities)?;
        check_blocked_parents(&self.blocked_parents)?;
        check_custom_guardrails(&self.custom_guardrails)
    }

    pub(crate) fn result(&self, id: GuardId, message: String) -> GuardrailResult {
        GuardrailResult {
            id,
            severity: self.severity(id),
            message,
            custom_id: None,
        }
    }

    pub(crate) fn custom_result(&self, cg: &CustomGuardrail, message: String) -> GuardrailResult {
        GuardrailResult {
            id: GuardId::Custom,
            severity: cg.severity.max(GuardId::Custom.floor()),
            message,
            custom_id: Some(cg.id.clone()),
        }
    }
}

/// Where an accepted rule would go.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    /// The group, if one.
    pub group: Option<Uuid7>,
    /// Selected inline allowlist in the group's published policy; absent uses the recommended set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowlist: Option<palisade_policy::model::RuleSetId>,
    /// The group is the tenant's global or root group.
    pub global: bool,
    /// Devices in the destination.
    pub devices: usize,
}

/// Every positive criterion of a tree outside a `not`.
fn criteria(tree: &Match) -> Vec<&palisade_policy::model::Criterion> {
    let mut out = Vec::new();
    let mut stack = vec![tree];
    while let Some(m) = stack.pop() {
        match m {
            Match::Criterion(c) if c.operator.is_positive() => out.push(c),
            Match::All(v) | Match::Any(v) => stack.extend(v.iter()),
            _ => {}
        }
    }
    out
}

/// The literal part of a path value, normalised and lower case: its kind,
/// the whole literal path and the part below the root (starting with
/// `\\`), and how many components below the root it has. `None` for a
/// value that is not a drive or UNC path.
fn literal_prefix(value: &str, operator: Operator) -> Option<(PathKind, String, String, usize)> {
    let literal = match operator {
        Operator::Wildcard => value.split(['*', '?']).next().unwrap_or_default(),
        Operator::Regex => "",
        _ => value,
    };
    let n = normalize(literal);
    if !matches!(n.kind(), PathKind::Drive | PathKind::Unc) {
        return None;
    }
    let full = n.as_str().to_lowercase();
    let below = full
        .get(n.root().len()..)
        .unwrap_or_default()
        .trim_start_matches('\\');
    let depth = below.split('\\').filter(|c| !c.is_empty()).count();
    let rest = format!("\\{below}");
    Some((n.kind(), full, rest, depth))
}

fn under(path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches('\\');
    path == dir || path.starts_with(&format!(r"{dir}\"))
}

/// Ancestor tests that contribute positive trust, including negated exclusions.
pub(super) fn ancestor_trust(tree: &Match) -> impl Iterator<Item = &Criterion> {
    positive_trust(tree).filter(|c| c.field.is_parent_context() || c.field.is_grandparent_context())
}

pub(super) fn positive_trust(tree: &Match) -> impl Iterator<Item = &Criterion> {
    let mut pending = vec![(tree, false)];
    std::iter::from_fn(move || {
        while let Some((node, negated)) = pending.pop() {
            match node {
                Match::Criterion(c) if c.operator.is_positive() != negated => {
                    return Some(c);
                }
                Match::Not(child) => pending.push((child, !negated)),
                Match::All(nodes) | Match::Any(nodes) => {
                    pending.extend(nodes.iter().map(|child| (child, negated)));
                }
                _ => {}
            }
        }
        None
    })
}

/// Rule-local G003 findings, also checked when approving a stored proposal.
pub(super) fn check_ancestor_rule(rule: &Rule, settings: &Settings) -> Vec<GuardrailResult> {
    let mut out = Vec::new();
    if !rule.action.kind().needs_identity() {
        return out;
    }
    for c in ancestor_trust(&rule.match_) {
        if matches!(
            c.field,
            Field::ParentPath
                | Field::ParentFileName
                | Field::GrandparentPath
                | Field::GrandparentFileName
        ) {
            for v in &c.values {
                let who = if c.field.is_grandparent_context() {
                    "grandparent"
                } else {
                    "parent"
                };
                let path = matches!(c.field, Field::ParentPath | Field::GrandparentPath);
                let image = v.rsplit(['\\', '/']).next().unwrap_or(v);
                // Ancestor paths are E02 text fields. A wildcard in the last
                // component can consume directory separators as well as a filename.
                let bounded = match c.operator.positive() {
                    Operator::Equals => true,
                    Operator::Wildcard => !path || !image.contains(['*', '?']),
                    _ => false,
                };
                if !bounded {
                    out.push(settings.result(
                        GuardId::ShellOrInterpreterParent,
                        format!("{who} trust `{v}` does not bound the executable name for the blocked-parent check"),
                    ));
                } else if is_blocked_parent(v, &settings.blocked_parents) {
                    out.push(settings.result(
                        GuardId::ShellOrInterpreterParent,
                        format!("{who} trust `{v}` names a shell, interpreter or generic launcher"),
                    ));
                }
            }
        } else if matches!(
            c.field,
            Field::ParentHashSha256 | Field::GrandparentHashSha256
        ) && (c.operator.positive() != Operator::Equals
            || c.values
                .iter()
                .any(|v| v.to_ascii_lowercase().parse::<Sha256Hex>().is_err()))
        {
            out.push(settings.result(
                GuardId::ShellOrInterpreterParent,
                "parent or grandparent hash trust requires an exact SHA-256".to_owned(),
            ));
        }
    }
    out
}

/// Checks one rule on its own: the guardrails that need nothing but the
/// rule and the tenant's settings. Runs for every rule origin.
#[must_use]
pub fn check_rule(rule: &Rule, settings: &Settings) -> Vec<GuardrailResult> {
    let mut out = Vec::new();
    if !rule.action.kind().needs_identity() {
        return out;
    }
    let tree = &rule.match_;
    let weakest = weakest_identity(tree);
    let cs = criteria(tree);
    match weakest {
        Guaranteed::None | Guaranteed::Weak => out.push(settings.result(
            GuardId::NameOnly,
            "the rule identifies files only by name or version-resource text".to_owned(),
        )),
        Guaranteed::WeakHash => out.push(settings.result(
            GuardId::WeakHash,
            "the rule identifies files only by SHA-1 or MD5".to_owned(),
        )),
        _ => {}
    }
    let paths: Vec<_> = cs
        .iter()
        .filter(|c| matches!(c.field, Field::PathFull | Field::PathDirectory))
        .collect();
    let applies_to_drivers =
        rule.object_types.is_empty() || rule.object_types.contains(&ObjectType::Driver);
    if weakest == Guaranteed::Path && applies_to_drivers {
        out.push(settings.result(
            GuardId::KernelPath,
            "a path rule that applies to drivers".to_owned(),
        ));
    }
    if weakest == Guaranteed::Path {
        for c in &paths {
            for v in &c.values {
                path_value(c.field, c.operator, v, settings, &mut out);
            }
        }
    }
    if weakest == Guaranteed::Publisher {
        let has_product = requires_product(tree, rule.object_types == [ObjectType::Installer]);
        let publishers: Vec<&String> = cs
            .iter()
            .filter(|c| c.field == Field::SignerPublisher)
            .flat_map(|c| c.values.iter())
            .collect();
        if !has_product && !publishers.is_empty() {
            let restricted = publishers.iter().any(|p| {
                settings
                    .restricted_publishers
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(p))
            });
            let broad_ok = publishers.iter().all(|p| {
                settings
                    .broad_trust_publishers
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(p))
            });
            if restricted {
                out.push(settings.result(
                    GuardId::RestrictedPublisher,
                    "a publisher rule without a product for a restricted publisher".to_owned(),
                ));
            } else if !broad_ok {
                out.push(settings.result(
                    GuardId::BarePublisher,
                    "a publisher rule without a product".to_owned(),
                ));
            }
        }
    }
    out.extend(check_ancestor_rule(rule, settings));
    let revoked = cs
        .iter()
        .filter(|c| c.field == Field::SignerPublisher)
        .flat_map(|c| c.values.iter())
        .any(|p| {
            settings
                .revoked_publishers
                .iter()
                .any(|r| r.eq_ignore_ascii_case(p))
        });
    if revoked {
        out.push(settings.result(
            GuardId::RevokedOrExpiredSigner,
            "the rule names a publisher on the configured revoked/expired list".to_owned(),
        ));
    }
    dedup(out)
}

/// Every alternative must constrain the publisher to a product or package family.
/// An exact MSI ProductCode scopes installer-only rules.
fn requires_product(tree: &Match, installer_only: bool) -> bool {
    match tree {
        Match::Criterion(c) => {
            (matches!(c.field, Field::MetaProductName | Field::PackageFamilyName)
                || (installer_only && c.field == Field::MsiProductCode))
                && c.operator == Operator::Equals
                && !c.values.is_empty()
        }
        Match::All(children) => children.iter().any(|m| requires_product(m, installer_only)),
        Match::Any(children) => {
            !children.is_empty() && children.iter().all(|m| requires_product(m, installer_only))
        }
        Match::Not(_) | Match::Ref(_) => false,
    }
}

fn path_value(
    field: Field,
    operator: Operator,
    value: &str,
    settings: &Settings,
    out: &mut Vec<GuardrailResult>,
) {
    let Some((kind, full, rest, depth)) = literal_prefix(value, operator) else {
        out.push(settings.result(
            GuardId::BroadPath,
            format!("the path {value} is not a full drive or share path"),
        ));
        return;
    };
    let exact_file = field == Field::PathFull && operator == Operator::Equals;
    if depth == 0 || (!exact_file && depth <= 2) {
        out.push(settings.result(
            GuardId::BroadPath,
            format!("the path {value} matches near the root"),
        ));
    }
    if kind == PathKind::Unc {
        let trusted = settings
            .trusted_shares
            .iter()
            .any(|s| under(&full, &s.to_lowercase()));
        if !trusted {
            out.push(settings.result(
                GuardId::BroadPath,
                format!("the path {value} is on a share no administrator vouched for"),
            ));
        }
    }
    let writable = KNOWN_WRITABLE.iter().any(|w| under(&rest, w))
        || settings.writable_dirs.iter().any(|d| {
            let d = normalize(d).as_str().to_lowercase();
            under(&full, &d) || (!exact_file && under(&d, &full))
        });
    if writable {
        out.push(settings.result(
            GuardId::UserWritablePath,
            format!("users can write at or under {value}"),
        ));
    }
}

pub(super) fn dedup(mut v: Vec<GuardrailResult>) -> Vec<GuardrailResult> {
    v.sort_by(|a, b| (a.id, &a.custom_id, &a.message).cmp(&(b.id, &b.custom_id, &b.message)));
    v.dedup();
    v
}

/// What a recommendation's check reads besides the recommendation.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    /// The evidence the recommendation came from.
    pub evidence: &'a Evidence,
    /// The policy in force, if any.
    pub current: Option<&'a Evaluator<'a>>,
    /// Where the rules would go.
    pub destination: &'a Destination,
    /// The replay of the change, if one ran.
    pub simulation: Option<&'a Simulation>,
    /// The catalogue's assessment of the recommendation's application, if
    /// it matched an entry (#78).
    pub catalogue: Option<&'a crate::catalogue::Assessment>,
    /// File-level known-malicious matches, including subjects without a unique app assessment.
    pub malicious_files: Option<&'a BTreeSet<Sha256Hex>>,
    /// Per-file evidence provenance from [`crate::discovery::merge`], when
    /// imported or offline discovery sources contributed to the evidence
    /// (#73, #475).
    pub provenance: Option<&'a BTreeMap<Sha256Hex, crate::discovery::Provenance>>,
    /// Known-good file hashes from an agent-collected `ReferenceOnly` baseline
    /// assigned to the destination group (#481). When every file in a
    /// recommendation is present here, `G013` (`low_evidence`) friction is
    /// lowered from the default `Hold` to `Warn` (unless the tenant explicitly
    /// configured a severity for `G013`).
    pub reference_baseline: Option<&'a BTreeSet<Sha256Hex>>,
}

/// Checks the chosen rules of a recommendation.
#[must_use]
pub fn check(rec: &Recommendation, ctx: &Context<'_>, settings: &Settings) -> Vec<GuardrailResult> {
    check_proposal(rec, &rec.chosen, ctx, settings)
}

/// Checks one proposal of a recommendation: the chosen one or an
/// alternative an administrator picks instead.
#[must_use]
pub fn check_proposal(
    rec: &Recommendation,
    proposal: &Proposal,
    ctx: &Context<'_>,
    settings: &Settings,
) -> Vec<GuardrailResult> {
    check_evidence(
        &rec.evidence,
        Some(&rec.subject),
        &proposal.rules,
        &proposal.also_allows,
        proposal.identity == super::Identity::Path,
        ctx,
        settings,
    )
}

/// Authored replay requires each rule to meet these execution thresholds,
/// independently of how prevalent its files are in inventory.
pub(super) fn observation_gap(e: &super::EvidenceSummary, settings: &Settings) -> Option<i64> {
    let days = match (e.first_seen, e.last_seen) {
        (Some(a), Some(b)) => (b.unix_micros() - a.unix_micros()).div_euclid(86_400_000_000),
        _ => 0,
    };
    (!e.asserted && (e.devices < settings.min_devices || days < settings.min_days_observed))
        .then_some(days)
}

pub(super) fn check_evidence(
    e: &super::EvidenceSummary,
    subject: Option<&super::Subject>,
    rules: &[Rule],
    also_allows: &[Sha256Hex],
    path_identity: bool,
    ctx: &Context<'_>,
    settings: &Settings,
) -> Vec<GuardrailResult> {
    let mut out: Vec<GuardrailResult> =
        rules.iter().flat_map(|r| check_rule(r, settings)).collect();
    let files: Vec<&crate::apps::FileFacts> = e
        .files
        .iter()
        .filter_map(|s| ctx.evidence.files.get(s))
        .collect();

    // G001 and G002 from the sightings of a path rule's own files.
    if path_identity {
        for s in &e.files {
            let sightings = ctx
                .evidence
                .sightings
                .get(s)
                .map(Vec::as_slice)
                .unwrap_or_default();
            if sightings.is_empty() || sightings.iter().any(|x| x.user_writable != Some(false)) {
                out.push(settings.result(
                    GuardId::UserWritablePath,
                    format!("{s} was seen where users can write, or the ACL is not proven"),
                ));
            }
            if sightings.is_empty() || sightings.iter().any(|x| x.fixed_volume != Some(true)) {
                out.push(settings.result(
                    GuardId::BroadPath,
                    format!("{s} has no proven fixed-disk location"),
                ));
            }
        }
    }
    if files.iter().any(|f| f.kind == Some(FileKind::Driver)) && path_identity {
        out.push(settings.result(GuardId::KernelPath, "a path rule for a driver".to_owned()));
    }

    // G006 also covers repository files matched by a broader proposal.
    if let Some(f) = e
        .files
        .iter()
        .chain(also_allows)
        .filter_map(|s| ctx.evidence.files.get(s))
        .find(|f| f.masquerade >= MASQUERADE_THRESHOLD)
    {
        out.push(settings.result(
            GuardId::ReputationRisk,
            format!(
                "{} has a masquerade score of {}",
                f.sha256.map(|s| s.to_string()).unwrap_or_default(),
                f.masquerade
            ),
        ));
    }

    // G007: nothing the rules allow may be denied by the policy in force.
    if let Some(current) = ctx.current {
        let covered = e.files.iter().chain(also_allows);
        for s in covered {
            let Some(f) = ctx.evidence.files.get(s) else {
                continue;
            };
            if denied(current, f) {
                out.push(settings.result(
                    GuardId::BlocklistConflict,
                    format!("the policy in force denies {s}, which the rules would allow"),
                ));
            }
        }
    }

    // G008.
    if also_allows.len() > settings.over_match_limit {
        out.push(settings.result(
            GuardId::OverMatch,
            format!(
                "would allow {} other repository files (limit {})",
                also_allows.len(),
                settings.over_match_limit
            ),
        ));
    }
    let products: BTreeSet<&str> = files.iter().filter_map(|f| f.product()).collect();
    let foreign = also_allows
        .iter()
        .filter_map(|s| ctx.evidence.files.get(s))
        .any(|f| f.product().is_none_or(|p| !products.contains(p)));
    if foreign {
        out.push(settings.result(
            GuardId::OverMatch,
            "would allow files of another product".to_owned(),
        ));
    }

    // G010 also applies to a hash fallback for a file whose signer failed.
    if rules.iter().any(|r| r.action.kind().needs_identity()) {
        for hash in e.files.iter().chain(also_allows) {
            let Some(issue) = ctx.evidence.files.get(hash).and_then(|f| f.signer_issue) else {
                continue;
            };
            let reason = match issue {
                SignerIssue::RevokedChain => {
                    "a signing certificate chain with an effective revocation"
                }
                SignerIssue::ExpiredLeaf => {
                    "an expired signing leaf without a verified timestamp in its validity period"
                }
            };
            out.push(settings.result(
                GuardId::RevokedOrExpiredSigner,
                format!("the file identity for {hash} reports {reason}"),
            ));
        }
    }

    // G012.
    if ctx.destination.global && ctx.destination.devices > 0 {
        let pct = e.devices.saturating_mul(100) / ctx.destination.devices;
        if pct < usize::from(settings.excessive_scope_percent) {
            out.push(settings.result(
                GuardId::ExcessiveScope,
                format!(
                    "a global destination of {} devices for evidence from {}",
                    ctx.destination.devices, e.devices
                ),
            ));
        }
    }

    // G013, unless a capture or an administrator placed the files.
    if !e.asserted {
        let mut reasons = Vec::new();
        if let Some(days) = observation_gap(e, settings) {
            reasons.push(format!(
                "seen on {} device(s) over {days} day(s); {} devices and {} days are needed",
                e.devices, settings.min_devices, settings.min_days_observed
            ));
        }
        if e.files
            .iter()
            .any(|h| ctx.evidence.tenant_file_rarity.contains_key(h))
        {
            let rarity = crate::analytics::rarity::FileRarity::any(
                &e.files,
                &ctx.evidence.tenant_file_rarity,
            );
            let reason = match (rarity.rare, rarity.singleton) {
                (_, Some(true)) => Some("a file is a singleton in tenant inventory"),
                (Some(true), _) => Some("a file is rare in tenant inventory (at most two devices)"),
                (None, _) => Some("tenant inventory is incomplete for file rarity"),
                _ => None,
            };
            if let Some(reason) = reason {
                reasons.push(reason.to_owned());
            }
        }
        if !reasons.is_empty() {
            let mut finding = settings.result(GuardId::LowEvidence, reasons.join("; "));
            if ctx.reference_baseline.is_some_and(|known| {
                !e.files.is_empty() && e.files.iter().all(|s| known.contains(s))
            }) {
                finding.severity = settings
                    .severities
                    .get(&GuardId::LowEvidence)
                    .copied()
                    .unwrap_or(Severity::Warn)
                    .max(GuardId::LowEvidence.floor());
                finding
                    .message
                    .push_str("; matched the group's reference baseline");
            }
            out.push(finding);
        }
    }

    // G014.
    let build = e.files.iter().any(|s| {
        ctx.evidence
            .sightings
            .get(s)
            .into_iter()
            .flatten()
            .any(|x| {
                x.path.as_deref().is_some_and(|p| {
                    p.to_lowercase()
                        .split(['\\', '/'])
                        .any(|c| BUILD_FOLDERS.contains(&c))
                })
            })
    });
    if build {
        out.push(settings.result(
            GuardId::DeveloperArtifacts,
            "files were seen in a build output folder".to_owned(),
        ));
    }

    // G017 and G018.
    if let Some(a) = ctx.catalogue {
        if a.category == crate::catalogue::Category::KnownMalicious {
            out.push(settings.result(
                GuardId::KnownMalicious,
                format!("the catalogue lists {} as a malicious tool", a.name),
            ));
        }
        let mut why = Vec::new();
        if a.review_priority {
            why.push(format!("a priority-review category ({:?})", a.category));
        }
        if a.end_of_life {
            why.push("end of life".to_owned());
        }
        if !a.below_min_version.is_empty() {
            why.push("files below the supported version".to_owned());
        }
        match a.combined {
            None => why.push("rating pending independent review".to_owned()),
            Some(rating) if rating >= settings.catalogue_risk_threshold => {
                why.push(format!("a combined rating of {rating}/10"));
            }
            Some(_) => {}
        }
        if !why.is_empty() {
            out.push(settings.result(
                GuardId::CatalogueRisk,
                format!("catalogue entry {}: {}", a.entry, why.join(", ")),
            ));
        }
    }

    if ctx
        .malicious_files
        .is_some_and(|files| e.files.iter().chain(also_allows).any(|h| files.contains(h)))
        && !out.iter().any(|r| r.id == GuardId::KnownMalicious)
    {
        out.push(settings.result(
            GuardId::KnownMalicious,
            "the proposed rules cover a file identified by the catalogue as malicious".into(),
        ));
    }

    // G019: imported-only evidence is held so auto-apply never picks it.
    if let Some(provenance) = ctx.provenance {
        let covered: Vec<Sha256Hex> = match subject {
            Some(super::Subject::File { sha256 }) if e.files.is_empty() => vec![*sha256],
            _ => e.files.clone(),
        };
        let imported_only = covered.is_empty()
            || covered.iter().any(|s| {
                provenance
                    .get(s)
                    .is_none_or(crate::discovery::Provenance::imported_only)
            });
        if imported_only {
            out.push(settings.result(
                GuardId::ImportedOnlyEvidence,
                "evidence comes only from imported or offline sources; agent evidence is required for automatic approval".to_owned(),
            ));
        }
    }

    // G003 evidence check: if a rule relies on parent/grandparent criteria,
    // verify observed ancestors are not blocked shells or interpreters even
    // when the rule pins the ancestor by SHA-256 hash.
    let uses_ancestor = rules
        .iter()
        .any(|r| ancestor_trust(&r.match_).next().is_some());
    if uses_ancestor {
        for s in &e.files {
            for obs in ctx.evidence.ancestors.get(s).into_iter().flatten() {
                if let Some(p) = obs.parent_path.as_deref()
                    && is_blocked_parent(p, &settings.blocked_parents)
                {
                    out.push(settings.result(
                        GuardId::ShellOrInterpreterParent,
                        format!(
                            "observed parent `{p}` is a shell, interpreter or generic launcher"
                        ),
                    ));
                }
                if let Some(gp) = obs.grandparent_path.as_deref()
                    && is_blocked_parent(gp, &settings.blocked_parents)
                {
                    out.push(settings.result(
                        GuardId::ShellOrInterpreterParent,
                        format!(
                            "observed grandparent `{gp}` is a shell, interpreter or generic launcher"
                        ),
                    ));
                }
            }
        }
    }

    // Custom tenant guardrails (E02 condition trees and/or catalogue categories).
    for cg in &settings.custom_guardrails {
        let mut matched = false;
        if let Some(cat) = ctx.catalogue.map(|a| a.category)
            && cg.categories.contains(&cat)
        {
            matched = true;
        }
        if !matched
            && let Some(tree) = &cg.condition
            && let Ok(compiled) = palisade_policy::condition::CompiledMatch::compile(tree)
        {
            let variables = PathVariables::default();
            for s in e.files.iter().chain(also_allows) {
                let Some(f) = ctx.evidence.files.get(s) else {
                    continue;
                };
                let sighting_paths: Vec<Option<&str>> = ctx
                    .evidence
                    .sightings
                    .get(s)
                    .map(|v| v.iter().map(|x| x.path.as_deref()).collect())
                    .filter(|v: &Vec<Option<&str>>| !v.is_empty())
                    .unwrap_or_else(|| vec![None]);
                let ancestors: Vec<Option<&crate::apps::evidence::AncestorObservation>> = ctx
                    .evidence
                    .ancestors
                    .get(s)
                    .map(|v| v.iter().map(Some).collect())
                    .filter(
                        |v: &Vec<Option<&crate::apps::evidence::AncestorObservation>>| {
                            !v.is_empty()
                        },
                    )
                    .unwrap_or_else(|| vec![None]);
                'eval_loop: for path in &sighting_paths {
                    let obj = draft::object_facts(f, *path);
                    for ancestor in &ancestors {
                        let eval_ctx = draft::ancestor_context(*ancestor);
                        let ec = palisade_policy::ops::EvalContext {
                            action: palisade_policy::model::ActionKind::Deny,
                            variables: &variables,
                            context: &eval_ctx,
                        };
                        if compiled.eval(&obj, &ec).matches() {
                            matched = true;
                            break 'eval_loop;
                        }
                    }
                }
                if matched {
                    break;
                }
            }
        }
        if matched {
            let detail = cg
                .description
                .clone()
                .unwrap_or_else(|| format!("matched custom guardrail `{}`", cg.id));
            out.push(settings.custom_result(cg, detail));
        }
    }

    // G015 and G016.
    match ctx.simulation {
        None => out.push(settings.result(
            GuardId::SimulationUnavailable,
            "the change was not replayed against recorded events".to_owned(),
        )),
        Some(Simulation {
            error: Some(message),
            ..
        }) => out.push(settings.result(
            GuardId::SimulationUnavailable,
            format!("the proposed change could not be replayed: {message}"),
        )),
        Some(s) if s.events == 0 => out.push(settings.result(
            GuardId::SimulationUnavailable,
            "no recorded events could be replayed".to_owned(),
        )),
        Some(s) => {
            if s.unreplayable > 0 {
                out.push(settings.result(
                    GuardId::SimulationUnavailable,
                    format!("{} event(s) could not be replayed", s.unreplayable),
                ));
            }
            if s.overrides_deny > 0 {
                out.push(settings.result(
                    GuardId::BlocklistConflict,
                    format!(
                        "replayed, the change allows {} event(s) a deny rule in force blocks",
                        s.overrides_deny
                    ),
                ));
            }
            if !s.outside.is_empty() || s.newly_blocked > 0 {
                out.push(settings.result(
                    GuardId::SimulationRelaxes,
                    format!(
                        "replayed, the change newly allows {} item(s) outside the recommendation and newly blocks {}",
                        s.outside.len(),
                        s.newly_blocked
                    ),
                ));
            }
        }
    }
    dedup(out)
}

fn denied(e: &Evaluator<'_>, f: &crate::apps::FileFacts) -> bool {
    let Some(object_type) = draft::object_type(f) else {
        return false;
    };
    let facts = draft::object_facts(f, None);
    let variables = PathVariables::default();
    let context = palisade_policy::context::EvaluationContext::default();
    let d = e.evaluate(
        &evaluate::Subject {
            object_type,
            facts: &facts,
            variables: &variables,
            context: &context,
        },
        TraceId([0; 16]),
    );
    d.outcome() != Outcome::Allowed
        && matches!(
            d.reason_code(),
            ReasonCode::ExplicitDeny | ReasonCode::MandatoryDeny
        )
}

/// The most items listed in [`Simulation::outside`].
pub const MAX_OUTSIDE: usize = 100;

/// What replaying recorded events says about a change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Simulation {
    /// A replay failure before any counts could be measured. Absent for a completed replay,
    /// including a completed replay over an empty event window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Events replayed.
    pub events: u64,
    /// Events the change newly allows, as enforce mode decides them.
    pub newly_allowed: u64,
    /// Events the change newly blocks, as enforce mode decides them. Adding allow rules should block
    /// nothing, so any is suspicious.
    pub newly_blocked: u64,
    /// Items newly allowed that are not the recommendation's own files, by
    /// object key (`sha256:…`, `path:…` or `event:…`), at most
    /// [`MAX_OUTSIDE`].
    pub outside: Vec<String>,
    /// Newly allowed events that the policy in force denies by an explicit
    /// or mandatory deny rule: never acceptable (`G007`).
    pub overrides_deny: u64,
    /// Events that could not be replayed.
    pub unreplayable: u64,
}

/// Replays `events` against `current` and against `current` with `rules`
/// added ([`super::change::with_rules`]), and reports
/// what the change would newly allow outside `own`.
///
/// # Errors
///
/// A message if the policy or the candidate cannot be used.
pub fn simulate(
    current: &ValidatedPolicy,
    rules: &[palisade_policy::model::Rule],
    own: &BTreeSet<Sha256Hex>,
    events: &[Event],
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<Simulation, String> {
    simulate_with_library(
        current,
        &palisade_policy::scope::NoLibrary,
        None,
        rules,
        own,
        Replay {
            events,
            evidence: None,
        },
        new_id,
    )
}

/// A scoped event stream and, when available, identities keyed by content hash.
pub(crate) struct Replay<'a> {
    pub events: &'a [Event],
    pub evidence: Option<&'a Evidence>,
}

/// Replay proposals using the same scope library as the published policy.
pub(crate) fn simulate_with_library(
    current: &ValidatedPolicy,
    library: &dyn palisade_policy::scope::ScopeLibrary,
    allowlist: Option<palisade_policy::model::RuleSetId>,
    rules: &[palisade_policy::model::Rule],
    own: &BTreeSet<Sha256Hex>,
    replay: Replay<'_>,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<Simulation, String> {
    simulate_changes(current, library, allowlist, rules, own, replay, new_id)
        .map(|(summary, _)| summary)
}

/// Resolve hash-bound repository facts identically for coverage and decision replay.
pub(super) fn replay_snapshot(e: &Event, evidence: Option<&Evidence>) -> Option<FactsSnapshot> {
    let mut snapshot = crate::lookback::replay::snapshot(e)?;
    // The event envelope has no MSI properties. The exact file hash can
    // supply its ProductCode. Keep the signer's verdict at event time.
    if snapshot.object_type == ObjectType::Installer
        && let Some(hash) = e.file.as_ref().and_then(|f| f.hashes.sha256)
        && let Some(file) = evidence.and_then(|ev| ev.files.get(&hash))
        && file.kind == Some(FileKind::Installer)
        && let Some(code) = &file.product_code
    {
        snapshot
            .facts
            .values
            .insert(Field::MsiProductCode, code.clone());
    }
    Some(snapshot)
}

/// Also return the actual decisions from placement in the current policy so
/// authored coverage cannot be credited to a shadowed or out-of-scope rule.
pub(super) fn simulate_changes(
    current: &ValidatedPolicy,
    library: &dyn palisade_policy::scope::ScopeLibrary,
    allowlist: Option<palisade_policy::model::RuleSetId>,
    rules: &[Rule],
    own: &BTreeSet<Sha256Hex>,
    replay: Replay<'_>,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<(Simulation, Vec<EventResult>), String> {
    let mut snapshots: Vec<FactsSnapshot> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut unreplayable = 0u64;
    for e in replay.events {
        if !seen.insert(e.event_id) {
            continue;
        }
        let Some(snapshot) = replay_snapshot(e, replay.evidence) else {
            continue;
        };
        if snapshot.inputs().is_ok() {
            snapshots.push(snapshot);
        } else {
            unreplayable += 1;
        }
    }
    let candidate: PolicyDocument =
        super::change::with_placement(current.document(), rules, &[], |_| allowlist, new_id)
            .map_err(|e| e.to_string())?
            .document;
    let sim = Simulator::with_library(current, library).map_err(|e| e.to_string())?;
    let report = sim
        .run(&snapshots, Some(&Candidate::Document(Box::new(candidate))))
        .map_err(|e| e.to_string())?;
    let own_keys: BTreeSet<String> = own.iter().map(|s| format!("sha256:{s}")).collect();
    let mut outside = BTreeSet::new();
    let mut newly_allowed = 0u64;
    let mut newly_blocked = 0u64;
    let mut overrides_deny = 0u64;
    let deny_rules: BTreeSet<palisade_policy::model::RuleId> = current
        .document()
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .filter(|r| r.action.kind() == palisade_policy::model::ActionKind::Deny)
        .map(|r| r.id)
        .collect();
    // Compare enforce-mode outcomes, so a policy in audit mode (where
    // nothing is blocked yet) still shows what the change lets through.
    let stops = |d: &palisade_policy::trace::simulate::SimDecision| {
        !d.would_have_been.unwrap_or(d.outcome).runs()
    };
    for c in &report.changes {
        let Some(after) = &c.candidate else {
            continue;
        };
        match (stops(&c.current), stops(after)) {
            (true, false) => {
                newly_allowed += 1;
                let by_deny = matches!(
                    c.current.reason_code,
                    Some(ReasonCode::ExplicitDeny | ReasonCode::MandatoryDeny)
                ) || c
                    .current
                    .rule
                    .is_some_and(|r| deny_rules.contains(&r.rule_id));
                if by_deny {
                    overrides_deny += 1;
                }
                let key = c
                    .object
                    .clone()
                    .unwrap_or_else(|| format!("event:{}", c.event_id));
                if !own_keys.contains(&key) {
                    outside.insert(key);
                }
            }
            (false, true) => newly_blocked += 1,
            _ => {}
        }
    }
    // Changes past the report's list limit are unknown: count them as
    // outside, so the guardrail fails closed.
    if report.changes_omitted > 0 {
        outside.insert(format!("({} changes not listed)", report.changes_omitted));
    }
    Ok((
        Simulation {
            error: None,
            events: report.summary.events,
            newly_allowed,
            newly_blocked,
            overrides_deny,
            outside: outside.into_iter().take(MAX_OUTSIDE).collect(),
            unreplayable,
        },
        report.changes,
    ))
}

/// The identities auto-apply may ever use (#75): the strongest ones, an
/// exact hash, publisher+product+version floor, verified catalog signer, or
/// signed package family.
#[must_use]
pub fn auto_eligible_identity(identity: super::Identity) -> bool {
    matches!(
        identity,
        super::Identity::Hash
            | super::Identity::PublisherProductVersion
            | super::Identity::CatalogSigner
            | super::Identity::PackageFamily
    )
}

#[cfg(test)]
mod tests;
