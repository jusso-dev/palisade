//! Versioned managed LOLBin hardening pack (`palisade.builtin.lolbin`, #100).
//!
//! Compiles into a `mandatory: true`, `RuleSetKind::Blocklist` rule set so
//! Stage 1 (mandatory-deny tier, ADR 0004) guarantees **blocklist-always-wins**
//! precedence over allow rules, publisher trust, exclusions (`ignore`),
//! override sessions, and all precedence models (including `allow_wins`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{
    Action, ControlLevel, Criterion, DenyOptions, Effects, EnforcementOverride, Field, Match,
    Metadata, OnExpire, Operator, Os, Rule, RuleId, RuleMetadata, RuleSet, RuleSetId, RuleSetKind,
};

/// Canonical pack identifier (`palisade.builtin.lolbin`, #100).
pub const LOLBIN_PACK_ID: &str = "palisade.builtin.lolbin";
/// Current version of the built-in LOLBin hardening pack.
pub const LOLBIN_PACK_VERSION: &str = "1.0.0";

/// The 6 sub-packs shipped in `palisade.builtin.lolbin` (#100).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LolbinSubPackId {
    /// Full-fidelity recommended user-mode application blocklist (ISM-1544).
    RecommendedBlocklist,
    /// ClickFix clipboard/Run-dialog hardening.
    ClickfixHardening,
    /// ClickOnce engine (`dfsvc.exe`, `rundll32 dfshim.dll,ShOpenVerbApplication`).
    ClickonceEngine,
    /// PowerShell v2 downgrade and legacy `System.Management.Automation` builds (ISM-1621).
    PowershellV2,
    /// Script interpreter hardening (WSH, `mshta`, `hh -decompile` for non-admins).
    ScriptInterpreters,
    /// MITRE ATT&CK-aligned packs (T1218, T1127, T1216, T1105).
    MitreAligned,
}

impl LolbinSubPackId {
    /// All six sub-packs in canonical order.
    pub const ALL: [Self; 6] = [
        Self::RecommendedBlocklist,
        Self::ClickfixHardening,
        Self::ClickonceEngine,
        Self::PowershellV2,
        Self::ScriptInterpreters,
        Self::MitreAligned,
    ];

    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecommendedBlocklist => "recommended_blocklist",
            Self::ClickfixHardening => "clickfix_hardening",
            Self::ClickonceEngine => "clickonce_engine",
            Self::PowershellV2 => "powershell_v2",
            Self::ScriptInterpreters => "script_interpreters",
            Self::MitreAligned => "mitre_aligned",
        }
    }
}

/// Origin of a LOLBin pack entry (#100).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LolbinSource {
    /// Recommended user-mode application blocklist.
    RecommendedBlocklist,
    /// Palisade security research.
    PalisadeResearch,
    /// Community-contributed rule.
    Community,
}

/// Binary identity specification for a LOLBin entry (#100).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LolbinBinary {
    /// PE `OriginalFileName` values (case-insensitive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub original_filenames: Vec<String>,
    /// On-disk file names (fallback when `OriginalFileName` is absent or for script files).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_names: Vec<String>,
    /// Optional PE `ProductName` / description matcher (e.g. `.NET Host`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub product_names: Vec<String>,
    /// Optional signer publisher constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_publisher: Option<String>,
    /// Optional maximum vulnerable version (inclusive, `<= max_version`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version_inclusive: Option<String>,
    /// Optional strict upper version bound (`< max_version_exclusive`, e.g. `bginfo < 4.22`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version_exclusive: Option<String>,
    /// Optional SHA-256 file hashes (for script/legacy DLL entries).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sha256_hashes: Vec<String>,
}

/// One entry in the managed LOLBin hardening pack (#100).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LolbinEntry {
    /// Stable entry slug (e.g. `rec.msbuild`, `rec.cscript_legacy`).
    pub id: String,
    /// Deterministic rule ID used when compiled into a [`RuleSet`].
    pub rule_id: RuleId,
    /// Sub-pack membership.
    pub sub_pack: LolbinSubPackId,
    /// Human-readable title.
    pub name: String,
    /// Target binary identity specification.
    pub binary: LolbinBinary,
    /// Optional additional command-line / context match condition combined with `binary` via logical AND.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_match: Option<Match>,
    /// Default enforcement mode (`Enforce` or `Audit`).
    pub default_mode: ControlLevel,
    /// MITRE ATT&CK technique IDs.
    pub mitre: Vec<String>,
    /// Provenance source.
    pub source: LolbinSource,
    /// Whether eligible for an explicit, scoped developer-workstation pack exemption (#13, #100).
    pub dev_box_exempt_eligible: bool,
    /// Notes and version-cap rationale.
    pub notes: String,
}

/// One sub-pack inside [`LolbinPack`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LolbinSubPack {
    /// Sub-pack identifier.
    pub id: LolbinSubPackId,
    /// Sub-pack version.
    pub version: String,
    /// Display title.
    pub display_name: String,
    /// Default mode for this sub-pack.
    pub default_mode: ControlLevel,
    /// Entries in this sub-pack.
    pub entries: Vec<LolbinEntry>,
}

/// Versioned `palisade.builtin.lolbin` managed hardening pack (#100).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LolbinPack {
    /// Pack identifier (`palisade.builtin.lolbin`).
    pub id: String,
    /// Pack version string (reported per endpoint as ISM-1544 evidence).
    pub version: String,
    /// The 6 sub-packs.
    pub sub_packs: Vec<LolbinSubPack>,
}

const fn stable_uuid(band: u16, n: u32) -> Uuid7 {
    let [b_hi, b_lo] = (band & 0x0fff).to_be_bytes();
    let [n0, n1, n2, n3] = n.to_be_bytes();
    let bytes = [
        0x01,
        0x94,
        0x7b,
        0x20,
        0x00,
        0x00,
        0x70 | b_hi,
        b_lo,
        0x80,
        0x00,
        0x00,
        0x00,
        n0,
        n1,
        n2,
        n3,
    ];
    match Uuid7::from_bytes(bytes) {
        Some(u) => u,
        None => unreachable!(),
    }
}

/// Deterministic [`RuleSetId`] for the compiled `palisade.builtin.lolbin` mandatory blocklist.
#[must_use]
pub fn builtin_lolbin_rule_set_id() -> RuleSetId {
    RuleSetId::from(stable_uuid(0x801, 1))
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn crit(field: Field, op: Operator, vals: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, op, vals.iter().copied()))
}

impl LolbinEntry {
    /// Compiles this LOLBin entry into a policy [`Rule`] suitable for a mandatory blocklist.
    #[must_use]
    pub fn to_rule(&self, pack_version: &str) -> Rule {
        let mut identity_alternatives = Vec::new();
        if !self.binary.original_filenames.is_empty() {
            identity_alternatives.push(Match::Criterion(Criterion::new(
                Field::MetaOriginalFilename,
                Operator::Equals,
                self.binary.original_filenames.iter().cloned(),
            )));
        }
        if !self.binary.file_names.is_empty() {
            identity_alternatives.push(Match::Criterion(Criterion::new(
                Field::PathFileName,
                Operator::Equals,
                self.binary.file_names.iter().cloned(),
            )));
        }
        if !self.binary.product_names.is_empty() {
            identity_alternatives.push(Match::Criterion(Criterion::new(
                Field::MetaProductName,
                Operator::Equals,
                self.binary.product_names.iter().cloned(),
            )));
        }
        if !self.binary.sha256_hashes.is_empty() {
            identity_alternatives.push(Match::Criterion(Criterion::new(
                Field::HashSha256,
                Operator::Equals,
                self.binary.sha256_hashes.iter().cloned(),
            )));
        }

        let mut clauses = Vec::new();
        if identity_alternatives.len() == 1 {
            clauses.push(identity_alternatives.remove(0));
        } else if !identity_alternatives.is_empty() {
            clauses.push(Match::Any(identity_alternatives));
        }

        if let Some(ref signer) = self.binary.signer_publisher {
            clauses.push(Match::Criterion(Criterion::new(
                Field::SignerPublisher,
                Operator::Contains,
                [signer.clone()],
            )));
        }
        if let Some(ref max_inc) = self.binary.max_version_inclusive {
            clauses.push(Match::Criterion(Criterion::new(
                Field::MetaFileVersion,
                Operator::VersionLe,
                [max_inc.clone()],
            )));
        }
        if let Some(ref max_exc) = self.binary.max_version_exclusive {
            clauses.push(Match::Criterion(Criterion::new(
                Field::MetaFileVersion,
                Operator::VersionLt,
                [max_exc.clone()],
            )));
        }
        if let Some(ref extra) = self.extra_match {
            clauses.push(extra.clone());
        }

        let match_ = if clauses.len() == 1 {
            clauses.remove(0)
        } else {
            Match::All(clauses)
        };

        let mut tags = self.mitre.clone();
        tags.push(format!("lolbin_pack/{}", self.id));
        tags.push(format!("lolbin_subpack/{}", self.sub_pack.as_str()));
        tags.push(format!("lolbin_version/{pack_version}"));
        if self.dev_box_exempt_eligible {
            tags.push("dev_box_exempt_eligible".to_owned());
        }

        Rule {
            id: self.rule_id,
            display_id: None,
            name: self.name.clone(),
            description: Some(self.notes.clone()),
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: OnExpire::default(),
            object_types: Vec::new(),
            match_,
            catch_all: false,
            attribute: false,
            action: Action::Deny(DenyOptions::default()),
            effects: Effects::default(),
            order: None,
            priority: None,
            enforcement_override: EnforcementOverride::Inherit,
            scope: None,
            metadata: RuleMetadata::from(Metadata {
                tags,
                ..Metadata::default()
            }),
        }
    }
}

impl LolbinPack {
    /// Returns the built-in `palisade.builtin.lolbin` pack with all 6 sub-packs (#100).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn builtin() -> Self {
        let ver = LOLBIN_PACK_VERSION.to_owned();
        let mut seq = 1u32;
        let mut next_id = || {
            let id = RuleId::from(stable_uuid(0x810, seq));
            seq += 1;
            id
        };

        let recommended = LolbinSubPack {
            id: LolbinSubPackId::RecommendedBlocklist,
            version: ver.clone(),
            display_name: "Recommended User-Mode Application Blocklist".to_owned(),
            default_mode: ControlLevel::Enforce,
            entries: vec![
                LolbinEntry {
                    id: "rec.msbuild".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block MSBuild inline task execution".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["MSBuild.exe", "MSBuild.dll"]),
                        file_names: s(&["msbuild.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1127.001"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: true,
                    notes: "Recommended blocklist; eligible for explicit developer device-group pack exemption.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.installutil".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block InstallUtil .NET proxy execution".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["InstallUtil.exe"]),
                        file_names: s(&["installutil.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.004"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: true,
                    notes: "Recommended blocklist: executes .NET Installer classes.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.dotnet_host".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block unenlightened .NET Host runtime".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["dotnet.exe", "apphost.exe"]),
                        product_names: s(&[".NET Host", ".NET Core Host"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1127"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: true,
                    notes: "Matches .NET Host / .NET Core Host OriginalFileName and ProductName.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.csi_fsi".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block C# / F# interactive scripting hosts (csi/fsi)".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["csi.exe", "fsi.exe", "fsiAnyCpu.exe", "rcsi.exe"]),
                        file_names: s(&["csi.exe", "fsi.exe", "fsianycpu.exe", "rcsi.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1127"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: true,
                    notes: "Recommended blocklist: interactive .NET script compilers.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.regasm_regsvcs".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block RegAsm / RegSvcs COM proxy loaders".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["RegAsm.exe", "RegSvcs.exe"]),
                        file_names: s(&["regasm.exe", "regsvcs.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.009"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Recommended blocklist: invokes arbitrary .NET registration code.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.addinprocess".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block AddInProcess .NET host".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["AddInProcess.exe", "AddInProcess32.exe", "AddInUtil.exe"]),
                        file_names: s(&["addinprocess.exe", "addinprocess32.exe", "addinutil.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Recommended blocklist: loads untrusted .NET add-in assemblies.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.debuggers".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block debugging tools (cdb/windbg/kd/ntsd)".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["cdb.exe", "windbg.exe", "kd.exe", "ntsd.exe"]),
                        file_names: s(&["cdb.exe", "windbg.exe", "kd.exe", "ntsd.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1127"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: true,
                    notes: "Recommended blocklist: debuggers can execute arbitrary shellcode.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.wsl_bash".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block WSL / bash unenlightened subsystem launchers".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["bash.exe", "wsl.exe", "wslhost.exe"]),
                        file_names: s(&["bash.exe", "wsl.exe", "wslhost.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1202"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: true,
                    notes: "Recommended blocklist: Linux subsystem bypasses Windows user-mode code integrity.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.cscript_wscript_legacy".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block legacy cscript/wscript (<= 5.812.10240.0)".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["cscript.exe", "wscript.exe"]),
                        max_version_inclusive: Some("5.812.10240.0".to_owned()),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1059.005", "T1059.007"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Version-capped blocklist entry: older WSH builds lack full lockdown enforcement.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.bginfo_legacy".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block legacy Bginfo (< 4.22)".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["Bginfo.exe", "Bginfo64.exe"]),
                        file_names: s(&["bginfo.exe", "bginfo64.exe"]),
                        max_version_exclusive: Some("4.22.0.0".to_owned()),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Version-capped blocklist entry: Bginfo < 4.22 allows unsigned VBScript execution.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.dbghost_dbgsvc_legacy".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block legacy dbghost/dbgsvc (<= 2.3.0.0)".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["dbghost.exe", "dbgsvc.exe"]),
                        file_names: s(&["dbghost.exe", "dbgsvc.exe"]),
                        max_version_inclusive: Some("2.3.0.0".to_owned()),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1127"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Version-capped blocklist entry for legacy debugging host utilities.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.msxml_jscript9_legacy".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block legacy msxml3/msxml6/jscript9 builds".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["msxml3.dll", "msxml6.dll", "jscript9.dll"]),
                        max_version_inclusive: Some("6.30.19041.0".to_owned()),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1220"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Version-capped XML/JScript DLL blocklist entry preventing XSL script bypass.".to_owned(),
                },
                LolbinEntry {
                    id: "rec.ps_custom_and_runscripthelper".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block powershellcustomhost and runscripthelper".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["powershellcustomhost.exe", "runscripthelper.exe"]),
                        file_names: s(&["powershellcustomhost.exe", "runscripthelper.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1059.001"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Recommended blocklist: bypasses PowerShell Constrained Language Mode (#94).".to_owned(),
                },
                LolbinEntry {
                    id: "rec.signed_proxy_scripts".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::RecommendedBlocklist,
                    name: "Block known OS-signed proxy scripts (pubprn/winrm/psworkflowutility)".to_owned(),
                    binary: LolbinBinary {
                        file_names: s(&["pubprn.vbs", "winrm.vbs", "psworkflowutility.psm1"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1216", "T1216.001"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Built-in OS-signed scripts abused as signed-script proxies.".to_owned(),
                },
            ],
        };

        let clickfix = LolbinSubPack {
            id: LolbinSubPackId::ClickfixHardening,
            version: ver.clone(),
            display_name: "ClickFix Hardening".to_owned(),
            default_mode: ControlLevel::Enforce,
            entries: vec![
                LolbinEntry {
                    id: "clickfix.conhost_headless".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::ClickfixHardening,
                    name: "Block conhost --headless stealth launches".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["conhost.exe"]),
                        file_names: s(&["conhost.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(
                        Field::ProcessCommandLine,
                        Operator::Contains,
                        &["--headless"],
                    )),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1202", "T1564.003"]),
                    source: LolbinSource::PalisadeResearch,
                    dev_box_exempt_eligible: false,
                    notes: "Blocks hidden console host launches commonly used in ClickFix lures.".to_owned(),
                },
                LolbinEntry {
                    id: "clickfix.mshta_remote_or_inline".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::ClickfixHardening,
                    name: "Block mshta remote URL or inline protocol execution".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["MSHTA.EXE", "mshta.exe"]),
                        file_names: s(&["mshta.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(
                        Field::ProcessCommandLine,
                        Operator::Contains,
                        &["http://", "https://", "vbscript:", "javascript:", "about:"],
                    )),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.005"]),
                    source: LolbinSource::PalisadeResearch,
                    dev_box_exempt_eligible: false,
                    notes: "Inline protocol and remote URL mshta invocations are always denied (#93, #100).".to_owned(),
                },
                LolbinEntry {
                    id: "clickfix.run_dialog_ps".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::ClickfixHardening,
                    name: "Block explorer Run-dialog PowerShell with encoded or network payload".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["PowerShell.EXE", "pwsh.exe"]),
                        file_names: s(&["powershell.exe", "pwsh.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(Match::All(vec![
                        crit(Field::CreatorFileName, Operator::Equals, &["explorer.exe"]),
                        Match::Any(vec![
                            crit(Field::ProcessParam, Operator::Equals, &["EncodedCommand"]),
                            crit(
                                Field::ProcessCommandLine,
                                Operator::Contains,
                                &["http://", "https://", "DownloadString", "iwr ", "irm "],
                            ),
                        ]),
                    ])),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1204.001", "T1059.001"]),
                    source: LolbinSource::PalisadeResearch,
                    dev_box_exempt_eligible: false,
                    notes: "Stops clipboard-pasted ClickFix one-liners pasted into Win+R.".to_owned(),
                },
            ],
        };

        let clickonce = LolbinSubPack {
            id: LolbinSubPackId::ClickonceEngine,
            version: ver.clone(),
            display_name: "ClickOnce Engine Hardening".to_owned(),
            default_mode: ControlLevel::Enforce,
            entries: vec![
                LolbinEntry {
                    id: "clickonce.dfsvc".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::ClickonceEngine,
                    name: "Block ClickOnce deployment engine (dfsvc.exe)".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["dfsvc.exe"]),
                        file_names: s(&["dfsvc.exe"]),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1127"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Blocks ClickOnce engine where not explicitly required.".to_owned(),
                },
                LolbinEntry {
                    id: "clickonce.dfshim_rundll32".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::ClickonceEngine,
                    name: "Block rundll32 dfshim.dll ShOpenVerbApplication".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["RUNDLL32.EXE", "rundll32.exe"]),
                        file_names: s(&["rundll32.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(
                        Field::ProcessCommandLine,
                        Operator::Contains,
                        &["dfshim", "ShOpenVerbApplication"],
                    )),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.011"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Blocks ClickOnce launch proxy via rundll32 dfshim.dll.".to_owned(),
                },
            ],
        };

        let ps_v2 = LolbinSubPack {
            id: LolbinSubPackId::PowershellV2,
            version: ver.clone(),
            display_name: "PowerShell v2 Engine Blocklist".to_owned(),
            default_mode: ControlLevel::Enforce,
            entries: vec![
                LolbinEntry {
                    id: "psv2.version_flag".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::PowershellV2,
                    name: "Block powershell -Version 2 downgrade".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["PowerShell.EXE", "powershell.exe"]),
                        file_names: s(&["powershell.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(
                        Field::ProcessParam,
                        Operator::Wildcard,
                        &["Version=2", "Version=2.*"],
                    )),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1059.001", "T1562.001"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Non-overridable ISM-1621 PowerShell v2 downgrade block.".to_owned(),
                },
                LolbinEntry {
                    id: "psv2.legacy_sma".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::PowershellV2,
                    name: "Block legacy System.Management.Automation.dll (<= 6.1.7601.24575)"
                        .to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["System.Management.Automation.dll"]),
                        file_names: s(&["system.management.automation.dll"]),
                        max_version_inclusive: Some("6.1.7601.24575".to_owned()),
                        ..Default::default()
                    },
                    extra_match: None,
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1059.001"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Blocks loading PowerShell v2 engine assembly (ISM-1621, ISM-1544)."
                        .to_owned(),
                },
            ],
        };

        let script_interpreters = LolbinSubPack {
            id: LolbinSubPackId::ScriptInterpreters,
            version: ver.clone(),
            display_name: "Script Interpreter Hardening".to_owned(),
            default_mode: ControlLevel::Enforce,
            entries: vec![
                LolbinEntry {
                    id: "interp.hh_decompile_non_admin".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::ScriptInterpreters,
                    name: "Block hh.exe -decompile for non-admins".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["hh.exe"]),
                        file_names: s(&["hh.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(Match::All(vec![
                        crit(Field::ProcessParam, Operator::Equals, &["decompile"]),
                        crit(Field::UserIsAdmin, Operator::IsFalse, &[]),
                    ])),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.001"]),
                    source: LolbinSource::PalisadeResearch,
                    dev_box_exempt_eligible: false,
                    notes: "Compiled HTML decompilation is denied for non-admins (#98, #100)."
                        .to_owned(),
                },
                LolbinEntry {
                    id: "interp.mshta_non_admin".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::ScriptInterpreters,
                    name: "Block mshta.exe for non-admins".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["MSHTA.EXE", "mshta.exe"]),
                        file_names: s(&["mshta.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(Field::UserIsAdmin, Operator::IsFalse, &[])),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.005"]),
                    source: LolbinSource::RecommendedBlocklist,
                    dev_box_exempt_eligible: false,
                    notes: "Restricts mshta.exe for unprivileged users (ISM-1491).".to_owned(),
                },
            ],
        };

        let mitre_aligned = LolbinSubPack {
            id: LolbinSubPackId::MitreAligned,
            version: ver.clone(),
            display_name: "MITRE ATT&CK LOLBin Proxy & Transfer Pack".to_owned(),
            default_mode: ControlLevel::Enforce,
            entries: vec![
                LolbinEntry {
                    id: "mitre.t1218_regsvr32_scrobj".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::MitreAligned,
                    name: "T1218.010: Block regsvr32 COM scriptlet proxy".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["REGSVR32.EXE", "regsvr32.exe"]),
                        file_names: s(&["regsvr32.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(
                        Field::ProcessCommandLine,
                        Operator::Contains,
                        &["scrobj.dll", "/i:http", "-i:http"],
                    )),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.010"]),
                    source: LolbinSource::PalisadeResearch,
                    dev_box_exempt_eligible: false,
                    notes: "MITRE T1218 signed-binary proxy execution via regsvr32.".to_owned(),
                },
                LolbinEntry {
                    id: "mitre.t1105_certutil_urlcache".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::MitreAligned,
                    name: "T1105: Block certutil ingress tool transfer".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["CertUtil.exe", "certutil.exe"]),
                        file_names: s(&["certutil.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(
                        Field::ProcessParam,
                        Operator::Equals,
                        &["urlcache", "verifyctl"],
                    )),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1105"]),
                    source: LolbinSource::PalisadeResearch,
                    dev_box_exempt_eligible: false,
                    notes: "MITRE T1105 ingress tool transfer via certutil.".to_owned(),
                },
                LolbinEntry {
                    id: "mitre.t1218_msiexec_url".to_owned(),
                    rule_id: next_id(),
                    sub_pack: LolbinSubPackId::MitreAligned,
                    name: "T1218.007: Block msiexec remote URL installation".to_owned(),
                    binary: LolbinBinary {
                        original_filenames: s(&["msiexec.exe"]),
                        file_names: s(&["msiexec.exe"]),
                        ..Default::default()
                    },
                    extra_match: Some(crit(
                        Field::ProcessCommandLine,
                        Operator::Contains,
                        &["http://", "https://"],
                    )),
                    default_mode: ControlLevel::Enforce,
                    mitre: s(&["T1218.007", "T1105"]),
                    source: LolbinSource::PalisadeResearch,
                    dev_box_exempt_eligible: false,
                    notes: "MITRE T1218.007 / #98: remote MSI URL installs are blocked.".to_owned(),
                },
            ],
        };

        Self {
            id: LOLBIN_PACK_ID.to_owned(),
            version: ver,
            sub_packs: vec![
                recommended,
                clickfix,
                clickonce,
                ps_v2,
                script_interpreters,
                mitre_aligned,
            ],
        }
    }

    /// Returns a map of `(sub_pack_id -> version)` for endpoint ISM-1544 compliance reporting.
    #[must_use]
    pub fn applied_versions(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        out.insert(self.id.clone(), self.version.clone());
        for sp in &self.sub_packs {
            out.insert(sp.id.as_str().to_owned(), sp.version.clone());
        }
        out
    }

    /// Compiles enabled sub-packs into a `mandatory: true`, `RuleSetKind::Blocklist`
    /// [`RuleSet`] so Stage 1 (mandatory deny, ADR 0004) guarantees blocklist-always-wins
    /// semantics over allow, trust, ignore, and override mechanisms.
    #[must_use]
    pub fn to_mandatory_rule_set(
        &self,
        sub_pack_modes: &BTreeMap<String, ControlLevel>,
    ) -> RuleSet {
        let mut rules = Vec::new();
        for sp in &self.sub_packs {
            let mode = sub_pack_modes
                .get(sp.id.as_str())
                .copied()
                .unwrap_or(sp.default_mode);
            if mode == ControlLevel::Off {
                continue;
            }
            for entry in &sp.entries {
                rules.push(entry.to_rule(&self.version));
            }
        }
        RuleSet {
            id: builtin_lolbin_rule_set_id(),
            name: self.id.clone(),
            description: Some(
                "Managed LOLBin hardening pack (mandatory blocklist, #100).".to_owned(),
            ),
            version: Some(self.version.clone()),
            kind: RuleSetKind::Blocklist,
            mandatory: true,
            os: Os::Windows,
            read_only: true,
            hidden: false,
            mode_override: None,
            allow_child_suppress: Some(false),
            category_path: Some("Hardening/LOLBin".to_owned()),
            band: 0,
            rules,
            metadata: Metadata::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{EvaluationContext, ProcessContext};
    use crate::decision::TraceId;
    use crate::evaluate::{Evaluator, Subject};
    use crate::facts::{
        ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
    };
    use crate::mode::{Connectivity, DeviceState, SessionKind};
    use crate::model::{
        Mode, ObjectType, Policy, PolicyDocument, PolicyId, PolicySettings, PrecedenceModel,
        TrustMode, TrustSourceDirective,
    };
    use crate::schema;
    use palisade_core::path::VolumeMap;
    use proptest::prelude::*;

    fn build_policy_with_lolbin_and_relaxations(
        precedence_model: PrecedenceModel,
        include_allow_publisher: bool,
        include_ignore: bool,
        include_trust: bool,
    ) -> crate::validate::ValidatedPolicy {
        let pack = LolbinPack::builtin();
        let lolbin_rs = pack.to_mandatory_rule_set(&BTreeMap::new());
        let mut rule_sets = vec![lolbin_rs];
        let mut refs = vec![rule_sets[0].id];

        let mut custom_rules = Vec::new();
        if include_allow_publisher {
            custom_rules.push(Rule {
                id: RuleId::from(stable_uuid(0x820, 1)),
                display_id: None,
                name: "Allow OS Vendor Publisher".to_owned(),
                description: None,
                enabled: true,
                activates_at: None,
                expires_at: None,
                on_expire: OnExpire::default(),
                object_types: Vec::new(),
                match_: crit(Field::SignerPublisher, Operator::Equals, &["OS Vendor"]),
                catch_all: false,
                attribute: false,
                action: Action::Allow {},
                effects: Effects::default(),
                order: Some(100_001),
                priority: Some(1000),
                enforcement_override: EnforcementOverride::Inherit,
                scope: None,
                metadata: RuleMetadata::default(),
            });
        }
        if include_ignore {
            custom_rules.push(Rule {
                id: RuleId::from(stable_uuid(0x820, 2)),
                display_id: None,
                name: "Exclude msbuild".to_owned(),
                description: None,
                enabled: true,
                activates_at: None,
                expires_at: None,
                on_expire: OnExpire::default(),
                object_types: vec![ObjectType::Library, ObjectType::Installer],
                match_: crit(
                    Field::MetaOriginalFilename,
                    Operator::Equals,
                    &["MSBuild.exe"],
                ),
                catch_all: false,
                attribute: false,
                action: Action::Ignore {},
                effects: Effects::default(),
                order: Some(100_002),
                priority: Some(2000),
                enforcement_override: EnforcementOverride::Inherit,
                scope: None,
                metadata: RuleMetadata::default(),
            });
        }
        if include_trust {
            custom_rules.push(Rule {
                id: RuleId::from(stable_uuid(0x820, 3)),
                display_id: None,
                name: "Trust OS Vendor".to_owned(),
                description: None,
                enabled: true,
                activates_at: None,
                expires_at: None,
                on_expire: OnExpire::default(),
                object_types: vec![ObjectType::Executable],
                match_: crit(Field::SignerPublisher, Operator::Equals, &["OS Vendor"]),
                catch_all: false,
                attribute: false,
                action: Action::TrustSource(TrustSourceDirective {
                    mode: TrustMode::Direct,
                    scope_paths: vec![r"C:\Windows".to_owned()],
                    tag_output: false,
                }),
                effects: Effects::default(),
                order: Some(100_003),
                priority: Some(3000),
                enforcement_override: EnforcementOverride::Inherit,
                scope: None,
                metadata: RuleMetadata::default(),
            });
        }
        if !custom_rules.is_empty() {
            let custom_id = RuleSetId::from(stable_uuid(0x821, 1));
            refs.push(custom_id);
            rule_sets.push(RuleSet {
                id: custom_id,
                name: "Custom Relaxations".to_owned(),
                description: None,
                version: None,
                kind: RuleSetKind::Mixed,
                mandatory: false,
                os: Os::Windows,
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                rules: custom_rules,
                metadata: Metadata::default(),
            });
        }

        let mut doc = PolicyDocument {
            schema_version: schema::CURRENT,
            policy: Policy {
                id: PolicyId::from(stable_uuid(0x822, 1)),
                name: "LOLBin Precedence Invariant Test".to_owned(),
                description: None,
                revision: 1,
                precedence_model,
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: PolicySettings::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: refs,
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Metadata::default(),
            },
            rule_sets,
        };
        if precedence_model == PrecedenceModel::FirstMatch {
            for (i, r) in doc.rule_sets[0].rules.iter_mut().enumerate() {
                r.order = Some(1000 + u32::try_from(i).unwrap());
            }
        }
        if precedence_model == PrecedenceModel::Priority {
            for r in &mut doc.rule_sets[0].rules {
                r.priority = Some(1);
            }
        }
        doc.validate().expect("policy must validate")
    }

    #[test]
    fn lolbin_pack_has_all_6_subpacks_and_version_caps_work() {
        let pack = LolbinPack::builtin();
        assert_eq!(pack.sub_packs.len(), 6);
        assert_eq!(pack.applied_versions().len(), 7);

        let policy =
            build_policy_with_lolbin_and_relaxations(PrecedenceModel::DenyWins, true, false, false);
        let eval = Evaluator::new(&policy).expect("compiles");
        let vars = PathVariables::new();
        let ctx = EvaluationContext::new();
        let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
        signer.publisher = Some("OS Vendor".to_owned());

        // Legacy bginfo 4.21 is blocked; newer 4.28 is allowed by publisher rule.
        let old_bg = ObjectFacts::new()
            .with(Field::MetaOriginalFilename, "Bginfo.exe")
            .with(Field::MetaFileVersion, "4.21.0.0")
            .with_signers(vec![signer.clone()]);
        assert!(
            eval.evaluate(
                &Subject {
                    object_type: ObjectType::Executable,
                    facts: &old_bg,
                    variables: &vars,
                    context: &ctx,
                },
                TraceId([0; 16]),
            )
            .outcome()
            .stops()
        );

        let new_bg = ObjectFacts::new()
            .with(Field::MetaOriginalFilename, "Bginfo.exe")
            .with(Field::MetaFileVersion, "4.28.0.0")
            .with_signers(vec![signer.clone()]);
        assert!(
            !eval
                .evaluate(
                    &Subject {
                        object_type: ObjectType::Executable,
                        facts: &new_bg,
                        variables: &vars,
                        context: &ctx,
                    },
                    TraceId([0; 16]),
                )
                .outcome()
                .stops()
        );

        // Legacy cscript 5.812.10240.0 blocked; newer 5.812.19041.1 allowed.
        let old_cs = ObjectFacts::new()
            .with(Field::MetaOriginalFilename, "cscript.exe")
            .with(Field::MetaFileVersion, "5.812.10240.0")
            .with_signers(vec![signer.clone()]);
        assert!(
            eval.evaluate(
                &Subject {
                    object_type: ObjectType::Executable,
                    facts: &old_cs,
                    variables: &vars,
                    context: &ctx,
                },
                TraceId([0; 16]),
            )
            .outcome()
            .stops()
        );
        let new_cs = ObjectFacts::new()
            .with(Field::MetaOriginalFilename, "cscript.exe")
            .with(Field::MetaFileVersion, "5.812.19041.1")
            .with_signers(vec![signer]);
        assert!(
            !eval
                .evaluate(
                    &Subject {
                        object_type: ObjectType::Executable,
                        facts: &new_cs,
                        variables: &vars,
                        context: &ctx,
                    },
                    TraceId([0; 16]),
                )
                .outcome()
                .stops()
        );
    }

    #[test]
    fn blocklist_always_wins_over_allow_trust_ignore_and_override_sessions() {
        let models = [
            PrecedenceModel::DenyWins,
            PrecedenceModel::AllowWins,
            PrecedenceModel::Specificity,
            PrecedenceModel::FirstMatch,
            PrecedenceModel::Priority,
        ];
        let vars = PathVariables::new();
        let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
        signer.publisher = Some("OS Vendor".to_owned());
        let msbuild_facts = ObjectFacts::new()
            .with(Field::MetaOriginalFilename, "MSBuild.exe")
            .with_path(PathFact::new(
                r"C:\Windows\DotNet\Framework64\v4.0.30319\MSBuild.exe",
                &VolumeMap::default(),
            ))
            .with_signers(vec![signer]);
        let ctx = EvaluationContext::new();

        for model in models {
            let policy = build_policy_with_lolbin_and_relaxations(model, true, true, true);
            let eval = Evaluator::new(&policy).expect("compiles");

            // Normal enforce, audit override session, and full-bypass OTP session must ALL block!
            for session in [
                None,
                Some(SessionKind::Audit),
                Some(SessionKind::FullBypass),
            ] {
                let state = DeviceState {
                    mode: Mode::Enforce,
                    connectivity: Connectivity::Connected,
                    session,
                    lockdown: false,
                };
                let d = eval
                    .evaluate_in(
                        &Subject {
                            object_type: ObjectType::Executable,
                            facts: &msbuild_facts,
                            variables: &vars,
                            context: &ctx,
                        },
                        &state,
                        TraceId([0; 16]),
                    )
                    .expect("enforcing policy must emit a decision");
                assert!(
                    d.outcome().stops(),
                    "LOLBin msbuild MUST stay blocked under model={model:?}, session={session:?} -> {d:?}"
                );
            }
        }
    }

    proptest! {
        #[test]
        fn proptest_mandatory_lolbin_always_beats_any_relaxation_combo(
            model_idx in 0usize..5,
            allow in any::<bool>(),
            ignore in any::<bool>(),
            trust in any::<bool>(),
            override_kind in 0u8..3,
            v2_flag in prop::sample::select(vec!["-v 2", "-ver 2", "-Version 2.0", "/v 2"]),
        ) {
            let models = [
                PrecedenceModel::DenyWins,
                PrecedenceModel::AllowWins,
                PrecedenceModel::Specificity,
                PrecedenceModel::FirstMatch,
                PrecedenceModel::Priority,
            ];
            let policy = build_policy_with_lolbin_and_relaxations(models[model_idx], allow, ignore, trust);
            let eval = Evaluator::new(&policy).unwrap();
            let vars = PathVariables::new();
            let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
            signer.publisher = Some("OS Vendor".to_owned());
            let ps_facts = ObjectFacts::new()
                .with(Field::MetaOriginalFilename, "PowerShell.EXE")
                .with_signers(vec![signer]);
            let mut ctx = EvaluationContext::new();
            ctx.process = ProcessContext::with_command_line(format!("powershell.exe {v2_flag} -c 1"));
            let session = match override_kind {
                1 => Some(SessionKind::Audit),
                2 => Some(SessionKind::FullBypass),
                _ => None,
            };
            let state = DeviceState {
                mode: Mode::Enforce,
                connectivity: Connectivity::Connected,
                session,
                lockdown: false,
            };
            let d = eval
                .evaluate_in(
                    &Subject {
                        object_type: ObjectType::Executable,
                        facts: &ps_facts,
                        variables: &vars,
                        context: &ctx,
                    },
                    &state,
                    TraceId([0; 16]),
                )
                .expect("enforcing policy must emit a decision");
            prop_assert!(d.outcome().stops());
        }
    }
}
