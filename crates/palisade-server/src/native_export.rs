//! Server-side OS-native policy export backends (MDM CSP SyncML, Group Policy
//! single-format layout, offline air-gapped ZIP/directory bundles) and fleet
//! reconciliation engine (#89, #91).
//!
//! Pure, database-free module (`#![forbid(unsafe_code)]`) so callers can export
//! compiled [`MultiPolicyPlan`] artefacts and reconcile endpoint telemetry
//! without coupling to HTTP routes or schema migrations.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use palisade_core::Guid;
use palisade_core::codeintegrity::{
    LEGACY_ENTERPRISE_POLICY_TYPE_ID, RuleOption, VersionEx, is_inbox_policy_guid,
};
use palisade_policy::native::ci::bin::compile_cip;
use palisade_policy::native::ci::ir::{CiPolicy, PolicyFormat, PolicyType};
use palisade_policy::native::ci::multi::{
    LEGACY_POLICY_FILENAME, MultiPolicyPlan, PolicyUnitRole, strip_allow_all_rules,
};
use palisade_policy::native::ci::xml::{XmlEmitOptions, emit_xml, merge_policies};
use palisade_policy::native::lint::MDM_MAX_PAYLOAD_BYTES;
use palisade_policy::native::os_ids::{
    MDM_APPCONTROL_POLICIES_URI, MDM_RULECOLL_RESTRICTIONS_URI, OS_ACTIVE_CI_DIR,
    OS_LEGACY_SIPOLICY_PATH, OS_POLICY_TOOL_EXE,
};
use palisade_policy::native::rulecoll::{
    RuleCollectionPolicy, emit_fragment, emit_xml as emit_rulecoll_xml,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Operator warning surfaced alongside all MDM CSP exports (#89).
pub const MDM_UNENROLMENT_WARNING: &str = "WARNING: MDM unenrolment removes all OS code integrity policies that MDM did not itself deploy; plan migration windows accordingly.";

/// SyncML command verb for MDM CSP operations (#89).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMlVerb {
    /// `<Add>` a new policy node.
    Add,
    /// `<Replace>` an existing policy node.
    Replace,
    /// `<Delete>` a deployed policy node.
    Delete,
}

impl SyncMlVerb {
    const fn xml_tag(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Replace => "Replace",
            Self::Delete => "Delete",
        }
    }
}

/// One MDM custom OMA-URI payload definition (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmOmaUriEntry {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Unit name.
    pub unit_name: String,
    /// Target OMA-URI (`./Vendor/MSFT/ApplicationControl/Policies/{GUID}/Policy`).
    pub oma_uri: String,
    /// SyncML command verb.
    pub verb: SyncMlVerb,
    /// Base64-encoded binary `.cip` payload (empty for `Delete`).
    pub base64_payload: String,
    /// Raw binary byte length.
    pub raw_bytes: usize,
    /// Lowercase SHA-256 hex digest of raw binary bytes.
    pub sha256: String,
}

/// Generated MDM CSP SyncML bundle (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmSyncMlBundle {
    /// Complete SyncML XML document.
    pub syncml_xml: String,
    /// Individual OMA-URI definitions for MDM consoles.
    pub entries: Vec<MdmOmaUriEntry>,
    /// Mandatory operational warning regarding MDM unenrolment.
    pub warning: String,
}

/// Decoded MDM ApplicationControl CSP state triple (`IsAuthorized`, `IsDeployed`, `IsEffective`, #89).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmPolicyState {
    /// `IsAuthorized` CSP node.
    pub is_authorized: bool,
    /// `IsDeployed` CSP node.
    pub is_deployed: bool,
    /// `IsEffective` CSP node.
    pub is_effective: bool,
}

/// Interpreted effective state from the MDM state matrix (#89).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MdmEffectiveState {
    /// `TTT`: policy is active and running.
    Running,
    /// `TTF`: policy is deployed and authorized; reboot needed to take effect.
    RebootNeededToActivate,
    /// `TFT`: policy was removed; reboot needed to unload.
    RebootNeededToUnload,
    /// Any other combination is unexpected and requires an operator alert.
    UnexpectedAlert,
}

impl MdmPolicyState {
    /// Evaluates the MDM `IsAuthorized`/`IsDeployed`/`IsEffective` matrix (#89).
    #[must_use]
    pub const fn interpret(self) -> MdmEffectiveState {
        match (self.is_authorized, self.is_deployed, self.is_effective) {
            (true, true, true) => MdmEffectiveState::Running,
            (true, true, false) => MdmEffectiveState::RebootNeededToActivate,
            (true, false, true) => MdmEffectiveState::RebootNeededToUnload,
            _ => MdmEffectiveState::UnexpectedAlert,
        }
    }
}

/// Group Policy (GPO) deployment bundle layout (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpoDeploymentBundle {
    /// Folded single-policy legacy `SiPolicy.p7b` binary bytes.
    pub sipolicy_p7b: Vec<u8>,
    /// Canonical XML of the folded legacy policy.
    pub sipolicy_xml: String,
    /// Lowercase SHA-256 hex digest of `sipolicy_p7b`.
    pub sha256: String,
    /// Configured UNC or local policy path referenced by the GPO administrative template.
    pub gpo_policy_path: String,
    /// Administrative template setting identifier.
    pub admx_setting_path: String,
    /// Whether Application Identity service auto-start GPO setting is included.
    pub appid_service_auto_start: bool,
    /// Whether memory integrity (HVCI) UEFI-lock GPO setting is enabled.
    pub enable_hvci_uefi_lock: bool,
    /// Optional legacy rule-collection XML included for GPO import.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rulecoll_xml: Option<String>,
    /// PowerShell script applying or staging the GPO policy file.
    pub deploy_script_ps1: String,
    /// Group Policy single-format deployments always require a reboot.
    pub requires_reboot: bool,
}

/// One entry inside an offline air-gapped export `manifest.json` (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportManifestUnit {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Base policy GUID.
    pub base_policy_id: Guid,
    /// Unit name.
    pub name: String,
    /// Version string (`major.minor.build.revision`).
    pub version: VersionEx,
    /// Relative path of the binary `.cip` / `.p7b` file in the bundle.
    pub binary_file: String,
    /// Relative path of the canonical `.xml` file in the bundle.
    pub xml_file: String,
    /// Lowercase SHA-256 hex digest of the binary file.
    pub binary_sha256: String,
    /// Lowercase SHA-256 hex digest of the XML file.
    pub xml_sha256: String,
    /// Whether the unit is signed.
    pub signed: bool,
    /// Whether activating this unit requires a reboot.
    pub requires_reboot: bool,
}

/// Top-level `manifest.json` embedded in every offline export bundle (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportManifest {
    /// Export schema version (`1`).
    pub schema_version: u32,
    /// Target OS profile name.
    pub target_profile: String,
    /// Exported policy units.
    pub units: Vec<ExportManifestUnit>,
    /// Optional relative path to companion legacy rule-collection XML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rulecoll_file: Option<String>,
    /// True if any unit requires a reboot.
    pub requires_reboot: bool,
    /// Coexistence note for third-party software distribution tools.
    pub coexistence_note: String,
}

/// Complete offline air-gapped export bundle (in-memory files ready to write
/// to a directory or compress into a standard `.zip` archive, #89).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineExportBundle {
    /// Structured manifest (also serialized into `files["manifest.json"]`).
    pub manifest: ExportManifest,
    /// Ordered relative path -> file bytes map.
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Error returned by export generators (#89).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportError {
    /// Plan contains no policy units to export.
    EmptyPlan,
    /// MDM payload exceeded the 350,000-byte CSP limit.
    MdmPayloadTooLarge {
        /// Offending unit name.
        unit_name: String,
        /// Compiled payload byte length.
        size_bytes: usize,
    },
    /// Policy compilation, XML emission, or merge failed.
    Compile(String),
    /// Unsafe or invalid export path or filename.
    InvalidPath(String),
    /// Filesystem write error.
    Io(String),
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPlan => f.write_str("cannot export an empty MultiPolicyPlan"),
            Self::MdmPayloadTooLarge {
                unit_name,
                size_bytes,
            } => write!(
                f,
                "MDM payload for unit `{unit_name}` is {size_bytes} bytes, exceeding the {MDM_MAX_PAYLOAD_BYTES}-byte limit; split into supplementals"
            ),
            Self::Compile(msg) => write!(f, "export compilation error: {msg}"),
            Self::InvalidPath(msg) => write!(f, "invalid export path: {msg}"),
            Self::Io(msg) => write!(f, "export I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ExportError {}

/// Generates an MDM ApplicationControl CSP SyncML bundle for `plan` (#89).
///
/// Enforces the 350,000-byte MDM payload size cap on every unit and supports
/// optional pre-signed binaries via `prebuilt_binaries`.
pub fn generate_mdm_syncml(
    plan: &MultiPolicyPlan,
    verb: SyncMlVerb,
    prebuilt_binaries: &BTreeMap<Guid, Vec<u8>>,
    rulecoll: Option<&RuleCollectionPolicy>,
) -> Result<MdmSyncMlBundle, ExportError> {
    if plan.units.is_empty() {
        return Err(ExportError::EmptyPlan);
    }

    let mut entries = Vec::with_capacity(plan.units.len());
    let mut xml = String::from("<SyncBody>\n");
    let mut cmd_id = 1_u32;

    for unit in &plan.units {
        let pid = unit.policy.policy_id;
        let guid_bare = format_guid_bare_upper(pid);
        let oma_uri = format!("{MDM_APPCONTROL_POLICIES_URI}/{guid_bare}/Policy");

        let (raw_bytes, b64, sha) = if verb == SyncMlVerb::Delete {
            (0, String::new(), String::new())
        } else {
            let bytes = if let Some(pre) = prebuilt_binaries.get(&pid) {
                pre.clone()
            } else {
                compile_cip(&unit.policy).map_err(|e| ExportError::Compile(e.to_string()))?
            };
            if bytes.len() > MDM_MAX_PAYLOAD_BYTES {
                return Err(ExportError::MdmPayloadTooLarge {
                    unit_name: unit.name.clone(),
                    size_bytes: bytes.len(),
                });
            }
            let sha = sha256_lower(&bytes);
            let b64 = BASE64_STANDARD.encode(&bytes);
            (bytes.len(), b64, sha)
        };

        let tag = verb.xml_tag();
        xml.push_str(&format!("  <{tag}>\n"));
        xml.push_str(&format!("    <CmdID>{cmd_id}</CmdID>\n"));
        xml.push_str("    <Item>\n");
        xml.push_str(&format!(
            "      <Target><LocURI>{}</LocURI></Target>\n",
            xml_escape(&oma_uri)
        ));
        if verb != SyncMlVerb::Delete {
            xml.push_str("      <Meta><Format xmlns=\"syncml:metinf\">b64</Format></Meta>\n");
            xml.push_str(&format!("      <Data>{b64}</Data>\n"));
        }
        xml.push_str("    </Item>\n");
        xml.push_str(&format!("  </{tag}>\n"));
        cmd_id = cmd_id.saturating_add(1);

        entries.push(MdmOmaUriEntry {
            policy_id: pid,
            unit_name: unit.name.clone(),
            oma_uri,
            verb,
            base64_payload: b64,
            raw_bytes,
            sha256: sha,
        });
    }

    // Optional legacy rule-collection CSP nodes (one <RuleCollection> per node)
    if let Some(rc) = rulecoll {
        let grouping = format_guid_bare_upper(plan.units[0].policy.policy_id);
        for col in &rc.collections {
            let frag = emit_fragment(col).map_err(|e| ExportError::Compile(e.to_string()))?;
            let col_uri = format!(
                "{MDM_RULECOLL_RESTRICTIONS_URI}/{grouping}/{}/Policy",
                col.collection_type.as_xml()
            );
            let tag = verb.xml_tag();
            xml.push_str(&format!("  <{tag}>\n"));
            xml.push_str(&format!("    <CmdID>{cmd_id}</CmdID>\n"));
            xml.push_str("    <Item>\n");
            xml.push_str(&format!(
                "      <Target><LocURI>{}</LocURI></Target>\n",
                xml_escape(&col_uri)
            ));
            if verb != SyncMlVerb::Delete {
                xml.push_str("      <Meta><Format xmlns=\"syncml:metinf\">chr</Format></Meta>\n");
                xml.push_str(&format!("      <Data>{}</Data>\n", xml_escape(&frag)));
            }
            xml.push_str("    </Item>\n");
            xml.push_str(&format!("  </{tag}>\n"));
            cmd_id = cmd_id.saturating_add(1);
        }
    }

    xml.push_str("</SyncBody>\n");

    Ok(MdmSyncMlBundle {
        syncml_xml: xml,
        entries,
        warning: MDM_UNENROLMENT_WARNING.to_owned(),
    })
}

/// Generates a Group Policy single-format (`SiPolicy.p7b`) deployment bundle (#89).
///
/// Folds all units in `plan` into one legacy `SingleLegacy` policy (stripping
/// allow-all rules from blocklist bases before merging into allowlist bases).
pub fn generate_gpo_bundle(
    plan: &MultiPolicyPlan,
    gpo_policy_path: impl Into<String>,
    enable_hvci_uefi_lock: bool,
    rulecoll: Option<&RuleCollectionPolicy>,
) -> Result<GpoDeploymentBundle, ExportError> {
    if plan.units.is_empty() {
        return Err(ExportError::EmptyPlan);
    }

    let has_allowlist_base = plan
        .units
        .iter()
        .any(|u| u.role == PolicyUnitRole::AllowlistBase);

    let mut policies_to_merge: Vec<CiPolicy> = Vec::with_capacity(plan.units.len());
    for unit in &plan.units {
        let mut pol = unit.policy.clone();
        if has_allowlist_base && unit.role == PolicyUnitRole::BlocklistBase {
            strip_allow_all_rules(&mut pol);
        }
        policies_to_merge.push(pol);
    }

    let mut folded =
        merge_policies(&policies_to_merge).map_err(|e| ExportError::Compile(e.to_string()))?;
    folded.format = PolicyFormat::SingleLegacy;
    folded.policy_type = PolicyType::Base;
    folded.policy_id = LEGACY_ENTERPRISE_POLICY_TYPE_ID;
    folded.base_policy_id = LEGACY_ENTERPRISE_POLICY_TYPE_ID;
    folded.legacy_policy_type_id = Some(LEGACY_ENTERPRISE_POLICY_TYPE_ID);
    folded
        .options
        .remove(&RuleOption::EnabledAllowSupplementalPolicies);

    let xml_bytes = emit_xml(&folded, &XmlEmitOptions::default())
        .map_err(|e| ExportError::Compile(e.to_string()))?;
    let sipolicy_xml =
        String::from_utf8(xml_bytes).map_err(|e| ExportError::Compile(e.to_string()))?;
    let sipolicy_p7b = compile_cip(&folded).map_err(|e| ExportError::Compile(e.to_string()))?;
    let sha256 = sha256_lower(&sipolicy_p7b);

    let gpo_policy_path = gpo_policy_path.into();
    validate_gpo_policy_path(&gpo_policy_path)?;
    let rulecoll_xml = match rulecoll {
        Some(rc) => Some(emit_rulecoll_xml(rc).map_err(|e| ExportError::Compile(e.to_string()))?),
        None => None,
    };

    let deploy_script_ps1 = format!(
        concat!(
            "# Palisade GPO Single-Format Deployment Script (reboot required)\n",
            "$ErrorActionPreference = 'Stop'\n",
            "$SourceBin = Join-Path $PSScriptRoot '{legacy_name}'\n",
            "$DestPath = '{dest}'\n",
            "Copy-Item -LiteralPath $SourceBin -Destination $DestPath -Force\n",
            "Write-Host 'Staged single-format code integrity policy; reboot required to activate.'\n"
        ),
        legacy_name = LEGACY_POLICY_FILENAME,
        dest = gpo_policy_path.replace('\'', "''"),
    );

    Ok(GpoDeploymentBundle {
        sipolicy_p7b,
        sipolicy_xml,
        sha256,
        gpo_policy_path,
        admx_setting_path:
            "Computer Configuration\\Administrative Templates\\System\\Device Guard\\Deploy Code Integrity Policy"
                .to_owned(),
        appid_service_auto_start: true,
        enable_hvci_uefi_lock,
        rulecoll_xml,
        deploy_script_ps1,
        requires_reboot: true,
    })
}

/// Generates an offline air-gapped export bundle containing every unit's `.cip`
/// and `.xml`, optional rule-collection XML, `manifest.json`, `deploy.ps1`,
/// `rollback.ps1`, and `RECOVERY-RUNBOOK.md` (#89).
pub fn generate_offline_bundle(
    plan: &MultiPolicyPlan,
    prebuilt_binaries: &BTreeMap<Guid, Vec<u8>>,
    rulecoll: Option<&RuleCollectionPolicy>,
    recovery_runbook_markdown: Option<&str>,
) -> Result<OfflineExportBundle, ExportError> {
    if plan.units.is_empty() {
        return Err(ExportError::EmptyPlan);
    }

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut manifest_units = Vec::with_capacity(plan.units.len());

    for unit in &plan.units {
        validate_unit_filename(&unit.filename)?;
        let pid = unit.policy.policy_id;
        let bin_bytes = if let Some(pre) = prebuilt_binaries.get(&pid) {
            pre.clone()
        } else {
            compile_cip(&unit.policy).map_err(|e| ExportError::Compile(e.to_string()))?
        };
        let xml_bytes = emit_xml(&unit.policy, &XmlEmitOptions::default())
            .map_err(|e| ExportError::Compile(e.to_string()))?;

        let bin_rel = format!("policies/{}", unit.filename);
        let xml_rel = format!(
            "policies/{}.xml",
            unit.filename
                .trim_end_matches(".cip")
                .trim_end_matches(".p7b")
        );
        validate_bundle_rel_path(&bin_rel)?;
        validate_bundle_rel_path(&xml_rel)?;

        manifest_units.push(ExportManifestUnit {
            policy_id: pid,
            base_policy_id: unit.policy.base_policy_id,
            name: unit.name.clone(),
            version: unit.policy.version,
            binary_file: bin_rel.clone(),
            xml_file: xml_rel.clone(),
            binary_sha256: sha256_lower(&bin_bytes),
            xml_sha256: sha256_lower(&xml_bytes),
            signed: unit.signed,
            requires_reboot: unit.requires_reboot,
        });

        files.insert(bin_rel, bin_bytes);
        files.insert(xml_rel, xml_bytes);
    }

    let rulecoll_file = if let Some(rc) = rulecoll {
        let rc_xml = emit_rulecoll_xml(rc).map_err(|e| ExportError::Compile(e.to_string()))?;
        files.insert("rulecoll.xml".to_owned(), rc_xml.into_bytes());
        Some("rulecoll.xml".to_owned())
    } else {
        None
    };

    let manifest = ExportManifest {
        schema_version: 1,
        target_profile: plan.target.name.clone(),
        units: manifest_units,
        rulecoll_file,
        requires_reboot: plan.requires_reboot,
        coexistence_note: "Palisade assigns a dedicated PolicyID namespace so third-party software distribution tools can coexist without GUID collisions.".to_owned(),
    };

    let manifest_json =
        serde_json::to_vec_pretty(&manifest).map_err(|e| ExportError::Compile(e.to_string()))?;
    files.insert("manifest.json".to_owned(), manifest_json);

    let deploy_ps1 = format!(
        concat!(
            "# Palisade Offline Air-Gapped Native Policy Deploy Script\n",
            "$ErrorActionPreference = 'Stop'\n",
            "$Manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') -Raw | ConvertFrom-Json\n",
            "foreach ($u in $Manifest.units) {{\n",
            "    $src = Join-Path $PSScriptRoot $u.binary_file\n",
            "    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $src).Hash.ToLowerInvariant()\n",
            "    if ($actual -ne $u.binary_sha256) {{ throw \"SHA-256 mismatch for $($u.binary_file)\" }}\n",
            "    if (Get-Command '{policy_tool}' -ErrorAction SilentlyContinue) {{\n",
            "        & '{policy_tool}' --update-policy $src --json | Out-Null\n",
            "    }} else {{\n",
            "        $destDir = '{active_dir}'\n",
            "        New-Item -ItemType Directory -Path $destDir -Force | Out-Null\n",
            "        Copy-Item -LiteralPath $src -Destination (Join-Path $destDir (Split-Path $src -Leaf)) -Force\n",
            "    }}\n",
            "}}\n"
        ),
        policy_tool = OS_POLICY_TOOL_EXE,
        active_dir = OS_ACTIVE_CI_DIR,
    );
    files.insert("deploy.ps1".to_owned(), deploy_ps1.into_bytes());

    let rollback_ps1 = format!(
        concat!(
            "# Palisade Offline Native Policy Rollback Script (unsigned units only)\n",
            "$ErrorActionPreference = 'Stop'\n",
            "$Manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') -Raw | ConvertFrom-Json\n",
            "foreach ($u in $Manifest.units) {{\n",
            "    if ($u.signed) {{ Write-Warning \"Signed unit $($u.policy_id) requires the signed retirement sequence.\"; continue }}\n",
            "    if (Get-Command '{policy_tool}' -ErrorAction SilentlyContinue) {{\n",
            "        & '{policy_tool}' --remove-policy $u.policy_id --json | Out-Null\n",
            "    }} else {{\n",
            "        $p = Join-Path '{active_dir}' (Split-Path $u.binary_file -Leaf)\n",
            "        if (Test-Path -LiteralPath $p) {{ Remove-Item -LiteralPath $p -Force }}\n",
            "        if (Test-Path -LiteralPath '{legacy_path}') {{ Remove-Item -LiteralPath '{legacy_path}' -Force }}\n",
            "    }}\n",
            "}}\n"
        ),
        policy_tool = OS_POLICY_TOOL_EXE,
        active_dir = OS_ACTIVE_CI_DIR,
        legacy_path = OS_LEGACY_SIPOLICY_PATH,
    );
    files.insert("rollback.ps1".to_owned(), rollback_ps1.into_bytes());

    let runbook = recovery_runbook_markdown.unwrap_or(
        "# Palisade Native Policy Boot-Stop Recovery\n\nSee docs/runbooks/native-ci-recovery.md for WinRE recovery, unsigned vs signed policy removal, and disk encryption recovery prerequisites.\n",
    );
    files.insert(
        "RECOVERY-RUNBOOK.md".to_owned(),
        runbook.as_bytes().to_vec(),
    );

    Ok(OfflineExportBundle { manifest, files })
}

/// Validates a GPO policy path before interpolating it into a PowerShell
/// single-quoted literal. Rejects empty paths, control characters (including
/// NUL and newlines), Unicode line/paragraph separators, and Unicode
/// curly-quote single-quote delimiters (`\u{2018}`–`\u{201B}`) that Windows
/// PowerShell interprets as string terminators.
fn validate_gpo_policy_path(path: &str) -> Result<(), ExportError> {
    if path.trim().is_empty() {
        return Err(ExportError::InvalidPath(
            "gpo_policy_path must not be empty".to_owned(),
        ));
    }
    for ch in path.chars() {
        if ch.is_control() || matches!(ch, '\u{2018}'..='\u{201B}' | '\u{2028}' | '\u{2029}') {
            return Err(ExportError::InvalidPath(format!(
                "gpo_policy_path contains disallowed character U+{:04X}",
                u32::from(ch)
            )));
        }
    }
    Ok(())
}

/// Validates that a policy unit filename is a strict single relative filename
/// component (no path separators, drive prefixes, control characters, `.` or `..`).
fn validate_unit_filename(filename: &str) -> Result<(), ExportError> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains(['/', '\\', ':'])
        || filename.chars().any(char::is_control)
    {
        return Err(ExportError::InvalidPath(format!(
            "unit filename `{filename}` must be a single safe filename component"
        )));
    }
    let mut comps = Path::new(filename).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(ExportError::InvalidPath(format!(
            "unit filename `{filename}` must be a single normal path component"
        )));
    }
    let stem = filename.trim_end_matches(".cip").trim_end_matches(".p7b");
    if stem.is_empty() || stem == "." || stem == ".." {
        return Err(ExportError::InvalidPath(format!(
            "unit filename `{filename}` has an invalid stem"
        )));
    }
    Ok(())
}

/// Validates that a bundle archive/directory relative path consists exclusively
/// of `Component::Normal` segments without backslashes, drive prefixes, empty
/// segments, or control characters.
fn validate_bundle_rel_path(rel_path: &str) -> Result<(), ExportError> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains(['\\', ':'])
        || rel_path.chars().any(char::is_control)
    {
        return Err(ExportError::InvalidPath(format!(
            "bundle path `{rel_path}` must be a clean relative path"
        )));
    }
    for segment in rel_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ExportError::InvalidPath(format!(
                "bundle path `{rel_path}` contains an invalid path segment"
            )));
        }
    }
    let mut count = 0usize;
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ExportError::InvalidPath(format!(
                "bundle path `{rel_path}` contains a non-normal path component"
            )));
        }
        count += 1;
    }
    if count == 0 {
        return Err(ExportError::InvalidPath(
            "bundle path must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// Writes an [`OfflineExportBundle`] to `output_dir` on disk (#89).
pub fn write_bundle_directory(
    bundle: &OfflineExportBundle,
    output_dir: &Path,
) -> Result<(), ExportError> {
    for rel_path in bundle.files.keys() {
        validate_bundle_rel_path(rel_path)?;
    }
    fs::create_dir_all(output_dir).map_err(|e| ExportError::Io(e.to_string()))?;
    for (rel_path, content) in &bundle.files {
        let mut full = output_dir.to_path_buf();
        for comp in Path::new(rel_path).components() {
            if let Component::Normal(seg) = comp {
                full.push(seg);
            } else {
                return Err(ExportError::InvalidPath(format!(
                    "bundle path `{rel_path}` contains a non-normal path component"
                )));
            }
        }
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| ExportError::Io(e.to_string()))?;
        }
        fs::write(&full, content).map_err(|e| ExportError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Packages an [`OfflineExportBundle`] into a standard PKZIP archive (Deflate
/// compression via `miniz_oxide` + IEEE CRC-32, #89).
pub fn build_zip_archive(bundle: &OfflineExportBundle) -> Result<Vec<u8>, ExportError> {
    for name in bundle.files.keys() {
        validate_bundle_rel_path(name)?;
    }
    let mut out = Vec::new();
    let mut central_dir = Vec::new();
    let mut entry_count = 0_u16;

    for (name, data) in &bundle.files {
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let compressed = miniz_oxide::deflate::compress_to_vec(data, 6);
        let (method, payload): (u16, &[u8]) = if compressed.len() < data.len() {
            (8, &compressed)
        } else {
            (0, data)
        };

        let local_offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let comp_len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let uncomp_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let name_len = u16::try_from(name_bytes.len()).unwrap_or(u16::MAX);

        // Local file header (PK\x03\x04)
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0_u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload);

        // Central directory header (PK\x01\x02)
        central_dir.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central_dir.extend_from_slice(&20_u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&method.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&comp_len.to_le_bytes());
        central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // extra
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // comment
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // int attrs
        central_dir.extend_from_slice(&0_u32.to_le_bytes()); // ext attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);

        entry_count = entry_count.saturating_add(1);
    }

    let cd_offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
    let cd_size = u32::try_from(central_dir.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&central_dir);

    // End of central directory record (PK\x05\x06)
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0_u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // comment len

    Ok(out)
}

// ---------------------------------------------------------------------------
// Server-side fleet reconciliation & rollout health gate (#89, #91)
// ---------------------------------------------------------------------------

/// One policy reported by an endpoint during check-in (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedEndpointPolicy {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Observed version.
    pub version: VersionEx,
    /// Lowercase SHA-256 hex digest of the raw binary.
    pub raw_sha256: String,
    /// True if an OS inbox/system policy.
    pub is_system_policy: bool,
    /// True if currently effective in kernel (false = pending reboot).
    pub is_effective: bool,
    /// OS activation status (`0` = OK).
    pub status: u32,
}

/// Telemetry report submitted by one endpoint for reconciliation (#89, #91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointReconcileReport {
    /// Endpoint host identifier.
    pub endpoint_id: String,
    /// Observed active policies on this endpoint.
    pub policies: Vec<ReportedEndpointPolicy>,
    /// True if the endpoint fell back to audit mode via Option 10.
    #[serde(default)]
    pub option10_audit_fallback: bool,
    /// Observed block events per 1,000 executions in the current soak window.
    #[serde(default)]
    pub block_rate_per_thousand: u32,
}

/// Per-endpoint reconciliation status (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointSyncState {
    /// All desired units match version, hash, and effective state.
    InSync,
    /// All units staged, waiting for reboot.
    PendingReboot,
    /// One or more desired units are missing.
    Missing,
    /// One or more units have a version mismatch.
    VersionMismatch,
    /// One or more units have a SHA-256 hash mismatch (drift/tamper).
    Drifted,
    /// One or more units reported non-zero activation failure status.
    Failed,
}

/// Fleet-wide reconciliation summary across all reporting endpoints (#89).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetReconciliationSummary {
    /// Per-endpoint sync states.
    pub endpoint_states: BTreeMap<String, EndpointSyncState>,
    /// Endpoints carrying unexpected foreign (non-Palisade, non-inbox) policies.
    pub endpoints_with_foreign_policies: Vec<String>,
    /// Count of endpoints in sync.
    pub in_sync_count: usize,
    /// Count of endpoints pending reboot.
    pub pending_reboot_count: usize,
    /// Count of endpoints with failures, drift, missing units, or version mismatches.
    pub attention_required_count: usize,
}

/// Reconciles `desired` plan against a slice of endpoint reports (#89).
#[must_use]
pub fn reconcile_fleet(
    desired: &MultiPolicyPlan,
    reports: &[EndpointReconcileReport],
) -> FleetReconciliationSummary {
    let desired_hashes: BTreeMap<Guid, (VersionEx, String)> = desired
        .units
        .iter()
        .map(|u| {
            let sha = compile_cip(&u.policy)
                .map(|b| sha256_lower(&b))
                .unwrap_or_default();
            (u.policy.policy_id, (u.policy.version, sha))
        })
        .collect();
    let desired_ids: BTreeSet<Guid> = desired_hashes.keys().copied().collect();

    let mut summary = FleetReconciliationSummary::default();

    for report in reports {
        let obs_map: BTreeMap<Guid, &ReportedEndpointPolicy> =
            report.policies.iter().map(|p| (p.policy_id, p)).collect();

        let mut state = EndpointSyncState::InSync;
        for (&pid, (want_ver, want_sha)) in &desired_hashes {
            match obs_map.get(&pid) {
                None => {
                    state = EndpointSyncState::Missing;
                    break;
                }
                Some(obs) if obs.status != 0 => {
                    state = EndpointSyncState::Failed;
                    break;
                }
                Some(obs) if obs.version != *want_ver => {
                    state = EndpointSyncState::VersionMismatch;
                    break;
                }
                Some(obs)
                    if !want_sha.is_empty()
                        && !obs.raw_sha256.is_empty()
                        && !obs.raw_sha256.eq_ignore_ascii_case(want_sha) =>
                {
                    state = EndpointSyncState::Drifted;
                    break;
                }
                Some(obs) if !obs.is_effective => {
                    state = EndpointSyncState::PendingReboot;
                }
                Some(_) => {}
            }
        }

        let has_foreign = report.policies.iter().any(|p| {
            !p.is_system_policy
                && !is_inbox_policy_guid(p.policy_id)
                && !desired_ids.contains(&p.policy_id)
        });
        if has_foreign {
            summary
                .endpoints_with_foreign_policies
                .push(report.endpoint_id.clone());
        }

        match state {
            EndpointSyncState::InSync => summary.in_sync_count += 1,
            EndpointSyncState::PendingReboot => summary.pending_reboot_count += 1,
            _ => summary.attention_required_count += 1,
        }
        summary
            .endpoint_states
            .insert(report.endpoint_id.clone(), state);
    }

    summary
}

/// Ring rollout health gate automatically pausing promotion on block-rate spikes,
/// activation failures (3100/3097/3110), or Option-10 audit fallbacks (#89, #91).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutHealthGate {
    /// Maximum allowed block rate per 1,000 executions before pausing rollout.
    pub max_block_rate_per_thousand: u32,
}

impl Default for RolloutHealthGate {
    fn default() -> Self {
        Self {
            max_block_rate_per_thousand: 25,
        }
    }
}

/// Decision returned by [`RolloutHealthGate::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutGateVerdict {
    /// True if the rollout should automatically pause.
    pub pause_rollout: bool,
    /// Reasons triggering the pause (empty when healthy).
    pub reasons: Vec<String>,
}

impl RolloutHealthGate {
    /// Evaluates endpoint telemetry in the active rollout ring.
    #[must_use]
    pub fn evaluate(&self, reports: &[EndpointReconcileReport]) -> RolloutGateVerdict {
        let mut reasons = Vec::new();
        for r in reports {
            if r.option10_audit_fallback {
                reasons.push(format!(
                    "endpoint `{}` fell back to audit mode via Option 10 (BootAuditOnFailure)",
                    r.endpoint_id
                ));
            }
            if r.block_rate_per_thousand > self.max_block_rate_per_thousand {
                reasons.push(format!(
                    "endpoint `{}` block rate ({}/1000) exceeded threshold ({}/1000)",
                    r.endpoint_id, r.block_rate_per_thousand, self.max_block_rate_per_thousand
                ));
            }
            for p in &r.policies {
                if p.status != 0 {
                    reasons.push(format!(
                        "endpoint `{}` reported activation failure status {} for policy {}",
                        r.endpoint_id,
                        p.status,
                        p.policy_id.to_braced_upper()
                    ));
                }
            }
        }
        RolloutGateVerdict {
            pause_rollout: !reasons.is_empty(),
            reasons,
        }
    }
}

fn format_guid_bare_upper(g: Guid) -> String {
    g.to_braced_upper()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_owned()
}

fn sha256_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

fn xml_escape(input: &str) -> String {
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

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::Mode;
    use palisade_policy::native::ci::bin::inspect_cip;
    use palisade_policy::native::ci::ir::deterministic_guid;
    use palisade_policy::native::ci::multi::{
        ActivePolicyBudget, PlanStrategy, PolicyUnit, PolicyUnitKind,
    };
    use palisade_policy::native::ci::translate::TargetProfile;

    fn sample_plan() -> MultiPolicyPlan {
        let gid = deterministic_guid("srv-export-base");
        let mut pol = CiPolicy::new_base(gid, "Server Export Base");
        pol.version = VersionEx::new(10, 2, 0, 1);
        pol.options.insert(RuleOption::EnabledUmci);
        pol.options.insert(RuleOption::EnabledUnsignedPolicy);
        pol.options.insert(RuleOption::EnabledUpdatePolicyNoReboot);

        let unit = PolicyUnit {
            kind: PolicyUnitKind::Base,
            role: PolicyUnitRole::AllowlistBase,
            name: "export-base".to_owned(),
            filename: PolicyUnit::canonical_filename(&pol),
            policy: pol,
            mode: Mode::Enforce,
            signed: false,
            requires_reboot: false,
            target_profile: TargetProfile::win11_24h2(),
        };
        MultiPolicyPlan {
            strategy: PlanStrategy::SingleBase,
            target: TargetProfile::win11_24h2(),
            units: vec![unit],
            slot_usage: ActivePolicyBudget::compute(1, 1, 0, None),
            diagnostics: vec![],
            requires_reboot: false,
        }
    }

    #[test]
    fn generates_mdm_syncml_and_interprets_state_matrix() {
        let plan = sample_plan();
        let mdm = generate_mdm_syncml(&plan, SyncMlVerb::Replace, &BTreeMap::new(), None).unwrap();
        assert_eq!(mdm.entries.len(), 1);
        assert!(
            mdm.entries[0]
                .oma_uri
                .starts_with(MDM_APPCONTROL_POLICIES_URI)
        );
        assert!(mdm.syncml_xml.contains("<Replace>"));
        assert!(mdm.warning.contains("MDM unenrolment"));

        // Delete verb omits payload
        let del = generate_mdm_syncml(&plan, SyncMlVerb::Delete, &BTreeMap::new(), None).unwrap();
        assert!(del.syncml_xml.contains("<Delete>"));
        assert!(del.entries[0].base64_payload.is_empty());

        // Oversized payload triggers MdmPayloadTooLarge
        let mut huge = BTreeMap::new();
        huge.insert(
            plan.units[0].policy.policy_id,
            vec![0_u8; MDM_MAX_PAYLOAD_BYTES + 1],
        );
        assert!(matches!(
            generate_mdm_syncml(&plan, SyncMlVerb::Add, &huge, None),
            Err(ExportError::MdmPayloadTooLarge { .. })
        ));

        // State matrix
        assert_eq!(
            MdmPolicyState {
                is_authorized: true,
                is_deployed: true,
                is_effective: true,
            }
            .interpret(),
            MdmEffectiveState::Running
        );
        assert_eq!(
            MdmPolicyState {
                is_authorized: true,
                is_deployed: true,
                is_effective: false,
            }
            .interpret(),
            MdmEffectiveState::RebootNeededToActivate
        );
        assert_eq!(
            MdmPolicyState {
                is_authorized: true,
                is_deployed: false,
                is_effective: true,
            }
            .interpret(),
            MdmEffectiveState::RebootNeededToUnload
        );
        assert_eq!(
            MdmPolicyState {
                is_authorized: false,
                is_deployed: true,
                is_effective: true,
            }
            .interpret(),
            MdmEffectiveState::UnexpectedAlert
        );
    }

    #[test]
    fn generates_gpo_and_offline_zip_bundles() {
        let plan = sample_plan();
        let gpo =
            generate_gpo_bundle(&plan, "\\\\corp.local\\SYSVOL\\SiPolicy.p7b", true, None).unwrap();
        assert!(gpo.requires_reboot);
        assert!(gpo.enable_hvci_uefi_lock);
        let fp = inspect_cip(&gpo.sipolicy_p7b).unwrap();
        assert_eq!(fp.policy_type_id, LEGACY_ENTERPRISE_POLICY_TYPE_ID);

        let offline = generate_offline_bundle(&plan, &BTreeMap::new(), None, None).unwrap();
        assert!(offline.files.contains_key("manifest.json"));
        assert!(offline.files.contains_key("deploy.ps1"));
        assert!(offline.files.contains_key("rollback.ps1"));
        assert!(offline.files.contains_key("RECOVERY-RUNBOOK.md"));

        let zip = build_zip_archive(&offline).unwrap();
        assert_eq!(&zip[..4], b"PK\x03\x04");
        assert!(zip.windows(4).any(|w| w == b"PK\x05\x06"));
    }

    #[test]
    fn rejects_unsafe_gpo_paths_and_bundle_traversal() {
        let plan = sample_plan();
        // Reject PowerShell Unicode curly-quote delimiters, NUL, newlines, and empty path.
        for bad in [
            "",
            "   ",
            "\\\\corp\\SYSVOL\\SiPolicy.p7b\0evil",
            "\\\\corp\\SYSVOL\\SiPolicy.p7b\nStart-Process calc",
            "\\\\corp\\SYSVOL\\bad\u{2018};whoami;.p7b",
            "\\\\corp\\SYSVOL\\bad\u{2019};whoami;.p7b",
            "\\\\corp\\SYSVOL\\bad\u{201A};whoami;.p7b",
            "\\\\corp\\SYSVOL\\bad\u{201B};whoami;.p7b",
        ] {
            assert!(
                matches!(
                    generate_gpo_bundle(&plan, bad, false, None),
                    Err(ExportError::InvalidPath(_))
                ),
                "expected InvalidPath for {bad:?}"
            );
        }

        // Reject unsafe unit filenames in generate_offline_bundle.
        for bad_name in [
            "../escape.cip",
            "/etc/passwd",
            "sub\\evil.cip",
            "..",
            ".cip",
        ] {
            let mut bad_plan = sample_plan();
            bad_plan.units[0].filename = bad_name.to_owned();
            assert!(
                matches!(
                    generate_offline_bundle(&bad_plan, &BTreeMap::new(), None, None),
                    Err(ExportError::InvalidPath(_))
                ),
                "expected InvalidPath for unit.filename={bad_name:?}"
            );
        }

        // Reject traversal / absolute paths in write_bundle_directory and build_zip_archive.
        let base_offline = generate_offline_bundle(&plan, &BTreeMap::new(), None, None).unwrap();
        for bad_rel in [
            "../outside.txt",
            "policies/../../outside.txt",
            "/abs/path.cip",
            "policies\\evil.cip",
            "C:evil.cip",
        ] {
            let mut tampered = base_offline.clone();
            tampered.files.insert(bad_rel.to_owned(), b"x".to_vec());
            let tmp_dir = std::env::temp_dir().join(format!(
                "palisade-native-export-test-{}",
                std::process::id()
            ));
            assert!(
                matches!(
                    write_bundle_directory(&tampered, &tmp_dir),
                    Err(ExportError::InvalidPath(_))
                ),
                "write_bundle_directory must reject {bad_rel:?}"
            );
            assert!(
                matches!(
                    build_zip_archive(&tampered),
                    Err(ExportError::InvalidPath(_))
                ),
                "build_zip_archive must reject {bad_rel:?}"
            );
        }
    }

    #[test]
    fn fleet_reconciliation_and_health_gate_detect_drift_and_pause() {
        let plan = sample_plan();
        let pid = plan.units[0].policy.policy_id;
        let ver = plan.units[0].policy.version;
        let sha = sha256_lower(&compile_cip(&plan.units[0].policy).unwrap());

        let reports = vec![
            EndpointReconcileReport {
                endpoint_id: "host-ok".to_owned(),
                policies: vec![ReportedEndpointPolicy {
                    policy_id: pid,
                    version: ver,
                    raw_sha256: sha,
                    is_system_policy: false,
                    is_effective: true,
                    status: 0,
                }],
                option10_audit_fallback: false,
                block_rate_per_thousand: 2,
            },
            EndpointReconcileReport {
                endpoint_id: "host-bad".to_owned(),
                policies: vec![
                    ReportedEndpointPolicy {
                        policy_id: pid,
                        version: ver,
                        raw_sha256: "00".repeat(32),
                        is_system_policy: false,
                        is_effective: true,
                        status: 0,
                    },
                    ReportedEndpointPolicy {
                        policy_id: deterministic_guid("foreign-1"),
                        version: VersionEx::DEFAULT_POLICY,
                        raw_sha256: String::new(),
                        is_system_policy: false,
                        is_effective: true,
                        status: 0,
                    },
                ],
                option10_audit_fallback: true,
                block_rate_per_thousand: 80,
            },
        ];

        let summary = reconcile_fleet(&plan, &reports);
        assert_eq!(summary.in_sync_count, 1);
        assert_eq!(summary.attention_required_count, 1);
        assert_eq!(summary.endpoints_with_foreign_policies, vec!["host-bad"]);
        assert_eq!(
            summary.endpoint_states.get("host-bad"),
            Some(&EndpointSyncState::Drifted)
        );

        let gate = RolloutHealthGate::default().evaluate(&reports);
        assert!(gate.pause_rollout);
        assert!(gate.reasons.len() >= 2);
    }
}
