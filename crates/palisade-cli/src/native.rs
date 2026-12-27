//! Offline OS-native policy compiler, validator, binary codec and legacy
//! rule-collection commands (`pal native`, #80, #81, #82, #84, #86).

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clap::{Args, Subcommand, ValueEnum};
use palisade_fileid::authenticode::{CertSummary, KeyAlgorithm, TrustConfig, build_chain};
use palisade_policy::dsl::{self, Limits};
use palisade_policy::model::Mode;
use palisade_policy::native::ci::bin::{
    FormatVersion, MAX_CIP_BYTES, compile_cip, compile_cip_with_version, inspect_cip,
};
use palisade_policy::native::ci::blocklist::{
    BlocklistKind, build_standalone_deny_base, diff_blocklists, ingest_blocklist_xml,
    merge_into_allowlist_base,
};
use palisade_policy::native::ci::ir::deterministic_guid;
use palisade_policy::native::ci::multi::{
    ActivePolicyBudget, LEGACY_POLICY_FILENAME, MultiPolicyPlan, MultiPolicyPlanner, PlanStrategy,
    PlannerConfig, PolicyUnit, PolicyUnitKind, PolicyUnitRole, strip_allow_all_rules,
};
use palisade_policy::native::ci::signing::{
    DualApprovalRecord, LabSoftwareSigner, PolicySigner as _, SignRequest, SignerRole,
    SigningDigestAlgorithm, SigningKeyAlgorithm, SigningPolicyConfig, prepare_policy_for_signing,
    sign_policy_ir, verify_pkcs7_structure,
};
use palisade_policy::native::ci::translate::{
    EmptyFileIdentityStore, OnUntranslatable, TargetProfile, TranslateOptions, TranslationProfile,
    translate_policy,
};
use palisade_policy::native::ci::xml::{
    LineEnding, MAX_XML_BYTES, ValidationSeverity, XmlEmitOptions, XmlEncoding, emit_xml,
    merge_policies, parse_xml, validate_xml_ir,
};
use palisade_policy::native::lint::{LintContext, LintSeverity, MDM_MAX_PAYLOAD_BYTES, lint_plan};
use palisade_policy::native::os_ids::{MDM_APPCONTROL_POLICIES_URI, OS_CI_POLICY_CONTENT_OID_DER};
use palisade_policy::native::rulecoll::{
    BaselineOptions, CollectionType, EnforcementMode, RuleCollSeverity, RuleCollTranslateOptions,
    emit_fragment, emit_xml as emit_rulecoll_xml, hardened_os_baseline, lint_rulecoll,
    parse_xml as parse_rulecoll_xml, translate_to_rulecoll,
};
use palisade_policy::native::simulate::{SimulatedFile, simulate_plan};

use crate::output::{self, Format, escape};

/// Top-level `pal native` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// OS code integrity policy translation, XML, merge, and binary `.cip` tools.
    Ci {
        #[command(subcommand)]
        command: CiCommand,
    },
    /// Legacy rule-collection XML emission and validation tools.
    Rulecoll {
        #[command(subcommand)]
        command: RulecollCommand,
    },
    /// Decompose a Palisade policy into a multi-policy base + supplemental deployment plan (#83).
    Plan(PlanArgs),
    /// Run the pre-deployment native policy linter (`NAT001`–`NAT2xx`, #91).
    Lint(LintArgs),
    /// Simulate OS code integrity policy evaluation against a JSON file inventory (#91).
    Simulate(SimulateArgs),
    /// Sign a code integrity policy into a PKCS#7 SignedData `.cip` or verify a signed envelope (#85).
    Sign(SignArgs),
    /// Ingest, inspect, diff, or merge upstream recommended blocklist XML files (#87).
    Blocklist {
        #[command(subcommand)]
        command: BlocklistCommand,
    },
    /// Export a multi-policy plan to MDM SyncML, Group Policy, or offline directory bundles (#89).
    Export(ExportArgs),
}

/// Subcommands under `pal native ci`.
#[derive(Debug, Subcommand)]
pub enum CiCommand {
    /// Translate a Palisade YAML/JSON policy into a deterministic code integrity XML policy.
    Emit(CiEmitArgs),
    /// Parse and validate a code integrity XML policy (schema and referential integrity).
    Validate {
        /// Code integrity XML policy file.
        file: PathBuf,
        /// Emit machine-readable JSON findings.
        #[arg(long)]
        json: bool,
    },
    /// Parse a code integrity XML policy into Palisade's canonical IR.
    Parse {
        /// Code integrity XML policy file.
        file: PathBuf,
        /// Emit the full IR as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Deterministically merge two or more code integrity XML policies.
    Merge(CiMergeArgs),
    /// Compile a code integrity XML policy into a binary `.cip` file using the pure-Rust codec.
    Compile(CiCompileArgs),
    /// Inspect a compiled `.cip` or PKCS#7-wrapped `.p7b` binary policy.
    Inspect {
        /// Binary policy file (`.cip` or `.p7b`).
        file: PathBuf,
        /// Emit the decoded fingerprint as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `pal native rulecoll`.
#[derive(Debug, Subcommand)]
pub enum RulecollCommand {
    /// Emit a hardened OS baseline or translated legacy rule-collection XML policy.
    Emit(RulecollEmitArgs),
    /// Parse and lint a legacy rule-collection XML policy.
    Validate {
        /// Legacy rule-collection XML policy file.
        file: PathBuf,
        /// Emit machine-readable JSON findings.
        #[arg(long)]
        json: bool,
    },
}

/// Enforcement mode override for native policy emission.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliMode {
    /// Audit only (log without blocking).
    Audit,
    /// Enforcing allowlist.
    Enforce,
}

/// Output character encoding for code integrity XML.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliEncoding {
    /// UTF-8 without BOM.
    #[default]
    Utf8,
    /// UTF-16LE with BOM.
    Utf16,
}

/// Line ending style for code integrity XML.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliLineEnding {
    /// Unix LF (`\n`).
    #[default]
    Lf,
    /// Windows CRLF (`\r\n`).
    Crlf,
}

/// Handling strategy when a Palisade rule cannot be translated natively.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliOnUntranslatable {
    /// Fail compilation with an error.
    Error,
    /// Skip the rule and record a warning in the compile report.
    #[default]
    SkipAndWarn,
    /// Skip from native policy and mark the policy as requiring agent enforcement.
    RequireAgent,
}

/// Translation fallback profile preset.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliTranslationProfile {
    /// Standard fallback ladder (`FilePublisher -> Publisher -> Hash`).
    #[default]
    Standard,
    /// Strict Essential Eight ladder (`FilePublisher -> Hash`).
    Strict,
    /// Kernel driver ladder (`CertifiedDriverFilePublisher -> FilePublisher -> Hash`).
    Drivers,
}

/// Rule-collection type selector for `--fragment`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliCollectionType {
    /// Executable collection (`Exe`).
    Exe,
    /// Dynamic library collection (`Dll`).
    Dll,
    /// Script collection (`Script`).
    Script,
    /// Installer package collection (`Msi`).
    Msi,
    /// Packaged application collection (`Appx`).
    Appx,
    /// Managed installer collection (`ManagedInstaller`).
    ManagedInstaller,
}

impl From<CliCollectionType> for CollectionType {
    fn from(value: CliCollectionType) -> Self {
        match value {
            CliCollectionType::Exe => Self::Exe,
            CliCollectionType::Dll => Self::Dll,
            CliCollectionType::Script => Self::Script,
            CliCollectionType::Msi => Self::Msi,
            CliCollectionType::Appx => Self::Appx,
            CliCollectionType::ManagedInstaller => Self::ManagedInstaller,
        }
    }
}

/// Arguments for `pal native ci emit`.
#[derive(Debug, Args)]
pub struct CiEmitArgs {
    /// Palisade YAML or JSON policy source file.
    pub policy: PathBuf,
    /// Target OS capability profile (`win11-24h2`, `win10-22h2`, `server-2022`, `server-2025`, `server-2019`).
    #[arg(long, default_value = "win11-24h2")]
    pub target: String,
    /// Write emitted XML to this path (writes to stdout if omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Override policy enforcement mode (`audit` or `enforce`).
    #[arg(long)]
    pub mode: Option<CliMode>,
    /// Translation fallback profile preset.
    #[arg(long, default_value = "standard")]
    pub profile: CliTranslationProfile,
    /// Output XML character encoding.
    #[arg(long, default_value = "utf8")]
    pub encoding: CliEncoding,
    /// Output XML line ending style.
    #[arg(long, default_value = "lf")]
    pub line_ending: CliLineEnding,
    /// Emit `<!-- palisade: rule=<id> ... -->` attribution comments in XML.
    #[arg(long)]
    pub annotate: bool,
    /// Action when encountering rules that cannot be represented natively.
    #[arg(long, default_value = "skip-and-warn")]
    pub on_untranslatable: CliOnUntranslatable,
    /// Write the JSON compile report to this path.
    #[arg(long, value_name = "PATH")]
    pub report_out: Option<PathBuf>,
    /// Emit the compile report summary as JSON to stdout (when `-o` is used).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `pal native ci merge`.
#[derive(Debug, Args)]
pub struct CiMergeArgs {
    /// Two or more code integrity XML policy files to merge (first supplies base identity).
    #[arg(required = true, num_args = 1..)]
    pub files: Vec<PathBuf>,
    /// Write merged XML to this path (writes to stdout if omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Output XML character encoding.
    #[arg(long, default_value = "utf8")]
    pub encoding: CliEncoding,
    /// Output XML line ending style.
    #[arg(long, default_value = "lf")]
    pub line_ending: CliLineEnding,
    /// Emit attribution comments in the merged XML.
    #[arg(long)]
    pub annotate: bool,
}

/// Arguments for `pal native ci compile`.
#[derive(Debug, Args)]
pub struct CiCompileArgs {
    /// Input code integrity XML policy file.
    pub file: PathBuf,
    /// Output binary `.cip` file path.
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: PathBuf,
    /// Explicit `.cip` binary format version (`1..=8`; auto-selected if omitted).
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..=8))]
    pub format_version: Option<i32>,
    /// Print the compiled policy fingerprint as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `pal native rulecoll emit`.
#[derive(Debug, Args)]
pub struct RulecollEmitArgs {
    /// Emit the hardened OS baseline policy (with writable-folder exclusions).
    #[arg(long)]
    pub baseline: bool,
    /// Translate a Palisade YAML/JSON policy into a legacy rule-collection policy.
    #[arg(long, value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Enforcement mode (`audit` or `enforce`).
    #[arg(long, default_value = "audit")]
    pub mode: CliMode,
    /// Exclude the DLL collection from the hardened baseline.
    #[arg(long)]
    pub no_dll: bool,
    /// Include the default Administrators wildcard allow rule (not recommended for Essential Eight).
    #[arg(long)]
    pub include_admin_wildcard: bool,
    /// Emit only a single `<RuleCollection>` XML fragment suitable for MDM CSP delivery.
    #[arg(long)]
    pub fragment: Option<CliCollectionType>,
    /// Write emitted XML to this path (writes to stdout if omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
}

/// Multi-policy composition strategy for `pal native plan`.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliPlanStrategy {
    /// Fold all rules into a single base policy.
    SingleBase,
    /// One allowlist base plus supplementals per scope/group tag (default).
    #[default]
    BasePlusSupplementals,
    /// Multiple intersecting bases.
    LayeredBases,
}

impl From<CliPlanStrategy> for PlanStrategy {
    fn from(value: CliPlanStrategy) -> Self {
        match value {
            CliPlanStrategy::SingleBase => Self::SingleBase,
            CliPlanStrategy::BasePlusSupplementals => Self::BasePlusSupplementals,
            CliPlanStrategy::LayeredBases => Self::LayeredBases,
        }
    }
}

/// Digest algorithm selector for `pal native sign`.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliSigningDigest {
    /// SHA-256 (default).
    #[default]
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl From<CliSigningDigest> for SigningDigestAlgorithm {
    fn from(value: CliSigningDigest) -> Self {
        match value {
            CliSigningDigest::Sha256 => Self::Sha256,
            CliSigningDigest::Sha384 => Self::Sha384,
            CliSigningDigest::Sha512 => Self::Sha512,
        }
    }
}

/// Blocklist kind selector for `pal native blocklist`.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliBlocklistKind {
    /// Recommended user-mode application block rules.
    #[default]
    UserMode,
    /// Vulnerable signed kernel driver blocklist.
    Driver,
    /// Curated Palisade hardening blocklist.
    Curated,
}

impl From<CliBlocklistKind> for BlocklistKind {
    fn from(value: CliBlocklistKind) -> Self {
        match value {
            CliBlocklistKind::UserMode => Self::UserModeRecommended,
            CliBlocklistKind::Driver => Self::VulnerableDriver,
            CliBlocklistKind::Curated => Self::CuratedPalisade,
        }
    }
}

/// Export format selector for `pal native export`.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum CliExportFormat {
    /// MDM ApplicationControl CSP SyncML XML.
    Mdm,
    /// Group Policy single-format (`SiPolicy.p7b`) layout.
    Gpo,
    /// Offline air-gapped directory bundle (`.cip`, `.xml`, `manifest.json`).
    #[default]
    Offline,
}

/// Arguments for `pal native plan`.
#[derive(Debug, Args)]
pub struct PlanArgs {
    /// Palisade YAML or JSON policy source file.
    pub policy: PathBuf,
    /// Multi-policy decomposition strategy.
    #[arg(long, default_value = "base-plus-supplementals")]
    pub strategy: CliPlanStrategy,
    /// Target OS capability profile (`win11-24h2`, `win10-22h2`, `server-2022`, `server-2025`, `server-2019`).
    #[arg(long, default_value = "win11-24h2")]
    pub target: String,
    /// Enforcement mode (`audit` or `enforce`).
    #[arg(long)]
    pub mode: Option<CliMode>,
    /// Plan units for cryptographic signing (removes Option 6).
    #[arg(long)]
    pub signed: bool,
    /// Count of OS inbox policies on the target endpoint for 32-slot budgeting.
    #[arg(long, default_value_t = 1)]
    pub inbox_count: usize,
    /// Count of foreign non-Palisade policies on the target endpoint.
    #[arg(long, default_value_t = 0)]
    pub foreign_count: usize,
    /// Optional directory to write compiled `.xml`, `.cip`, and `plan.json` files.
    #[arg(long, value_name = "DIR")]
    pub out_dir: Option<PathBuf>,
    /// Emit machine-readable JSON plan summary.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `pal native lint`.
#[derive(Debug, Args)]
pub struct LintArgs {
    /// Palisade YAML/JSON policy file or compiled code integrity `.xml` file.
    pub file: PathBuf,
    /// Target OS capability profile (`win11-24h2`, `win10-22h2`, `server-2022`, `server-2025`, `server-2019`).
    #[arg(long, default_value = "win11-24h2")]
    pub target: String,
    /// Enforcement mode override when linting a Palisade policy file.
    #[arg(long)]
    pub mode: Option<CliMode>,
    /// Enforce MDM 350,000-byte payload limit (`NAT012`).
    #[arg(long)]
    pub mdm: bool,
    /// Count of OS inbox policies on target endpoint (`NAT002`).
    #[arg(long, default_value_t = 1)]
    pub inbox_count: usize,
    /// Count of foreign non-Palisade policies on target endpoint (`NAT002`).
    #[arg(long, default_value_t = 0)]
    pub foreign_count: usize,
    /// Include first-ring rollout safety advice (`NAT203`).
    #[arg(long)]
    pub first_ring: bool,
    /// Emit machine-readable JSON lint report.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `pal native simulate`.
#[derive(Debug, Args)]
pub struct SimulateArgs {
    /// Palisade YAML/JSON policy file or compiled code integrity `.xml` file.
    pub policy: PathBuf,
    /// JSON file containing an array of file metadata records to evaluate.
    #[arg(long, value_name = "PATH")]
    pub inventory: PathBuf,
    /// Target OS capability profile.
    #[arg(long, default_value = "win11-24h2")]
    pub target: String,
    /// Enforcement mode override when simulating a Palisade policy file.
    #[arg(long)]
    pub mode: Option<CliMode>,
    /// Emit machine-readable JSON simulation results.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `pal native sign`.
#[derive(Debug, Args)]
pub struct SignArgs {
    /// Input code integrity `.xml` file (to sign) or `.cip`/`.p7b` file (with `--verify`).
    pub file: PathBuf,
    /// Verify the PKCS#7 SignedData signature and structure of an existing signed `.cip`/`.p7b` file.
    #[arg(long)]
    pub verify: bool,
    /// Trusted X.509 certificate (PEM or DER) — either the pinned signer leaf
    /// certificate or a trust-anchor CA certificate — required with `--verify`
    /// to cryptographically verify the PKCS#7 signature. Repeatable.
    #[arg(long = "trusted-cert", value_name = "PATH")]
    pub trusted_certs: Vec<PathBuf>,
    /// Output path for the signed PKCS#7 `.cip` artifact (required when signing).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Lab software signer key identifier (dev/lab testing only; never for production Secure Boot).
    #[arg(long, default_value = "lab-update-key")]
    pub lab_key_id: String,
    /// Comma-separated dual-control approver identities (minimum two distinct names).
    #[arg(long, default_value = "approver-1,approver-2")]
    pub approvers: String,
    /// Digest algorithm for PKCS#7 SignedData.
    #[arg(long, default_value = "sha256")]
    pub digest: CliSigningDigest,
    /// Target OS profile for digest validation.
    #[arg(long, default_value = "win11-24h2")]
    pub target: String,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Subcommands under `pal native blocklist`.
#[derive(Debug, Subcommand)]
pub enum BlocklistCommand {
    /// Parse and inspect an upstream recommended blocklist XML document.
    Inspect {
        /// Upstream blocklist XML file.
        file: PathBuf,
        /// Blocklist kind (`user-mode`, `driver`, `curated`).
        #[arg(long, default_value = "user-mode")]
        kind: CliBlocklistKind,
        /// Optional upstream version string override.
        #[arg(long, default_value = "")]
        version: String,
        /// Optional upstream release date label.
        #[arg(long, default_value = "unknown")]
        date: String,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// Diff two versions of an upstream blocklist XML document.
    Diff {
        /// Older blocklist XML file.
        old: PathBuf,
        /// Newer blocklist XML file.
        new: PathBuf,
        /// Blocklist kind (`user-mode`, `driver`, `curated`).
        #[arg(long, default_value = "user-mode")]
        kind: CliBlocklistKind,
        /// Emit machine-readable JSON diff.
        #[arg(long)]
        json: bool,
    },
    /// Merge an upstream blocklist XML into an allowlist base (stripping allow-all) or emit a standalone deny base.
    Merge {
        /// Upstream blocklist XML file.
        blocklist: PathBuf,
        /// Optional allowlist base XML file to merge into (omit with `--standalone`).
        #[arg(long, value_name = "PATH")]
        base: Option<PathBuf>,
        /// Emit as a standalone deny base preserving allow-all rules.
        #[arg(long)]
        standalone: bool,
        /// Enforcement mode for standalone deny base (`audit` or `enforce`).
        #[arg(long, default_value = "enforce")]
        mode: CliMode,
        /// Write resulting XML to this path (writes to stdout if omitted).
        #[arg(short = 'o', long = "out", value_name = "PATH")]
        out: Option<PathBuf>,
    },
}

/// Arguments for `pal native export`.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Palisade YAML or JSON policy source file.
    pub policy: PathBuf,
    /// Export format (`mdm`, `gpo`, or `offline`).
    #[arg(long, default_value = "offline")]
    pub format: CliExportFormat,
    /// Target OS capability profile.
    #[arg(long, default_value = "win11-24h2")]
    pub target: String,
    /// Enforcement mode override (`audit` or `enforce`).
    #[arg(long)]
    pub mode: Option<CliMode>,
    /// Output directory (for `offline`/`gpo`) or file path (for `mdm` SyncML XML).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: PathBuf,
    /// Emit machine-readable JSON export summary.
    #[arg(long)]
    pub json: bool,
}

/// Executes a `pal native` command.
pub fn run(command: Command) -> ExitCode {
    match command {
        Command::Ci { command } => run_ci(command),
        Command::Rulecoll { command } => run_rulecoll(command),
        Command::Plan(args) => run_plan(args),
        Command::Lint(args) => run_lint(args),
        Command::Simulate(args) => run_simulate(args),
        Command::Sign(args) => run_sign(args),
        Command::Blocklist { command } => run_blocklist(command),
        Command::Export(args) => run_export(args),
    }
}

fn run_ci(command: CiCommand) -> ExitCode {
    match command {
        CiCommand::Emit(args) => run_ci_emit(args),
        CiCommand::Validate { file, json } => run_ci_validate(&file, json),
        CiCommand::Parse { file, json } => run_ci_parse(&file, json),
        CiCommand::Merge(args) => run_ci_merge(args),
        CiCommand::Compile(args) => run_ci_compile(args),
        CiCommand::Inspect { file, json } => run_ci_inspect(&file, json),
    }
}

fn run_rulecoll(command: RulecollCommand) -> ExitCode {
    match command {
        RulecollCommand::Emit(args) => run_rulecoll_emit(args),
        RulecollCommand::Validate { file, json } => run_rulecoll_validate(&file, json),
    }
}

fn write_output_bytes(path: Option<&Path>, bytes: &[u8]) -> Result<(), String> {
    if let Some(out_path) = path {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create directory {}: {e}", parent.display()))?;
        }
        std::fs::write(out_path, bytes)
            .map_err(|e| format!("cannot write {}: {e}", out_path.display()))
    } else {
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(bytes)
            .map_err(|e| format!("cannot write stdout: {e}"))
    }
}

fn to_xml_opts(
    encoding: CliEncoding,
    line_ending: CliLineEnding,
    annotate: bool,
) -> XmlEmitOptions {
    XmlEmitOptions {
        encoding: match encoding {
            CliEncoding::Utf8 => XmlEncoding::Utf8,
            CliEncoding::Utf16 => XmlEncoding::Utf16Le,
        },
        line_ending: match line_ending {
            CliLineEnding::Lf => LineEnding::Lf,
            CliLineEnding::Crlf => LineEnding::Crlf,
        },
        annotate,
        prune_unused: false,
        allow_unsupported_options: false,
    }
}

fn render_json<T: serde::Serialize>(value: &T) -> Result<String, String> {
    let val = serde_json::to_value(value).map_err(|e| format!("JSON serialization error: {e}"))?;
    Ok(output::render(&val, Format::Json, false))
}

fn read_palisade_policy(path: &Path) -> Result<palisade_policy::model::PolicyDocument, String> {
    let bytes = crate::local_file::read_bounded(path, Limits::DEFAULT.max_bytes as u64)?;
    let source = std::str::from_utf8(&bytes).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let doc = dsl::from_str(source).map_err(|e| e.message().to_owned())?;
    let validated = doc.validate().map_err(|errors| {
        errors
            .iter()
            .map(|e| format!("[{}] {}", e.error.code.as_str(), e.error.message))
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    Ok(validated.into_policy().into_document())
}

fn run_ci_emit(args: CiEmitArgs) -> ExitCode {
    let filename = escape(&args.policy.to_string_lossy());
    let Some(target) = TargetProfile::from_name(&args.target) else {
        eprintln!(
            "Unknown --target profile `{}`; expected one of: win11-24h2, win10-22h2, server-2022, server-2025, server-2019",
            escape(&args.target)
        );
        return ExitCode::FAILURE;
    };
    let doc = match read_palisade_policy(&args.policy) {
        Ok(doc) => doc,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };

    let mode = match args.mode {
        Some(CliMode::Audit) => Mode::Audit,
        Some(CliMode::Enforce) => Mode::Enforce,
        None => doc.policy.mode,
    };
    let profile = match args.profile {
        CliTranslationProfile::Standard => TranslationProfile::default_standard(),
        CliTranslationProfile::Strict => TranslationProfile::strict_essential_eight(),
        CliTranslationProfile::Drivers => TranslationProfile::drivers(),
    };
    let on_untranslatable = match args.on_untranslatable {
        CliOnUntranslatable::Error => OnUntranslatable::Error,
        CliOnUntranslatable::SkipAndWarn => OnUntranslatable::SkipAndWarn,
        CliOnUntranslatable::RequireAgent => OnUntranslatable::RequireAgentEnforcement,
    };

    let opts = TranslateOptions {
        mode,
        profile,
        target,
        on_untranslatable,
        ..TranslateOptions::default()
    };

    let (ci_policy, report) = match translate_policy(&doc, &EmptyFileIdentityStore, &opts) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("{filename}: translation failed: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    let xml_opts = to_xml_opts(args.encoding, args.line_ending, args.annotate);
    let xml_bytes = match emit_xml(&ci_policy, &xml_opts) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!(
                "{filename}: XML emission failed: {}",
                escape(&e.to_string())
            );
            return ExitCode::from(8);
        }
    };

    if let Err(e) = write_output_bytes(args.out.as_deref(), &xml_bytes) {
        eprintln!("{}", escape(&e));
        return ExitCode::FAILURE;
    }

    if let Some(report_path) = &args.report_out {
        let report_json = match render_json(&report) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = write_output_bytes(Some(report_path), report_json.as_bytes()) {
            eprintln!("{}", escape(&e));
            return ExitCode::FAILURE;
        }
    }

    if args.out.is_some() {
        if args.json {
            let summary = serde_json::json!({
                "policy_id": ci_policy.policy_id.to_braced_upper(),
                "base_policy_id": ci_policy.base_policy_id.to_braced_upper(),
                "out": args.out.as_ref().map(|p| p.to_string_lossy().into_owned()),
                "bytes": xml_bytes.len(),
                "report": report,
            });
            print!("{}", output::render(&summary, Format::Json, false));
        } else {
            eprintln!(
                "emitted {} bytes ({} translated rule(s), {} untranslatable, {} warning(s))",
                xml_bytes.len(),
                report.translated_rules,
                report.untranslatable.len(),
                report.warnings.len(),
            );
        }
    }

    ExitCode::SUCCESS
}

fn run_ci_validate(path: &Path, json: bool) -> ExitCode {
    let filename = escape(&path.to_string_lossy());
    let bytes = match crate::local_file::read_bounded(path, MAX_XML_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };

    let policy = match parse_xml(&bytes) {
        Ok(p) => p,
        Err(e) => {
            if json {
                let report = serde_json::json!({
                    "valid": false,
                    "parse_error": e.to_string(),
                    "issues": [],
                });
                print!("{}", output::render(&report, Format::Json, false));
            } else {
                eprintln!("{filename}: parse error: {}", escape(&e.to_string()));
            }
            return ExitCode::from(8);
        }
    };

    let issues = validate_xml_ir(&policy);
    let valid = issues
        .iter()
        .all(|i| i.severity != ValidationSeverity::Error);

    if json {
        let report = serde_json::json!({
            "valid": valid,
            "policy_id": policy.policy_id.to_braced_upper(),
            "base_policy_id": policy.base_policy_id.to_braced_upper(),
            "issues": issues,
        });
        print!("{}", output::render(&report, Format::Json, false));
    } else {
        for issue in &issues {
            let sev = match issue.severity {
                ValidationSeverity::Error => "error",
                ValidationSeverity::Warning => "warning",
            };
            println!(
                "{filename} {sev}[{}]: {}",
                issue.code,
                escape(&issue.message)
            );
        }
        if valid {
            println!("{filename} is valid");
        }
    }

    if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(8)
    }
}

fn run_ci_parse(path: &Path, json: bool) -> ExitCode {
    let filename = escape(&path.to_string_lossy());
    let bytes = match crate::local_file::read_bounded(path, MAX_XML_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };
    let policy = match parse_xml(&bytes) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{filename}: parse error: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    if json {
        match render_json(&policy) {
            Ok(s) => print!("{s}"),
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("PolicyID:      {}", policy.policy_id.to_braced_upper());
        println!("BasePolicyID:  {}", policy.base_policy_id.to_braced_upper());
        println!("Version:       {}", policy.version);
        println!("PolicyType:    {:?}", policy.policy_type);
        println!("Options:       {}", policy.options.len());
        println!("EKUs:          {}", policy.ekus.len());
        println!("FileRules:     {}", policy.file_rules.len());
        println!("Signers:       {}", policy.signers.len());
        println!("Scenarios:     {}", policy.scenarios.len());
        println!("Settings:      {}", policy.settings.len());
    }
    ExitCode::SUCCESS
}

fn run_ci_merge(args: CiMergeArgs) -> ExitCode {
    let mut policies = Vec::with_capacity(args.files.len());
    for path in &args.files {
        let filename = escape(&path.to_string_lossy());
        let bytes = match crate::local_file::read_bounded(path, MAX_XML_BYTES as u64) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{filename}: {}", escape(&e));
                return ExitCode::FAILURE;
            }
        };
        match parse_xml(&bytes) {
            Ok(p) => policies.push(p),
            Err(e) => {
                eprintln!("{filename}: parse error: {}", escape(&e.to_string()));
                return ExitCode::from(8);
            }
        }
    }

    let merged = match merge_policies(&policies) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("merge failed: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    let xml_opts = to_xml_opts(args.encoding, args.line_ending, args.annotate);
    let bytes = match emit_xml(&merged, &xml_opts) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("XML emission failed: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    if let Err(e) = write_output_bytes(args.out.as_deref(), &bytes) {
        eprintln!("{}", escape(&e));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_ci_compile(args: CiCompileArgs) -> ExitCode {
    let filename = escape(&args.file.to_string_lossy());
    let bytes = match crate::local_file::read_bounded(&args.file, MAX_XML_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };
    let policy = match parse_xml(&bytes) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{filename}: parse error: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    let issues = validate_xml_ir(&policy);
    if issues
        .iter()
        .any(|i| i.severity == ValidationSeverity::Error)
    {
        for issue in &issues {
            if issue.severity == ValidationSeverity::Error {
                eprintln!(
                    "{filename}: error[{}]: {}",
                    issue.code,
                    escape(&issue.message)
                );
            }
        }
        return ExitCode::from(8);
    }

    let cip_result = match args.format_version {
        Some(v) => match FormatVersion::from_i32(v) {
            Some(ver) => compile_cip_with_version(&policy, ver),
            None => {
                eprintln!("unsupported format version {v}");
                return ExitCode::FAILURE;
            }
        },
        None => compile_cip(&policy),
    };

    let cip_bytes = match cip_result {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{filename}: compile failed: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    if let Err(e) = write_output_bytes(Some(&args.out), &cip_bytes) {
        eprintln!("{}", escape(&e));
        return ExitCode::FAILURE;
    }

    let fingerprint = match inspect_cip(&cip_bytes) {
        Ok(fp) => fp,
        Err(e) => {
            eprintln!(
                "internal error inspecting compiled policy: {}",
                escape(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };

    if args.json {
        match render_json(&fingerprint) {
            Ok(s) => print!("{s}"),
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "compiled {} ({} bytes, format v{}, sha256={})",
            escape(&args.out.to_string_lossy()),
            cip_bytes.len(),
            fingerprint.format_version,
            fingerprint.raw_sha256,
        );
    }
    ExitCode::SUCCESS
}

fn run_ci_inspect(path: &Path, json: bool) -> ExitCode {
    let filename = escape(&path.to_string_lossy());
    let bytes = match crate::local_file::read_bounded(path, MAX_CIP_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };

    let fp = match inspect_cip(&bytes) {
        Ok(fp) => fp,
        Err(e) => {
            eprintln!("{filename}: inspect failed: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    if json {
        match render_json(&fp) {
            Ok(s) => print!("{s}"),
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("FormatVersion: {}", fp.format_version);
        println!("PolicyID:      {}", fp.policy_id.to_braced_upper());
        println!("BasePolicyID:  {}", fp.base_policy_id.to_braced_upper());
        println!("Version:       {}", fp.version);
        println!(
            "OptionFlags:   0x{:08X} ({} option(s))",
            fp.option_flags,
            fp.options.len()
        );
        println!("HvciOptions:   0x{:08X}", fp.hvci_options.bits());
        println!("SignedWrapper: {}", fp.is_signed_envelope);
        println!("EKUs:          {}", fp.eku_count);
        println!("FileRules:     {}", fp.file_rule_count);
        println!("Signers:       {}", fp.signer_count);
        println!("Scenarios:     {}", fp.scenario_count);
        println!("Settings:      {}", fp.setting_count);
        println!("RawSHA256:     {}", fp.raw_sha256);
    }
    ExitCode::SUCCESS
}

fn run_rulecoll_emit(args: RulecollEmitArgs) -> ExitCode {
    if !args.baseline && args.policy.is_none() {
        eprintln!("Specify either --baseline or --policy <PATH>");
        return ExitCode::FAILURE;
    }

    let mode = match args.mode {
        CliMode::Audit => EnforcementMode::AuditOnly,
        CliMode::Enforce => EnforcementMode::Enabled,
    };

    let baseline_opts = BaselineOptions {
        mode,
        include_administrators_wildcard: args.include_admin_wildcard,
        include_dll: !args.no_dll,
        ..BaselineOptions::default()
    };

    let policy = if let Some(policy_path) = &args.policy {
        let filename = escape(&policy_path.to_string_lossy());
        let doc = match read_palisade_policy(policy_path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("{filename}: {}", escape(&e));
                return ExitCode::FAILURE;
            }
        };
        let opts = RuleCollTranslateOptions {
            mode,
            include_hardened_baseline: args.baseline,
            baseline: baseline_opts,
            ..RuleCollTranslateOptions::default()
        };
        match translate_to_rulecoll(&doc, &opts) {
            Ok((p, _report)) => p,
            Err(e) => {
                eprintln!("{filename}: translation failed: {}", escape(&e.to_string()));
                return ExitCode::from(8);
            }
        }
    } else {
        hardened_os_baseline(&baseline_opts)
    };

    let xml_str = if let Some(frag_type) = args.fragment {
        let ct: CollectionType = frag_type.into();
        let Some(collection) = policy.collections.iter().find(|c| c.collection_type == ct) else {
            eprintln!("policy does not contain a `{}` RuleCollection", ct.as_xml());
            return ExitCode::from(8);
        };
        match emit_fragment(collection) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("fragment emission failed: {}", escape(&e.to_string()));
                return ExitCode::from(8);
            }
        }
    } else {
        match emit_rulecoll_xml(&policy) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("XML emission failed: {}", escape(&e.to_string()));
                return ExitCode::from(8);
            }
        }
    };

    if let Err(e) = write_output_bytes(args.out.as_deref(), xml_str.as_bytes()) {
        eprintln!("{}", escape(&e));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_rulecoll_validate(path: &Path, json: bool) -> ExitCode {
    let filename = escape(&path.to_string_lossy());
    let bytes = match crate::local_file::read_bounded(path, MAX_XML_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };

    let policy = match parse_rulecoll_xml(&bytes) {
        Ok(p) => p,
        Err(e) => {
            if json {
                let report = serde_json::json!({
                    "valid": false,
                    "parse_error": e.to_string(),
                    "findings": [],
                });
                print!("{}", output::render(&report, Format::Json, false));
            } else {
                eprintln!("{filename}: parse error: {}", escape(&e.to_string()));
            }
            return ExitCode::from(8);
        }
    };

    let findings = lint_rulecoll(&policy);
    let valid = findings
        .iter()
        .all(|f| f.severity != RuleCollSeverity::Error);

    if json {
        let report = serde_json::json!({
            "valid": valid,
            "collections": policy.collections.len(),
            "findings": findings,
        });
        print!("{}", output::render(&report, Format::Json, false));
    } else {
        for finding in &findings {
            let sev = match finding.severity {
                RuleCollSeverity::Error => "error",
                RuleCollSeverity::Warning => "warning",
            };
            println!(
                "{filename} {sev}[{}]: {}",
                finding.code,
                escape(&finding.message)
            );
        }
        if valid {
            println!("{filename} is valid");
        }
    }

    if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(8)
    }
}

struct PlanLoadOptions<'a> {
    target_name: &'a str,
    mode_override: Option<CliMode>,
    strategy: PlanStrategy,
    signed: bool,
    inbox_count: usize,
    foreign_count: usize,
    fail_on_overflow: bool,
}

fn load_plan_from_path(path: &Path, opts: &PlanLoadOptions<'_>) -> Result<MultiPolicyPlan, String> {
    let target_name = opts.target_name;
    let target = TargetProfile::from_name(target_name).ok_or_else(|| {
        format!("unknown target profile `{target_name}` (expected win11-24h2, win10-22h2, server-2022, server-2025, server-2019)")
    })?;

    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
    {
        let bytes = crate::local_file::read_bounded(path, MAX_XML_BYTES as u64)?;
        let ci = parse_xml(&bytes).map_err(|e| format!("XML parse error: {e}"))?;
        let is_supp = ci.policy_type == palisade_policy::native::ci::ir::PolicyType::Supplemental;
        let is_audit = ci
            .options
            .contains(&palisade_policy::native::ci::RuleOption::EnabledAuditMode);
        let is_signed = !ci
            .options
            .contains(&palisade_policy::native::ci::RuleOption::EnabledUnsignedPolicy);
        let unit = PolicyUnit {
            kind: if is_supp {
                PolicyUnitKind::Supplemental
            } else {
                PolicyUnitKind::Base
            },
            role: if is_supp {
                PolicyUnitRole::Supplemental
            } else {
                PolicyUnitRole::AllowlistBase
            },
            name: if ci.friendly_name.is_empty() {
                path.file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "policy".to_owned())
            } else {
                ci.friendly_name.clone()
            },
            filename: PolicyUnit::canonical_filename(&ci),
            policy: ci,
            mode: if is_audit { Mode::Audit } else { Mode::Enforce },
            signed: is_signed,
            requires_reboot: false,
            target_profile: target.clone(),
        };
        let cap = if target.supports_unlimited_policies {
            None
        } else {
            Some(palisade_policy::native::ci::multi::DEFAULT_ACTIVE_POLICY_CAP)
        };
        let slot_usage = ActivePolicyBudget::compute(1, opts.inbox_count, opts.foreign_count, cap);
        return Ok(MultiPolicyPlan {
            strategy: PlanStrategy::SingleBase,
            target,
            units: vec![unit],
            slot_usage,
            diagnostics: Vec::new(),
            requires_reboot: false,
        });
    }

    let doc = read_palisade_policy(path)?;
    let mode = match opts.mode_override {
        Some(CliMode::Audit) => Mode::Audit,
        Some(CliMode::Enforce) => Mode::Enforce,
        None => doc.policy.mode,
    };
    let planner = MultiPolicyPlanner::new(PlannerConfig {
        strategy: opts.strategy,
        target,
        mode,
        signed: opts.signed,
        inbox_policy_count: opts.inbox_count,
        foreign_policy_count: opts.foreign_count,
        fail_on_slot_overflow: opts.fail_on_overflow,
        ..PlannerConfig::default()
    });
    planner
        .plan_document(&doc, &EmptyFileIdentityStore)
        .map_err(|e| e.to_string())
}

fn run_plan(args: PlanArgs) -> ExitCode {
    let filename = escape(&args.policy.to_string_lossy());
    let plan = match load_plan_from_path(
        &args.policy,
        &PlanLoadOptions {
            target_name: &args.target,
            mode_override: args.mode,
            strategy: args.strategy.into(),
            signed: args.signed,
            inbox_count: args.inbox_count,
            foreign_count: args.foreign_count,
            fail_on_overflow: true,
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{filename}: planning failed: {}", escape(&e));
            return ExitCode::from(8);
        }
    };

    if let Some(out_dir) = &args.out_dir {
        if let Err(e) = std::fs::create_dir_all(out_dir) {
            eprintln!(
                "cannot create {}: {}",
                out_dir.display(),
                escape(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
        for unit in &plan.units {
            let xml_bytes = match emit_xml(&unit.policy, &XmlEmitOptions::default()) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("XML emission failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            let cip_bytes = match compile_cip(&unit.policy) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("binary compilation failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            let xml_name = format!(
                "{}.xml",
                unit.filename
                    .trim_end_matches(".cip")
                    .trim_end_matches(".p7b")
            );
            if let Err(e) = std::fs::write(out_dir.join(&xml_name), &xml_bytes)
                .and_then(|()| std::fs::write(out_dir.join(&unit.filename), &cip_bytes))
            {
                eprintln!("write failed: {}", escape(&e.to_string()));
                return ExitCode::FAILURE;
            }
        }
        if let Ok(json_str) = render_json(&plan)
            && let Err(e) = std::fs::write(out_dir.join("plan.json"), json_str.as_bytes())
        {
            eprintln!("write plan.json failed: {}", escape(&e.to_string()));
            return ExitCode::FAILURE;
        }
    }

    if args.json {
        match render_json(&plan) {
            Ok(s) => print!("{s}"),
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "planned {} unit(s) for target {} (slots: {}/{}, reboot_required={})",
            plan.units.len(),
            escape(&plan.target.name),
            plan.slot_usage.total_active,
            plan.slot_usage
                .slot_limit
                .map_or_else(|| "unlimited".to_owned(), |c| c.to_string()),
            plan.requires_reboot,
        );
        for unit in &plan.units {
            println!(
                "  - {:?} `{}` {} -> {} (version={})",
                unit.kind,
                escape(&unit.name),
                unit.policy.policy_id.to_braced_upper(),
                escape(&unit.filename),
                unit.policy.version,
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_lint(args: LintArgs) -> ExitCode {
    let filename = escape(&args.file.to_string_lossy());
    let plan = match load_plan_from_path(
        &args.file,
        &PlanLoadOptions {
            target_name: &args.target,
            mode_override: args.mode,
            strategy: PlanStrategy::BasePlusSupplementals,
            signed: false,
            inbox_count: args.inbox_count,
            foreign_count: args.foreign_count,
            fail_on_overflow: false,
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::from(8);
        }
    };

    let ctx = LintContext {
        mdm_target: args.mdm,
        first_rollout_ring: args.first_ring,
        ..LintContext::default()
    };
    let report = lint_plan(&plan, &ctx);

    if args.json {
        match render_json(&report) {
            Ok(s) => print!("{s}"),
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        }
    } else {
        for f in &report.findings {
            let sev = match f.severity {
                LintSeverity::Error => "error",
                LintSeverity::Warning => "warning",
                LintSeverity::Info => "info",
            };
            println!(
                "{sev}[{}]{}: {}",
                f.code,
                f.unit_name
                    .as_deref()
                    .map_or_else(String::new, |u| format!(" ({})", escape(u))),
                escape(&f.message)
            );
        }
        println!(
            "lint summary: {} error(s), {} warning(s), {} info",
            report.error_count(),
            report.warning_count(),
            report.info_count()
        );
    }

    if report.has_errors() {
        ExitCode::from(8)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_simulate(args: SimulateArgs) -> ExitCode {
    let plan = match load_plan_from_path(
        &args.policy,
        &PlanLoadOptions {
            target_name: &args.target,
            mode_override: args.mode,
            strategy: PlanStrategy::BasePlusSupplementals,
            signed: false,
            inbox_count: 1,
            foreign_count: 0,
            fail_on_overflow: false,
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", escape(&e));
            return ExitCode::from(8);
        }
    };

    let inv_bytes = match crate::local_file::read_bounded(&args.inventory, MAX_XML_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{}", escape(&e));
            return ExitCode::FAILURE;
        }
    };
    let files: Vec<SimulatedFile> = match serde_json::from_slice(&inv_bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid inventory JSON: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    let results: Vec<_> = files.iter().map(|f| simulate_plan(&plan, f)).collect();
    if args.json {
        match render_json(&results) {
            Ok(s) => print!("{s}"),
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        }
    } else {
        for res in &results {
            println!(
                "{:?}: {} ({})",
                res.verdict,
                escape(&res.path),
                escape(&res.reason)
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_sign(args: SignArgs) -> ExitCode {
    let filename = escape(&args.file.to_string_lossy());
    if args.verify {
        if args.trusted_certs.is_empty() {
            eprintln!(
                "{filename}: verification failed: --trusted-cert <PATH> is required for cryptographic signature verification"
            );
            return ExitCode::from(8);
        }
        let mut trusted = Vec::with_capacity(args.trusted_certs.len());
        for cert_path in &args.trusted_certs {
            match load_trusted_cert(cert_path) {
                Ok(cert) => trusted.push(cert),
                Err(e) => {
                    eprintln!("{}: {}", escape(&cert_path.to_string_lossy()), escape(&e));
                    return ExitCode::from(8);
                }
            }
        }
        let bytes = match crate::local_file::read_bounded(&args.file, MAX_CIP_BYTES as u64) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{filename}: {}", escape(&e));
                return ExitCode::FAILURE;
            }
        };
        let verified = match verify_pkcs7_crypto(&bytes, &trusted) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{filename}: verification failed: {}", escape(&e));
                return ExitCode::from(8);
            }
        };
        if args.json {
            let summary = serde_json::json!({
                "verified": true,
                "content_type_oid": verified.structural.content_type_oid,
                "digest_algorithm": verified.structural.digest_algorithm,
                "raw_payload_sha256": verified.structural.raw_payload_sha256,
                "certificate_count": verified.structural.certificate_count,
                "signer_info_count": verified.structural.signer_info_count,
                "signer_thumbprints": verified.signer_thumbprints,
            });
            match render_json(&summary) {
                Ok(s) => print!("{s}"),
                Err(e) => {
                    eprintln!("{}", escape(&e));
                    return ExitCode::FAILURE;
                }
            }
        } else {
            println!(
                "verified PKCS#7 SignedData (oid={}, certs={}, signers={}, raw_sha256={})",
                verified.structural.content_type_oid,
                verified.structural.certificate_count,
                verified.structural.signer_info_count,
                verified.structural.raw_payload_sha256
            );
        }
        return ExitCode::SUCCESS;
    }

    let Some(out_path) = &args.out else {
        eprintln!("--out <PATH> is required when signing a policy");
        return ExitCode::FAILURE;
    };
    let target = match TargetProfile::from_name(&args.target) {
        Some(t) => t,
        None => {
            eprintln!("unknown target profile `{}`", escape(&args.target));
            return ExitCode::FAILURE;
        }
    };
    let xml_bytes = match crate::local_file::read_bounded(&args.file, MAX_XML_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{filename}: {}", escape(&e));
            return ExitCode::FAILURE;
        }
    };
    let mut ci = match parse_xml(&xml_bytes) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{filename}: XML parse error: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    let signer = match LabSoftwareSigner::new(
        &args.lab_key_id,
        SignerRole::UpdatePolicySigner,
        SigningKeyAlgorithm::Rsa3072,
        format!("Palisade Lab Signer ({})", args.lab_key_id),
        "Palisade Lab CA",
        args.lab_key_id.as_bytes(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("signer init failed: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };
    let supp_signer = match LabSoftwareSigner::new(
        format!("{}-supp", args.lab_key_id),
        SignerRole::SupplementalPolicySigner,
        SigningKeyAlgorithm::Rsa2048,
        "Palisade Lab Supplemental Signer",
        "Palisade Lab CA",
        format!("{}-supp", args.lab_key_id).as_bytes(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "supplemental signer init failed: {}",
                escape(&e.to_string())
            );
            return ExitCode::from(8);
        }
    };

    let prep_cfg = SigningPolicyConfig {
        update_signers: vec![signer.metadata().clone()],
        supplemental_signers: vec![supp_signer.metadata().clone()],
        ci_signers: Vec::new(),
        previous_deployed_version: None,
    };
    if let Err(e) = prepare_policy_for_signing(&mut ci, &prep_cfg) {
        eprintln!("signing preparation failed: {}", escape(&e.to_string()));
        return ExitCode::from(8);
    }

    let approvers: Vec<String> = args
        .approvers
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let req = SignRequest {
        digest: args.digest.into(),
        target,
        approval: Some(DualApprovalRecord {
            approvers,
            ticket_ref: None,
            approved_at: "1970-01-01T00:00:00Z".to_owned(),
        }),
    };
    let artifact = match sign_policy_ir(&ci, &signer, &req) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("signing failed: {}", escape(&e.to_string()));
            return ExitCode::from(8);
        }
    };

    if let Err(e) = write_output_bytes(Some(out_path), &artifact.signed_bytes) {
        eprintln!("{}", escape(&e));
        return ExitCode::FAILURE;
    }

    if args.json {
        let summary = serde_json::json!({
            "policy_id": artifact.policy_id.to_braced_upper(),
            "version": artifact.version.to_string(),
            "filename": artifact.filename,
            "raw_sha256": artifact.raw_sha256,
            "signed_sha256": artifact.signed_sha256,
            "bytes": artifact.signed_bytes.len(),
            "warnings": artifact.warnings,
        });
        match render_json(&summary) {
            Ok(s) => print!("{s}"),
            Err(e) => {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
        }
    } else {
        for w in &artifact.warnings {
            eprintln!("warning: {}", escape(w));
        }
        println!(
            "signed {} ({} bytes, signed_sha256={})",
            escape(&out_path.to_string_lossy()),
            artifact.signed_bytes.len(),
            artifact.signed_sha256
        );
    }
    ExitCode::SUCCESS
}

fn run_blocklist(command: BlocklistCommand) -> ExitCode {
    match command {
        BlocklistCommand::Inspect {
            file,
            kind,
            version,
            date,
            json,
        } => {
            let bytes = match crate::local_file::read_bounded(&file, MAX_XML_BYTES as u64) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{}", escape(&e));
                    return ExitCode::FAILURE;
                }
            };
            let rs = match ingest_blocklist_xml(&bytes, kind.into(), version, date) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("blocklist ingest failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            if json {
                let summary = serde_json::json!({
                    "kind": rs.kind,
                    "upstream_version": rs.upstream_version,
                    "upstream_date": rs.upstream_date,
                    "source_sha256": rs.source_sha256,
                    "entry_count": rs.entry_count(),
                    "entries": rs.entries,
                });
                match render_json(&summary) {
                    Ok(s) => print!("{s}"),
                    Err(e) => {
                        eprintln!("{}", escape(&e));
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "blocklist {:?} v{} ({}): {} entries, sha256={}",
                    rs.kind,
                    escape(&rs.upstream_version),
                    escape(&rs.upstream_date),
                    rs.entry_count(),
                    rs.source_sha256
                );
            }
            ExitCode::SUCCESS
        }
        BlocklistCommand::Diff {
            old,
            new,
            kind,
            json,
        } => {
            let old_b = match crate::local_file::read_bounded(&old, MAX_XML_BYTES as u64) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{}", escape(&e));
                    return ExitCode::FAILURE;
                }
            };
            let new_b = match crate::local_file::read_bounded(&new, MAX_XML_BYTES as u64) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{}", escape(&e));
                    return ExitCode::FAILURE;
                }
            };
            let k: BlocklistKind = kind.into();
            let old_rs = match ingest_blocklist_xml(&old_b, k, "", "old") {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("old blocklist error: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            let new_rs = match ingest_blocklist_xml(&new_b, k, "", "new") {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("new blocklist error: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            let diff = diff_blocklists(&old_rs, &new_rs);
            if json {
                match render_json(&diff) {
                    Ok(s) => print!("{s}"),
                    Err(e) => {
                        eprintln!("{}", escape(&e));
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "diff {} -> {}: +{} added, -{} removed, ~{} changed",
                    escape(&diff.old_version),
                    escape(&diff.new_version),
                    diff.added.len(),
                    diff.removed.len(),
                    diff.changed.len()
                );
            }
            ExitCode::SUCCESS
        }
        BlocklistCommand::Merge {
            blocklist,
            base,
            standalone,
            mode,
            out,
        } => {
            let bl_bytes = match crate::local_file::read_bounded(&blocklist, MAX_XML_BYTES as u64) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{}", escape(&e));
                    return ExitCode::FAILURE;
                }
            };
            let rs = match ingest_blocklist_xml(
                &bl_bytes,
                BlocklistKind::UserModeRecommended,
                "",
                "local",
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("blocklist ingest failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            let result_pol = if standalone || base.is_none() {
                let m = match mode {
                    CliMode::Audit => Mode::Audit,
                    CliMode::Enforce => Mode::Enforce,
                };
                match build_standalone_deny_base(
                    &rs,
                    &[],
                    deterministic_guid("palisade:cli:blocklist"),
                    m,
                    0,
                ) {
                    Ok((pol, _)) => pol,
                    Err(e) => {
                        eprintln!("standalone blocklist failed: {}", escape(&e.to_string()));
                        return ExitCode::from(8);
                    }
                }
            } else if let Some(base_path) = base {
                let base_bytes =
                    match crate::local_file::read_bounded(&base_path, MAX_XML_BYTES as u64) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("{}", escape(&e));
                            return ExitCode::FAILURE;
                        }
                    };
                let mut base_pol = match parse_xml(&base_bytes) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("base XML parse failed: {}", escape(&e.to_string()));
                        return ExitCode::from(8);
                    }
                };
                if let Err(e) = merge_into_allowlist_base(&mut base_pol, &rs, &[], 0) {
                    eprintln!("blocklist merge failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
                base_pol
            } else {
                unreachable!()
            };

            let xml = match emit_xml(&result_pol, &XmlEmitOptions::default()) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("XML emit failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            if let Err(e) = write_output_bytes(out.as_deref(), &xml) {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

fn run_export(args: ExportArgs) -> ExitCode {
    let plan = match load_plan_from_path(
        &args.policy,
        &PlanLoadOptions {
            target_name: &args.target,
            mode_override: args.mode,
            strategy: match args.format {
                CliExportFormat::Gpo => PlanStrategy::SingleBase,
                _ => PlanStrategy::BasePlusSupplementals,
            },
            signed: false,
            inbox_count: 1,
            foreign_count: 0,
            fail_on_overflow: true,
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("export planning failed: {}", escape(&e));
            return ExitCode::from(8);
        }
    };

    match args.format {
        CliExportFormat::Mdm => {
            let mut syncml = String::from("<SyncBody>\n");
            let mut entries = Vec::new();
            for (idx, unit) in plan.units.iter().enumerate() {
                let bytes = match compile_cip(&unit.policy) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("compile failed: {}", escape(&e.to_string()));
                        return ExitCode::from(8);
                    }
                };
                if bytes.len() > MDM_MAX_PAYLOAD_BYTES {
                    eprintln!(
                        "unit `{}` ({} bytes) exceeds MDM 350,000-byte limit",
                        escape(&unit.name),
                        bytes.len()
                    );
                    return ExitCode::from(8);
                }
                let bare = unit
                    .policy
                    .policy_id
                    .to_braced_upper()
                    .trim_start_matches('{')
                    .trim_end_matches('}')
                    .to_owned();
                let uri = format!("{MDM_APPCONTROL_POLICIES_URI}/{bare}/Policy");
                let b64 = BASE64_STANDARD.encode(&bytes);
                let cmd_id = idx + 1;
                syncml.push_str(&format!(
                    "  <Replace>\n    <CmdID>{cmd_id}</CmdID>\n    <Item>\n      <Target><LocURI>{uri}</LocURI></Target>\n      <Meta><Format xmlns=\"syncml:metinf\">b64</Format></Meta>\n      <Data>{b64}</Data>\n    </Item>\n  </Replace>\n"
                ));
                entries.push(serde_json::json!({
                    "unit": unit.name,
                    "oma_uri": uri,
                    "bytes": bytes.len(),
                }));
            }
            syncml.push_str("</SyncBody>\n");
            if let Err(e) = write_output_bytes(Some(&args.out), syncml.as_bytes()) {
                eprintln!("{}", escape(&e));
                return ExitCode::FAILURE;
            }
            if args.json {
                let out_json = serde_json::json!({
                    "format": "mdm",
                    "output": args.out.to_string_lossy(),
                    "entries": entries,
                });
                if let Ok(s) = render_json(&out_json) {
                    print!("{s}");
                }
            } else {
                println!(
                    "exported MDM SyncML ({} unit(s)) to {}",
                    entries.len(),
                    escape(&args.out.to_string_lossy())
                );
            }
            ExitCode::SUCCESS
        }
        CliExportFormat::Gpo => {
            let mut pols: Vec<_> = plan
                .units
                .iter()
                .map(|u| {
                    let mut p = u.policy.clone();
                    if u.role == PolicyUnitRole::BlocklistBase {
                        strip_allow_all_rules(&mut p);
                    }
                    p
                })
                .collect();
            let mut folded = match merge_policies(&pols) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("GPO fold failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            pols.clear();
            folded.format = palisade_policy::native::ci::ir::PolicyFormat::SingleLegacy;
            folded.policy_id = palisade_policy::native::ci::LEGACY_ENTERPRISE_POLICY_TYPE_ID;
            folded.base_policy_id = palisade_policy::native::ci::LEGACY_ENTERPRISE_POLICY_TYPE_ID;
            folded.legacy_policy_type_id =
                Some(palisade_policy::native::ci::LEGACY_ENTERPRISE_POLICY_TYPE_ID);
            let bytes = match compile_cip(&folded) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("GPO compile failed: {}", escape(&e.to_string()));
                    return ExitCode::from(8);
                }
            };
            if let Err(e) = std::fs::create_dir_all(&args.out)
                .and_then(|()| std::fs::write(args.out.join(LEGACY_POLICY_FILENAME), &bytes))
            {
                eprintln!("{}", escape(&e.to_string()));
                return ExitCode::FAILURE;
            }
            if args.json {
                let out_json = serde_json::json!({
                    "format": "gpo",
                    "output_dir": args.out.to_string_lossy(),
                    "file": LEGACY_POLICY_FILENAME,
                    "bytes": bytes.len(),
                    "requires_reboot": true,
                });
                if let Ok(s) = render_json(&out_json) {
                    print!("{s}");
                }
            } else {
                println!(
                    "exported GPO {} ({} bytes, reboot required) to {}",
                    LEGACY_POLICY_FILENAME,
                    bytes.len(),
                    escape(&args.out.to_string_lossy())
                );
            }
            ExitCode::SUCCESS
        }
        CliExportFormat::Offline => {
            if let Err(e) = std::fs::create_dir_all(&args.out) {
                eprintln!("{}", escape(&e.to_string()));
                return ExitCode::FAILURE;
            }
            let mut manifest_units = Vec::new();
            for unit in &plan.units {
                let bin = match compile_cip(&unit.policy) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("compile failed: {}", escape(&e.to_string()));
                        return ExitCode::from(8);
                    }
                };
                let fp = match inspect_cip(&bin) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("inspect failed: {}", escape(&e.to_string()));
                        return ExitCode::from(8);
                    }
                };
                let xml = match emit_xml(&unit.policy, &XmlEmitOptions::default()) {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("XML emit failed: {}", escape(&e.to_string()));
                        return ExitCode::from(8);
                    }
                };
                let xml_name = format!(
                    "{}.xml",
                    unit.filename
                        .trim_end_matches(".cip")
                        .trim_end_matches(".p7b")
                );
                if let Err(e) = std::fs::write(args.out.join(&unit.filename), &bin)
                    .and_then(|()| std::fs::write(args.out.join(&xml_name), &xml))
                {
                    eprintln!("{}", escape(&e.to_string()));
                    return ExitCode::FAILURE;
                }
                manifest_units.push(serde_json::json!({
                    "policy_id": unit.policy.policy_id.to_braced_upper(),
                    "base_policy_id": unit.policy.base_policy_id.to_braced_upper(),
                    "name": unit.name,
                    "version": unit.policy.version.to_string(),
                    "binary_file": unit.filename,
                    "xml_file": xml_name,
                    "raw_sha256": fp.raw_sha256,
                    "signed": unit.signed,
                    "requires_reboot": unit.requires_reboot,
                }));
            }
            let manifest = serde_json::json!({
                "schema_version": 1,
                "target": plan.target.name,
                "units": manifest_units,
                "requires_reboot": plan.requires_reboot,
            });
            if let Ok(s) = render_json(&manifest)
                && let Err(e) = std::fs::write(args.out.join("manifest.json"), s.as_bytes())
            {
                eprintln!("{}", escape(&e.to_string()));
                return ExitCode::FAILURE;
            }
            if args.json {
                if let Ok(s) = render_json(&manifest) {
                    print!("{s}");
                }
            } else {
                println!(
                    "exported offline bundle ({} unit(s)) to {}",
                    plan.units.len(),
                    escape(&args.out.to_string_lossy())
                );
            }
            ExitCode::SUCCESS
        }
    }
}

// ---------------------------------------------------------------------------
// Cryptographic PKCS#7 SignedData verification (`pal native sign --verify`)
// ---------------------------------------------------------------------------

/// Maximum size of a `--trusted-cert` file (256 KiB).
const MAX_TRUSTED_CERT_BYTES: u64 = 256 * 1024;
/// Maximum embedded certificates inspected in one PKCS#7 envelope.
const MAX_PKCS7_EMBEDDED_CERTS: usize = 64;
/// DER OID `1.2.840.113549.1.1.1` (`rsaEncryption`).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// DER OID `1.2.840.113549.1.1.11` (`sha256WithRSAEncryption`).
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
/// DER OID `1.2.840.113549.1.1.12` (`sha384WithRSAEncryption`).
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
/// DER OID `1.2.840.113549.1.1.13` (`sha512WithRSAEncryption`).
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
/// DER OID `1.2.840.113549.1.9.3` (`contentType`).
const OID_ATTR_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
/// DER OID `1.2.840.113549.1.9.4` (`messageDigest`).
const OID_ATTR_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

struct TrustedCert {
    summary: CertSummary,
    issuer_tlv: Vec<u8>,
    serial_bytes: Vec<u8>,
    rsa_pubkey_der: Option<Vec<u8>>,
}

#[derive(Debug)]
struct CryptoVerifiedPolicy {
    structural: palisade_policy::native::ci::signing::VerifiedSignedEnvelope,
    signer_thumbprints: Vec<String>,
}

fn load_trusted_cert(path: &Path) -> Result<TrustedCert, String> {
    let raw = crate::local_file::read_bounded(path, MAX_TRUSTED_CERT_BYTES)?;
    let der = decode_cert_pem_or_der(&raw)?;
    parse_trusted_cert_der(&der)
}

fn decode_cert_pem_or_der(bytes: &[u8]) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains(BEGIN)
    {
        let body: String = text
            .lines()
            .skip_while(|l| !l.trim().starts_with(BEGIN))
            .skip(1)
            .take_while(|l| !l.trim().starts_with(END))
            .map(str::trim)
            .collect();
        return BASE64_STANDARD
            .decode(body.as_bytes())
            .map_err(|_| "invalid PEM certificate encoding".to_owned());
    }
    Ok(bytes.to_vec())
}

fn parse_trusted_cert_der(der: &[u8]) -> Result<TrustedCert, String> {
    let summary =
        CertSummary::from_der(der).map_err(|e| format!("invalid X.509 certificate: {e}"))?;
    let (issuer_tlv, serial_bytes, rsa_pubkey_der) = extract_cert_identity_and_rsa_key(der)?;
    Ok(TrustedCert {
        summary,
        issuer_tlv,
        serial_bytes,
        rsa_pubkey_der,
    })
}

type DerTlv<'a> = (&'a [u8], &'a [u8], &'a [u8]);
type CertIdentity = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<DerTlv<'_>, String> {
    let Some(&tag) = input.first() else {
        return Err("unexpected end of DER input".to_owned());
    };
    if tag != expected_tag {
        return Err(format!(
            "unexpected DER tag 0x{tag:02x} (expected 0x{expected_tag:02x})"
        ));
    }
    let Some(&len_byte) = input.get(1) else {
        return Err("truncated DER length".to_owned());
    };
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2_usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 {
            return Err("invalid DER length encoding".to_owned());
        }
        let len_slice = input
            .get(2..2 + count)
            .ok_or_else(|| "truncated DER multi-byte length".to_owned())?;
        if len_slice.first() == Some(&0) {
            return Err("non-canonical DER length".to_owned());
        }
        let mut value = 0_usize;
        for &b in len_slice {
            value = (value << 8) | usize::from(b);
        }
        if value < 128 {
            return Err("non-canonical DER length".to_owned());
        }
        (value, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_owned())?;
    let full = input
        .get(..end)
        .ok_or_else(|| "DER element exceeds buffer".to_owned())?;
    let body = input
        .get(header_len..end)
        .ok_or_else(|| "DER element exceeds buffer".to_owned())?;
    let rest = input
        .get(end..)
        .ok_or_else(|| "DER element exceeds buffer".to_owned())?;
    Ok((full, body, rest))
}

fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 128 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
    } else {
        let len_u32 = u32::try_from(len).unwrap_or(u32::MAX);
        if len_u32 <= 0xFF_FFFF {
            let b = len_u32.to_be_bytes();
            out.push(0x83);
            out.extend_from_slice(&b[1..]);
        } else {
            out.push(0x84);
            out.extend_from_slice(&len_u32.to_be_bytes());
        }
    }
    out.extend_from_slice(body);
    out
}

/// Extracts `(issuer_tlv, serial_bytes, optional_rsa_pubkey_der)` from an X.509 DER certificate.
fn extract_cert_identity_and_rsa_key(cert_der: &[u8]) -> Result<CertIdentity, String> {
    let (_, cert_seq, trailing) = read_der_tlv(cert_der, 0x30)?;
    if !trailing.is_empty() {
        return Err("trailing bytes after X.509 certificate".to_owned());
    }
    let (_, mut tbs, _) = read_der_tlv(cert_seq, 0x30)?;
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, after_ver) = read_der_tlv(tbs, 0xA0)?;
        tbs = after_ver;
    }
    let (_, serial_bytes, rest) = read_der_tlv(tbs, 0x02)?;
    let (_, _, rest) = read_der_tlv(rest, 0x30)?; // signature AlgorithmIdentifier
    let (issuer_tlv, _, rest) = read_der_tlv(rest, 0x30)?; // issuer Name
    let (_, _, rest) = read_der_tlv(rest, 0x30)?; // validity
    let (_, _, rest) = read_der_tlv(rest, 0x30)?; // subject
    let (_, spki_body, _) = read_der_tlv(rest, 0x30)?; // subjectPublicKeyInfo

    let (_, alg_body, spki_rest) = read_der_tlv(spki_body, 0x30)?;
    let (_, alg_oid, _) = read_der_tlv(alg_body, 0x06)?;
    let (_, bit_string, _) = read_der_tlv(spki_rest, 0x03)?;

    let rsa_pubkey = if alg_oid == OID_RSA_ENCRYPTION {
        let Some((&unused_bits, key_der)) = bit_string.split_first() else {
            return Err("empty SubjectPublicKeyInfo BIT STRING".to_owned());
        };
        if unused_bits != 0 {
            return Err("non-zero unused bits in RSA SubjectPublicKeyInfo".to_owned());
        }
        Some(key_der.to_vec())
    } else {
        None
    };

    Ok((issuer_tlv.to_vec(), serial_bytes.to_vec(), rsa_pubkey))
}

fn verify_pkcs7_crypto(
    input: &[u8],
    trusted_certs: &[TrustedCert],
) -> Result<CryptoVerifiedPolicy, String> {
    if trusted_certs.is_empty() {
        return Err("at least one --trusted-cert is required".to_owned());
    }

    // 1. Run structural check first (validates outer framing, eContentType, messageDigest).
    let structural =
        verify_pkcs7_structure(input).map_err(|e| format!("invalid PKCS#7 structure: {e}"))?;
    if !structural.message_digest_verified {
        return Err("PKCS#7 messageDigest attribute missing or mismatched".to_owned());
    }

    // 2. Parse SignedData strictly to extract certificates and SignerInfos.
    let (_, content_info, trailing) = read_der_tlv(input, 0x30)?;
    if !trailing.is_empty() {
        return Err("trailing bytes after PKCS#7 ContentInfo".to_owned());
    }
    let (_, _, rest) = read_der_tlv(content_info, 0x06)?;
    let (_, explicit_0, rest_after_content) = read_der_tlv(rest, 0xA0)?;
    if !rest_after_content.is_empty() {
        return Err("trailing bytes in PKCS#7 ContentInfo".to_owned());
    }
    let (_, signed_data, trailing_sd) = read_der_tlv(explicit_0, 0x30)?;
    if !trailing_sd.is_empty() {
        return Err("trailing bytes after PKCS#7 SignedData".to_owned());
    }

    let (_, _, rest) = read_der_tlv(signed_data, 0x02)?; // version
    let (_, _, rest) = read_der_tlv(rest, 0x31)?; // digestAlgorithms
    let (_, encap_body, mut tail) = read_der_tlv(rest, 0x30)?; // encapContentInfo
    let (_, econtent_oid, after_eoid) = read_der_tlv(encap_body, 0x06)?;
    if econtent_oid != OS_CI_POLICY_CONTENT_OID_DER {
        return Err("unexpected PKCS#7 encapsulated content OID".to_owned());
    }
    let (_, econtent_wrap, econtent_trailing) = read_der_tlv(after_eoid, 0xA0)?;
    if !econtent_trailing.is_empty() {
        return Err("trailing bytes in PKCS#7 encapContentInfo".to_owned());
    }
    let (_, raw_payload, payload_trailing) = read_der_tlv(econtent_wrap, 0x04)?;
    if !payload_trailing.is_empty() {
        return Err("trailing bytes in PKCS#7 eContent OCTET STRING".to_owned());
    }

    // Optional certificates [0] IMPLICIT
    let mut embedded_certs: Vec<Vec<u8>> = Vec::new();
    if tail.first() == Some(&0xA0) {
        let (_, certs_body, after_certs) = read_der_tlv(tail, 0xA0)?;
        let mut cur = certs_body;
        while !cur.is_empty() {
            if embedded_certs.len() >= MAX_PKCS7_EMBEDDED_CERTS {
                return Err("too many embedded certificates in PKCS#7 SignedData".to_owned());
            }
            let (cert_tlv, _, next) = read_der_tlv(cur, 0x30)?;
            embedded_certs.push(cert_tlv.to_vec());
            cur = next;
        }
        tail = after_certs;
    }
    // Optional crls [1] IMPLICIT
    if tail.first() == Some(&0xA1) {
        let (_, _, after_crls) = read_der_tlv(tail, 0xA1)?;
        tail = after_crls;
    }

    // Build TrustConfig containing all supplied --trusted-cert anchors.
    let mut trust_config = TrustConfig::new();
    for (idx, tc) in trusted_certs.iter().enumerate() {
        trust_config
            .add_anchor(format!("trusted-cert-{idx}"), &tc.summary.der)
            .map_err(|e| format!("cannot register trusted certificate: {e}"))?;
    }

    let (_, signer_infos_body, tail_after_si) = read_der_tlv(tail, 0x31)?;
    if !tail_after_si.is_empty() {
        return Err("trailing bytes after PKCS#7 SignerInfos".to_owned());
    }

    let mut cur = signer_infos_body;
    let mut verified_thumbprints = Vec::new();
    while !cur.is_empty() {
        let (_, si_body, next) = read_der_tlv(cur, 0x30)?;
        let thumbprint = verify_single_signer_info(
            si_body,
            raw_payload,
            trusted_certs,
            &embedded_certs,
            &trust_config,
        )?;
        verified_thumbprints.push(thumbprint);
        cur = next;
    }

    if verified_thumbprints.is_empty() {
        return Err("PKCS#7 SignedData contains no verified SignerInfo".to_owned());
    }

    Ok(CryptoVerifiedPolicy {
        structural,
        signer_thumbprints: verified_thumbprints,
    })
}

fn verify_single_signer_info(
    si_body: &[u8],
    raw_payload: &[u8],
    trusted_certs: &[TrustedCert],
    embedded_certs: &[Vec<u8>],
    trust_config: &TrustConfig,
) -> Result<String, String> {
    let (_, ver_bytes, rest) = read_der_tlv(si_body, 0x02)?;
    if ver_bytes != [1] {
        return Err(
            "unsupported SignerInfo version (expected v1 IssuerAndSerialNumber)".to_owned(),
        );
    }
    // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber INTEGER }
    let (_, sid_body, rest) = read_der_tlv(rest, 0x30)?;
    let (sid_issuer_tlv, _, sid_rest) = read_der_tlv(sid_body, 0x30)?;
    let (_, sid_serial, sid_trailing) = read_der_tlv(sid_rest, 0x02)?;
    if !sid_trailing.is_empty() {
        return Err("trailing bytes in SignerInfo IssuerAndSerialNumber".to_owned());
    }

    // digestAlgorithm AlgorithmIdentifier
    let (_, digest_alg_body, rest) = read_der_tlv(rest, 0x30)?;
    let (_, digest_oid, _) = read_der_tlv(digest_alg_body, 0x06)?;
    let digest_alg = SigningDigestAlgorithm::from_oid_der(digest_oid)
        .ok_or_else(|| "unsupported SignerInfo digestAlgorithm OID".to_owned())?;

    // signedAttrs [0] IMPLICIT Attributes (required for authenticated contentType & messageDigest)
    if rest.first() != Some(&0xA0) {
        return Err("SignerInfo is missing required signedAttrs".to_owned());
    }
    let (_, attrs_body, rest) = read_der_tlv(rest, 0xA0)?;
    let expected_digest = digest_alg.digest(raw_payload);
    let mut saw_content_type = false;
    let mut saw_message_digest = false;
    let mut attr_cur = attrs_body;
    while !attr_cur.is_empty() {
        let (_, attr_seq, next) = read_der_tlv(attr_cur, 0x30)?;
        let (_, attr_oid, val_rest) = read_der_tlv(attr_seq, 0x06)?;
        let (_, val_set, val_trailing) = read_der_tlv(val_rest, 0x31)?;
        if !val_trailing.is_empty() {
            return Err("trailing bytes in SignerInfo attribute".to_owned());
        }
        if attr_oid == OID_ATTR_CONTENT_TYPE {
            if saw_content_type {
                return Err("duplicate contentType attribute in signedAttrs".to_owned());
            }
            let (_, ct_oid, ct_trailing) = read_der_tlv(val_set, 0x06)?;
            if !ct_trailing.is_empty() || ct_oid != OS_CI_POLICY_CONTENT_OID_DER {
                return Err(
                    "signedAttrs contentType does not match code integrity policy OID".to_owned(),
                );
            }
            saw_content_type = true;
        } else if attr_oid == OID_ATTR_MESSAGE_DIGEST {
            if saw_message_digest {
                return Err("duplicate messageDigest attribute in signedAttrs".to_owned());
            }
            let (_, md_bytes, md_trailing) = read_der_tlv(val_set, 0x04)?;
            if !md_trailing.is_empty() || md_bytes != expected_digest.as_slice() {
                return Err("signedAttrs messageDigest does not match policy digest".to_owned());
            }
            saw_message_digest = true;
        }
        attr_cur = next;
    }
    if !saw_content_type || !saw_message_digest {
        return Err("signedAttrs must contain both contentType and messageDigest".to_owned());
    }

    // RFC 5652 §5.4: verify signature over DER SET OF (tag 0x31) encoding of signedAttrs.
    let signed_attrs_set_der = encode_der_tlv(0x31, attrs_body);

    // signatureAlgorithm AlgorithmIdentifier
    let (_, sig_alg_body, rest) = read_der_tlv(rest, 0x30)?;
    let (_, sig_alg_oid, _) = read_der_tlv(sig_alg_body, 0x06)?;
    let verify_alg = resolve_rsa_verify_alg(sig_alg_oid, digest_alg)?;

    // signature OCTET STRING (encryptedDigest)
    let (_, encrypted_digest, _unsigned_attrs) = read_der_tlv(rest, 0x04)?;
    if encrypted_digest.is_empty() {
        return Err("SignerInfo contains empty encryptedDigest".to_owned());
    }

    // Resolve and trust-verify the signer certificate against --trusted-cert.
    let (signer_thumbprint, rsa_pubkey_der) = resolve_verified_signer_key(
        sid_issuer_tlv,
        sid_serial,
        trusted_certs,
        embedded_certs,
        trust_config,
    )?;

    ring::signature::UnparsedPublicKey::new(verify_alg, &rsa_pubkey_der)
        .verify(&signed_attrs_set_der, encrypted_digest)
        .map_err(|_| {
            "cryptographic signature verification failed over PKCS#7 signedAttrs".to_owned()
        })?;

    Ok(signer_thumbprint)
}

fn resolve_rsa_verify_alg(
    sig_alg_oid: &[u8],
    digest_alg: SigningDigestAlgorithm,
) -> Result<&'static dyn ring::signature::VerificationAlgorithm, String> {
    let matched_digest = if sig_alg_oid == OID_RSA_ENCRYPTION {
        digest_alg
    } else if sig_alg_oid == OID_SHA256_WITH_RSA {
        if digest_alg != SigningDigestAlgorithm::Sha256 {
            return Err(
                "signatureAlgorithm sha256WithRSAEncryption disagrees with digestAlgorithm"
                    .to_owned(),
            );
        }
        SigningDigestAlgorithm::Sha256
    } else if sig_alg_oid == OID_SHA384_WITH_RSA {
        if digest_alg != SigningDigestAlgorithm::Sha384 {
            return Err(
                "signatureAlgorithm sha384WithRSAEncryption disagrees with digestAlgorithm"
                    .to_owned(),
            );
        }
        SigningDigestAlgorithm::Sha384
    } else if sig_alg_oid == OID_SHA512_WITH_RSA {
        if digest_alg != SigningDigestAlgorithm::Sha512 {
            return Err(
                "signatureAlgorithm sha512WithRSAEncryption disagrees with digestAlgorithm"
                    .to_owned(),
            );
        }
        SigningDigestAlgorithm::Sha512
    } else {
        return Err(
            "unsupported PKCS#7 signatureAlgorithm (only RSA PKCS#1 v1.5 with SHA-256/384/512 is supported)"
                .to_owned(),
        );
    };
    Ok(match matched_digest {
        SigningDigestAlgorithm::Sha256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        SigningDigestAlgorithm::Sha384 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
        SigningDigestAlgorithm::Sha512 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
    })
}

fn resolve_verified_signer_key(
    sid_issuer_tlv: &[u8],
    sid_serial: &[u8],
    trusted_certs: &[TrustedCert],
    embedded_certs: &[Vec<u8>],
    trust_config: &TrustConfig,
) -> Result<(String, Vec<u8>), String> {
    // 1. Direct match against a pinned --trusted-cert leaf certificate.
    if let Some(pinned) = trusted_certs
        .iter()
        .find(|tc| tc.issuer_tlv == sid_issuer_tlv && tc.serial_bytes == sid_serial)
    {
        return require_rsa_key(
            &pinned.summary,
            pinned.rsa_pubkey_der.as_deref(),
            "pinned --trusted-cert",
        );
    }

    // 2. Match an embedded certificate by IssuerAndSerialNumber and verify its
    //    X.509 chain up to one of the supplied --trusted-cert anchors.
    let mut matched_idx = None;
    let mut matched_rsa = None;
    for (idx, cert_der) in embedded_certs.iter().enumerate() {
        let Ok((issuer_tlv, serial_bytes, rsa_key)) = extract_cert_identity_and_rsa_key(cert_der)
        else {
            continue;
        };
        if issuer_tlv == sid_issuer_tlv && serial_bytes == sid_serial {
            matched_idx = Some(idx);
            matched_rsa = rsa_key;
            break;
        }
    }
    let Some(signer_idx) = matched_idx else {
        return Err(
            "signer certificate matching IssuerAndSerialNumber not found in --trusted-cert or embedded certificates"
                .to_owned(),
        );
    };

    let report = build_chain(embedded_certs, signer_idx, trust_config)
        .map_err(|e| format!("failed to parse embedded signer certificate chain: {e}"))?;
    if !report.chain_complete || report.anchored_to.is_none() {
        return Err(
            "embedded signer certificate does not chain to any --trusted-cert trust anchor"
                .to_owned(),
        );
    }
    if !report.issues.is_empty() {
        return Err(format!(
            "signer certificate chain validation failed: {:?}",
            report.issues
        ));
    }
    if !report.meets_min_key_bits(2048, 256) {
        return Err("signer certificate chain uses a key smaller than 2048-bit RSA".to_owned());
    }
    let leaf = report
        .leaf_cert()
        .ok_or_else(|| "verified chain missing leaf certificate".to_owned())?;
    if !leaf.unhandled_critical_extensions.is_empty() {
        return Err("signer certificate contains unhandled critical extensions".to_owned());
    }
    require_rsa_key(leaf, matched_rsa.as_deref(), "embedded signer certificate")
}

fn require_rsa_key(
    summary: &CertSummary,
    rsa_pubkey_der: Option<&[u8]>,
    label: &str,
) -> Result<(String, Vec<u8>), String> {
    if summary.public_key_alg != KeyAlgorithm::Rsa {
        return Err(format!("{label} does not carry an RSA public key"));
    }
    if summary.key_bits.is_none_or(|bits| bits < 2048) {
        return Err(format!("{label} RSA key must be at least 2048 bits"));
    }
    let Some(key_der) = rsa_pubkey_der else {
        return Err(format!("{label} is missing RSA public key bytes"));
    };
    Ok((summary.sha256_thumbprint.clone(), key_der.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_policy::native::ci::signing::{
        CallbackPolicySigner, SignerBackendKind, SigningKeyMetadata, build_pkcs7_signed_data,
    };
    use rand_core::{TryCryptoRng, TryRng};
    use rsa::traits::PublicKeyParts as _;
    use rsa::{Pkcs1v15Sign, PrivateKey};
    use sha2::{Digest as _, Sha256};

    struct TestRng {
        seed: [u8; 32],
        counter: u64,
        buf: [u8; 32],
        used: usize,
    }

    impl TestRng {
        fn new(label: &str) -> Self {
            Self {
                seed: Sha256::digest(label.as_bytes()).into(),
                counter: 0,
                buf: [0; 32],
                used: 32,
            }
        }

        fn next_byte(&mut self) -> u8 {
            if self.used == 32 {
                let mut h = Sha256::new();
                h.update(self.seed);
                h.update(self.counter.to_le_bytes());
                self.buf = h.finalize().into();
                self.counter += 1;
                self.used = 0;
            }
            let b = self.buf[self.used];
            self.used += 1;
            b
        }
    }

    impl TryRng for TestRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for slot in dst {
                *slot = self.next_byte();
            }
            Ok(())
        }
    }

    impl TryCryptoRng for TestRng {}

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        encode_der_tlv(0x30, &body)
    }

    fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        encode_der_tlv(0x31, &body)
    }

    fn der_uint(bytes: &[u8]) -> Vec<u8> {
        let trimmed = bytes
            .iter()
            .position(|&b| b != 0)
            .map_or(&[0u8][..], |i| &bytes[i..]);
        let mut body = Vec::with_capacity(trimmed.len() + 1);
        if trimmed[0] & 0x80 != 0 {
            body.push(0);
        }
        body.extend_from_slice(trimmed);
        encode_der_tlv(0x02, &body)
    }

    fn der_bits(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0);
        body.extend_from_slice(bytes);
        encode_der_tlv(0x03, &body)
    }

    fn der_cn(cn: &str) -> Vec<u8> {
        let oid_cn = encode_der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = encode_der_tlv(0x0C, cn.as_bytes());
        der_seq(&[der_set(&[der_seq(&[oid_cn, val])])])
    }

    fn make_self_signed_rsa_cert(
        label: &str,
        cn: &str,
        serial: &[u8],
    ) -> (PrivateKey, Vec<u8>, Vec<u8>) {
        let mut rng = TestRng::new(label);
        let key = PrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_pub = der_seq(&[der_uint(&key.n_bytes()), der_uint(&key.e_bytes())]);
        let rsa_alg = der_seq(&[
            encode_der_tlv(0x06, OID_RSA_ENCRYPTION),
            encode_der_tlv(0x05, &[]),
        ]);
        let sha256_rsa_alg = der_seq(&[
            encode_der_tlv(0x06, OID_SHA256_WITH_RSA),
            encode_der_tlv(0x05, &[]),
        ]);
        let spki = der_seq(&[rsa_alg, der_bits(&rsa_pub)]);
        let name = der_cn(cn);
        let validity = der_seq(&[
            encode_der_tlv(0x17, b"250101000000Z"),
            encode_der_tlv(0x17, b"350101000000Z"),
        ]);
        let version = encode_der_tlv(0xA0, &der_uint(&[2]));
        let tbs = der_seq(&[
            version,
            der_uint(serial),
            sha256_rsa_alg.clone(),
            name.clone(),
            validity,
            name.clone(),
            spki,
        ]);
        let sig = key
            .sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&tbs))
            .unwrap();
        let cert = der_seq(&[tbs, sha256_rsa_alg, der_bits(&sig)]);
        (key, name, cert)
    }

    #[test]
    fn pkcs7_crypto_verify_accepts_real_rsa_and_rejects_forged_or_untrusted() {
        let (key, issuer_der, cert_der) = make_self_signed_rsa_cert(
            "native-verify-test-1",
            "Palisade Test Signer",
            &[0x07, 0x42],
        );
        let (_, _, other_cert_der) =
            make_self_signed_rsa_cert("native-verify-test-other", "Other Signer", &[0x09, 0x99]);

        let trusted = vec![parse_trusted_cert_der(&cert_der).unwrap()];
        let wrong_trusted = vec![parse_trusted_cert_der(&other_cert_der).unwrap()];

        let meta = SigningKeyMetadata {
            key_id: "rsa-test".to_owned(),
            backend: SignerBackendKind::LocalSoftware,
            role: SignerRole::UpdatePolicySigner,
            algorithm: SigningKeyAlgorithm::Rsa2048,
            subject_cn: "Palisade Test Signer".to_owned(),
            issuer_cn: "Palisade Test Signer".to_owned(),
            cert_tbs_sha256_hex: "00".repeat(32),
            cert_serial: vec![0x07, 0x42],
            cert_issuer_der: issuer_der.clone(),
            cert_chain_der: vec![cert_der.clone()],
            requires_dual_approval: false,
        };
        let signer = CallbackPolicySigner::new(meta.clone(), move |digest, alg| {
            assert_eq!(alg, SigningDigestAlgorithm::Sha256);
            key.sign(Pkcs1v15Sign::new::<Sha256>(), digest)
                .map_err(|e| {
                    palisade_policy::native::ci::signing::SigningError::BackendFailure(
                        e.to_string(),
                    )
                })
        })
        .unwrap();

        let payload = b"synthetic-cip-binary-payload-v1";
        let signed =
            build_pkcs7_signed_data(payload, &signer, SigningDigestAlgorithm::Sha256).unwrap();

        // 1. Valid real RSA signature + matching trusted cert verifies cryptographically.
        let ok = verify_pkcs7_crypto(&signed, &trusted).unwrap();
        assert_eq!(ok.signer_thumbprints.len(), 1);

        // 2. Wrong trusted cert is rejected.
        assert!(verify_pkcs7_crypto(&signed, &wrong_trusted).is_err());

        // 3. Forged signature with valid structural messageDigest (e.g. LabSoftwareSigner
        //    or attacker-updated messageDigest + arbitrary signature bytes) is REJECTED!
        let forged_signer =
            CallbackPolicySigner::new(meta, |_digest, _alg| Ok(vec![0xAA; 256])).unwrap();
        let forged =
            build_pkcs7_signed_data(payload, &forged_signer, SigningDigestAlgorithm::Sha256)
                .unwrap();
        assert!(
            verify_pkcs7_structure(&forged)
                .unwrap()
                .message_digest_verified
        );
        let err = verify_pkcs7_crypto(&forged, &trusted).unwrap_err();
        assert!(
            err.contains("cryptographic signature verification failed"),
            "{err}"
        );

        // 4. LabSoftwareSigner output fails cryptographic verification too.
        let lab = LabSoftwareSigner::new(
            "lab-key",
            SignerRole::UpdatePolicySigner,
            SigningKeyAlgorithm::Rsa3072,
            "Lab",
            "Lab CA",
            b"lab-key",
        )
        .unwrap();
        let lab_signed =
            build_pkcs7_signed_data(payload, &lab, SigningDigestAlgorithm::Sha256).unwrap();
        assert!(verify_pkcs7_crypto(&lab_signed, &trusted).is_err());
    }
}
