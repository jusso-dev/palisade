//! Offline OS-native policy compiler, validator, binary codec and legacy
//! rule-collection commands (`pal native`, #80, #81, #82, #84, #86).

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use palisade_policy::dsl::{self, Limits};
use palisade_policy::model::Mode;
use palisade_policy::native::ci::bin::{
    FormatVersion, MAX_CIP_BYTES, compile_cip, compile_cip_with_version, inspect_cip,
};
use palisade_policy::native::ci::translate::{
    EmptyFileIdentityStore, OnUntranslatable, TargetProfile, TranslateOptions, TranslationProfile,
    translate_policy,
};
use palisade_policy::native::ci::xml::{
    LineEnding, MAX_XML_BYTES, ValidationSeverity, XmlEmitOptions, XmlEncoding, emit_xml,
    merge_policies, parse_xml, validate_xml_ir,
};
use palisade_policy::native::rulecoll::{
    BaselineOptions, CollectionType, EnforcementMode, RuleCollSeverity, RuleCollTranslateOptions,
    emit_fragment, emit_xml as emit_rulecoll_xml, hardened_os_baseline, lint_rulecoll,
    parse_xml as parse_rulecoll_xml, translate_to_rulecoll,
};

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

/// Executes a `pal native` command.
pub fn run(command: Command) -> ExitCode {
    match command {
        Command::Ci { command } => run_ci(command),
        Command::Rulecoll { command } => run_rulecoll(command),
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
