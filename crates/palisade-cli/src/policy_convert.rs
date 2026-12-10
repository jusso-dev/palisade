//! `pal policy convert` and `pal policy export` (#194): migrate OS-native
//! and generic rule lists into a draft Palisade policy, with a fidelity
//! report, and export a policy's rules as YAML or CSV.
//!
//! Conversion is offline and never activates anything: it writes a draft
//! YAML document to review, validate and publish. `--dry-run` writes
//! nothing and reports what would be created, updated or removed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use palisade_policy::dsl::{self, Limits};
use palisade_policy::interop::list::{ColumnMap, ListOptions, ListTarget};
use palisade_policy::interop::merge::{ChangeSet, MergeMode, merge};
use palisade_policy::interop::{
    self, GovernanceDefaults, ImportError, ImportOptions, ImportOutcome, SourceFormat,
    ci_xml::{self, Source},
    export, legacy_xml, list,
};
use palisade_policy::model::{Date, PolicyDocument, RuleSetKind};
use serde::Serialize;

use crate::output::escape;

/// Largest source file read, in bytes.
const MAX_SOURCE_BYTES: u64 = 256 * 1024 * 1024;

/// The source format, or `auto` to detect it from the content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum FromFormat {
    /// Detect from the content (magic bytes, XML root element, text shape).
    Auto,
    /// OS-native code integrity policy XML.
    CiXml,
    /// OS-native compiled code integrity policy (experimental).
    CiBinary,
    /// OS-native legacy rule-collection policy XML.
    LegacyXml,
    /// CSV with a header row.
    Csv,
    /// A JSON array of objects.
    Json,
    /// One JSON object per line.
    Ndjson,
    /// One hash per line (IOC list), imported as a deny list.
    HashList,
}

impl FromFormat {
    const fn source_format(self) -> Option<SourceFormat> {
        match self {
            Self::Auto => None,
            Self::CiXml => Some(SourceFormat::CiXml),
            Self::CiBinary => Some(SourceFormat::CiBinary),
            Self::LegacyXml => Some(SourceFormat::LegacyXml),
            Self::Csv => Some(SourceFormat::Csv),
            Self::Json => Some(SourceFormat::Json),
            Self::Ndjson => Some(SourceFormat::Ndjson),
            Self::HashList => Some(SourceFormat::HashList),
        }
    }
}

/// The kind of rule set a list is imported into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum TargetKind {
    /// Rules that allow.
    Allow,
    /// Rules that deny.
    Deny,
}

/// The merge mode with `--into`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// Add new rules and update matching ones (by ID, or by equivalent match).
    Merge,
    /// Replace the targeted rule sets' rules entirely.
    Replace,
}

/// Arguments for `pal policy convert`.
#[derive(Debug, Args)]
pub struct ConvertArgs {
    /// Source files. Several code integrity policies (base and supplementals)
    /// are imported as one set; a directory imports every `.xml`, `.cip` and
    /// `.p7b` file in it.
    #[arg(required = true)]
    pub sources: Vec<PathBuf>,
    /// The source format.
    #[arg(long, value_enum, default_value_t = FromFormat::Auto)]
    pub from: FromFormat,
    /// Write the draft YAML here. Unset prints it to standard output.
    #[arg(long, short)]
    pub out: Option<PathBuf>,
    /// Write the fidelity report here, as JSON (`.json`) or Markdown (any other extension).
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Merge the draft into this existing policy instead of writing it alone.
    #[arg(long)]
    pub into: Option<PathBuf>,
    /// How the draft is combined with `--into`.
    #[arg(long, value_enum, default_value_t = ModeArg::Merge, requires = "into")]
    pub mode: ModeArg,
    /// With `--mode replace`, write the existing policy here first.
    #[arg(long, requires = "into")]
    pub backup: Option<PathBuf>,
    /// Report what would change, and the fidelity report, without writing anything.
    #[arg(long)]
    pub dry_run: bool,
    /// Derive fresh rule and rule set IDs, so a repeated import does not collide.
    #[arg(long)]
    pub regenerate_ids: bool,
    /// Import every rule disabled, for review.
    #[arg(long)]
    pub import_disabled: bool,
    /// Keep the source's enforce mode instead of importing in audit.
    #[arg(long)]
    pub keep_mode: bool,
    /// Accept the compiled binary code integrity format (experimental, lossy).
    #[arg(long)]
    pub experimental_binary: bool,
    /// The draft policy's name.
    #[arg(long)]
    pub name: Option<String>,
    /// Owner for imported rules that have none.
    #[arg(long)]
    pub owner: Option<String>,
    /// Ticket reference for imported rules that have none.
    #[arg(long)]
    pub ticket: Option<String>,
    /// Review date (`YYYY-MM-DD`) for imported rules that have none.
    #[arg(long, value_name = "DATE")]
    pub review_by: Option<String>,
    /// Lists: a YAML or JSON column map (`columns: {header: column}`).
    #[arg(long, value_name = "FILE")]
    pub map: Option<PathBuf>,
    /// Lists: skip invalid rows (reported) instead of failing.
    #[arg(long)]
    pub skip_invalid: bool,
    /// Lists: the target rule set's name.
    #[arg(long, value_name = "NAME")]
    pub target: Option<String>,
    /// Lists: whether the target rule set allows or denies.
    #[arg(long, value_enum)]
    pub target_kind: Option<TargetKind>,
    /// Emit a machine-readable JSON summary (report, guardrails, changes).
    #[arg(long)]
    pub json: bool,
}

/// The export format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// The canonical Palisade YAML.
    Yaml,
    /// One CSV row per rule.
    Csv,
}

/// Arguments for `pal policy export`.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// The policy (YAML or JSON).
    pub file: PathBuf,
    /// The export format.
    #[arg(long, value_enum, default_value_t = ExportFormat::Yaml)]
    pub format: ExportFormat,
    /// Write here. Unset prints to standard output.
    #[arg(long, short)]
    pub out: Option<PathBuf>,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    crate::local_file::read_bounded(path, MAX_SOURCE_BYTES)
        .map_err(|e| format!("{}: {e}", escape(&path.to_string_lossy())))
}

fn read_policy(path: &Path) -> Result<PolicyDocument, String> {
    let bytes = crate::local_file::read_bounded(path, Limits::DEFAULT.max_bytes as u64)
        .map_err(|e| format!("{}: {e}", escape(&path.to_string_lossy())))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("{}: not UTF-8: {e}", escape(&path.to_string_lossy())))?;
    dsl::from_str(text)
        .map(dsl::YamlDocument::into_document)
        .map_err(|e| format!("{}: {}", escape(&path.to_string_lossy()), e.message()))
}

/// Expands directories into their policy files, sorted by name.
fn expand(sources: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for s in sources {
        if s.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(s)
                .map_err(|e| format!("{}: {e}", escape(&s.to_string_lossy())))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension().is_some_and(|x| {
                            let x = x.to_string_lossy().to_ascii_lowercase();
                            matches!(x.as_str(), "xml" | "cip" | "p7b")
                        })
                })
                .collect();
            files.sort();
            out.extend(files);
        } else {
            out.push(s.clone());
        }
    }
    if out.is_empty() {
        return Err("no source files".to_owned());
    }
    Ok(out)
}

fn import_options(args: &ConvertArgs) -> Result<ImportOptions, String> {
    let review_by = match &args.review_by {
        Some(d) => Some(
            Date::parse(d)
                .ok_or_else(|| format!("--review-by `{}` is not a YYYY-MM-DD date", escape(d)))?,
        ),
        None => None,
    };
    Ok(ImportOptions {
        policy_name: args.name.clone(),
        force_audit: !args.keep_mode,
        import_disabled: args.import_disabled,
        // The salt only has to differ between imports; the source paths and
        // the process ID are enough without reading the clock.
        id_salt: args
            .regenerate_ids
            .then(|| format!("regenerate:{}:{:?}", std::process::id(), args.sources)),
        governance: GovernanceDefaults {
            owner: args.owner.clone(),
            ticket: args.ticket.clone(),
            review_by,
        },
        allow_experimental_binary: args.experimental_binary,
        ..ImportOptions::default()
    })
}

fn list_options(args: &ConvertArgs, format: SourceFormat) -> Result<ListOptions, String> {
    let map = match &args.map {
        Some(p) => {
            let bytes = read(p)?;
            let text = std::str::from_utf8(&bytes).map_err(|e| format!("--map: {e}"))?;
            let value = dsl::to_json_value(text, &Limits::DEFAULT)
                .map_err(|e| format!("--map: {}", e.message()))?;
            serde_json::from_value::<ColumnMap>(value).map_err(|e| format!("--map: {e}"))?
        }
        None => ColumnMap::default(),
    };
    let target = match (&args.target, args.target_kind) {
        (None, None) => None,
        (name, kind) => {
            let kind = match kind {
                Some(TargetKind::Deny) => RuleSetKind::Blocklist,
                Some(TargetKind::Allow) => RuleSetKind::Allowlist,
                None if format == SourceFormat::HashList => RuleSetKind::Blocklist,
                None => RuleSetKind::Allowlist,
            };
            Some(ListTarget {
                rule_set: name.clone().unwrap_or_else(|| "Imported rules".to_owned()),
                kind,
            })
        }
    };
    Ok(ListOptions {
        map,
        skip_invalid: args.skip_invalid,
        target,
        format: Some(format),
    })
}

fn convert(args: &ConvertArgs) -> Result<ImportOutcome, String> {
    let paths = expand(&args.sources)?;
    let opts = import_options(args)?;
    let mut files = Vec::with_capacity(paths.len());
    for p in &paths {
        files.push((p.to_string_lossy().into_owned(), read(p)?));
    }
    let format = match args.from.source_format() {
        Some(f) => f,
        None => interop::detect_format(&files[0].1).ok_or_else(|| {
            format!(
                "{}: cannot tell the format; pass --from",
                escape(&files[0].0)
            )
        })?,
    };
    let err = |e: ImportError| e.to_string();
    match format {
        SourceFormat::CiXml | SourceFormat::CiBinary => {
            let sources: Vec<Source<'_>> = files
                .iter()
                .map(|(label, bytes)| Source { label, bytes })
                .collect();
            ci_xml::import_set(&sources, &opts).map_err(err)
        }
        _ if files.len() > 1 => Err(format!(
            "only code integrity policies are imported as a set; {} takes one file",
            format.as_str()
        )),
        SourceFormat::LegacyXml => legacy_xml::import(&files[0].1, &opts).map_err(err),
        SourceFormat::Csv | SourceFormat::Json | SourceFormat::Ndjson | SourceFormat::HashList => {
            let lo = list_options(args, format)?;
            list::import(&files[0].1, &lo, &opts).map_err(err)
        }
        SourceFormat::PalisadeYaml => Err(
            "the source is already a Palisade policy; use `pal policy export` or `pal policy validate`"
                .to_owned(),
        ),
    }
}

#[derive(Serialize)]
struct Summary<'a> {
    dry_run: bool,
    report: &'a interop::FidelityReport,
    warnings: &'a [interop::DraftFinding],
    guardrails: &'a [palisade_policy::analysis::guardrails::RuleGuardFinding],
    carry_over: &'a interop::NativeCarryOver,
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<&'a ChangeSet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    out: Option<String>,
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", escape(&path.to_string_lossy())))
}

fn print_human(outcome: &ImportOutcome, changes: Option<&ChangeSet>, dry_run: bool) {
    let s = outcome.report.summary;
    eprintln!(
        "fidelity: {} mapped, {} approximated, {} unsupported, {} informational",
        s.mapped, s.approximated, s.unsupported, s.informational
    );
    for item in outcome
        .report
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.fidelity,
                interop::Fidelity::Approximated | interop::Fidelity::Unsupported
            )
        })
        .take(50)
    {
        eprintln!(
            "  {} {} {}: {}",
            item.fidelity.as_str(),
            escape(&item.construct),
            escape(&item.source),
            escape(&item.detail)
        );
    }
    let mut by_code: BTreeMap<&str, usize> = BTreeMap::new();
    for g in &outcome.guardrails {
        *by_code.entry(g.code).or_default() += 1;
    }
    for (code, n) in by_code {
        eprintln!("guardrail {code}: {n} rule(s)");
    }
    if let Some(c) = changes {
        eprintln!(
            "changes: {} rule set(s) added, {} rule(s) created, {} updated, {} unchanged, {} removed",
            c.created_rule_sets.len(),
            c.created.len(),
            c.updated.len(),
            c.unchanged,
            c.removed.len()
        );
    }
    if dry_run {
        eprintln!("dry run: nothing written");
    }
}

/// Runs `pal policy convert`.
pub fn run_convert(args: &ConvertArgs) -> ExitCode {
    match run_convert_inner(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run_convert_inner(args: &ConvertArgs) -> Result<(), String> {
    let outcome = convert(args)?;
    let mut changes = None;
    let document = match &args.into {
        Some(into) => {
            let existing = read_policy(into)?;
            let mode = match args.mode {
                ModeArg::Merge => MergeMode::Merge,
                ModeArg::Replace => MergeMode::Replace,
            };
            if let Some(backup) = &args.backup
                && !args.dry_run
            {
                let yaml = dsl::to_string(&existing).map_err(|e| e.to_string())?;
                write_file(backup, yaml.as_bytes())?;
            }
            let (merged, c) =
                merge(&existing, &outcome.document, mode).map_err(|e| e.to_string())?;
            changes = Some(c);
            merged
        }
        None => outcome.document.clone(),
    };
    let yaml = dsl::to_string(&document).map_err(|e| e.to_string())?;
    if !args.dry_run {
        if let Some(path) = &args.report {
            let is_json = path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("json"));
            let body = if is_json {
                serde_json::to_string_pretty(&outcome.report).map_err(|e| e.to_string())?
            } else {
                outcome.report.to_markdown()
            };
            write_file(path, body.as_bytes())?;
        }
        match &args.out {
            Some(path) => write_file(path, yaml.as_bytes())?,
            None if !args.json => print!("{yaml}"),
            None => {}
        }
    }
    if args.json {
        let summary = Summary {
            dry_run: args.dry_run,
            report: &outcome.report,
            warnings: &outcome.warnings,
            guardrails: &outcome.guardrails,
            carry_over: &outcome.carry_over,
            changes: changes.as_ref(),
            out: args.out.as_ref().map(|p| p.to_string_lossy().into_owned()),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
        );
    } else {
        print_human(&outcome, changes.as_ref(), args.dry_run);
    }
    Ok(())
}

/// Runs `pal policy export`.
pub fn run_export(args: &ExportArgs) -> ExitCode {
    let result = read_policy(&args.file).and_then(|doc| {
        let body = match args.format {
            ExportFormat::Yaml => dsl::to_string(&doc).map_err(|e| e.to_string())?,
            ExportFormat::Csv => export::rules_csv(&doc),
        };
        match &args.out {
            Some(p) => write_file(p, body.as_bytes()),
            None => {
                print!("{body}");
                Ok(())
            }
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
