//! Script-policy CLI commands: `pal script-types`, `pal verify script`, and
//! `pal rule test` (#92, #95, #99).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use palisade_fileid::hash::{AlgorithmSet, HashAlgorithm, HashOptions, HashStatus, hash_file};
use palisade_fileid::script::jar::{
    JarOptions, JarSignatureReport, JarSignerStatus, JarSigningState, verify_jar_file,
};
use palisade_fileid::script::python_stub::{DEFAULT_MAX_STUB_FILE_SIZE, inspect_python_stub_file};
use palisade_fileid::script::{
    ScriptKind as FileIdScriptKind, ScriptOptions, ScriptSigningState, verify_script_file,
};
use palisade_policy::context::cmdline::normalize_cmdline;
use palisade_policy::context::{EvaluationContext, ProcessContext};
use palisade_policy::decision::TraceId;
use palisade_policy::dsl;
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::model::{
    Field, Metadata, Mode, ObjectType, Policy, PolicyDocument, PolicyId, PolicySettings,
    PrecedenceModel, ScriptKind as PolicyScriptKind,
};
use palisade_policy::schema;
use palisade_policy::scripts::extractor::extract_for_processor;
use palisade_policy::scripts::lolbin::LolbinPack;
use palisade_policy::scripts::powershell::builtin_argument_rule_set;
use palisade_policy::scripts::registry::{ScriptRegistry, ScriptTypeId};
use serde_json::{Value, json};

use crate::output::{Format, render};

/// Subcommands under `pal script-types` (#92).
#[derive(Debug, Subcommand)]
pub enum ScriptTypesCommand {
    /// List all registered script types (built-in and any custom types from `--policy`).
    List {
        /// Optional policy file (JSON or YAML) to include custom script types and effective modes.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Print output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show detailed metadata, extensions, and processors for one script type.
    Show {
        /// Script type slug (for example `powershell`, `vbscript`, `python`, `java_archive`).
        id: String,
        /// Optional policy file (JSON or YAML) to include custom script types and effective mode.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Print output as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Arguments for `pal verify script <path>` (#95).
#[derive(Debug, Args)]
pub struct VerifyScriptArgs {
    /// Path to the script, JAR, or Python launcher stub to inspect and verify.
    pub path: PathBuf,
    /// Override script format (`powershell`, `vbs`, `js`, `wsf`, `jar`, `python_stub`).
    #[arg(long)]
    pub kind: Option<String>,
    /// Optional policy file (JSON or YAML) to evaluate the verified script against.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Print output as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Subcommands under `pal rule` (#99).
#[derive(Debug, Subcommand)]
pub enum RuleCommand {
    /// Test command-line normalisation, script target extraction, and rule evaluation.
    Test(RuleTestArgs),
}

/// Arguments for `pal rule test` (#99).
#[derive(Debug, Args)]
pub struct RuleTestArgs {
    /// Raw process command line to normalise and test.
    #[arg(long)]
    pub cmdline: String,
    /// Target executable image path or filename (for example `powershell.exe` or `C:\Windows\System32\cmd.exe`).
    #[arg(long)]
    pub image: String,
    /// Optional policy file (JSON or YAML). When omitted, tests against the built-in argument & LOLBin packs.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Simulate an administrator user (`user.is_admin = true`); defaults to standard user (`false`).
    #[arg(long)]
    pub admin: bool,
    /// Print output as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Executes `pal script-types ...`.
pub fn run_script_types(cmd: ScriptTypesCommand) -> ExitCode {
    match cmd {
        ScriptTypesCommand::List { policy, json } => {
            let format = if json { Format::Json } else { Format::Table };
            match load_registry(policy.as_deref()) {
                Ok((reg, settings)) => {
                    let types: Vec<Value> = reg
                        .types
                        .iter()
                        .map(|t| {
                            let effective = settings
                                .as_ref()
                                .map(|s| s.effective_mode_for(&t.id).effective.as_str());
                            let mut obj = json!({
                                "id": t.id.as_str(),
                                "display_name": t.display_name,
                                "extensions": reg.effective_extensions(&t.id),
                                "processors": t.processors,
                                "enlightened": t.enlightened,
                                "ism_category": t.ism_category,
                                "default_mode": t.default_mode.as_str(),
                                "builtin": t.builtin,
                            });
                            if let Some(eff) = effective {
                                obj["effective_mode"] = json!(eff);
                            }
                            obj
                        })
                        .collect();
                    let payload = json!({
                        "registry_version": reg.version,
                        "count": types.len(),
                        "script_types": types,
                    });
                    print!("{}", render(&payload, format, false));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        ScriptTypesCommand::Show { id, policy, json } => {
            let format = if json { Format::Json } else { Format::Table };
            match load_registry(policy.as_deref()) {
                Ok((reg, settings)) => {
                    let Some(st) = reg.type_by_id(&id) else {
                        eprintln!("error: unknown script type `{id}`");
                        return ExitCode::FAILURE;
                    };
                    let processors: Vec<Value> = st
                        .processors
                        .iter()
                        .map(|pid| {
                            if let Some(p) = reg.processor_by_id(pid) {
                                json!({
                                    "id": p.id,
                                    "class": p.class,
                                    "enlightened": p.enlightened,
                                    "image_names": p.image_names,
                                    "original_filenames": p.original_filenames,
                                    "default_locations": p.default_locations,
                                })
                            } else {
                                json!({ "id": pid })
                            }
                        })
                        .collect();
                    let mut payload = json!({
                        "id": st.id.as_str(),
                        "display_name": st.display_name,
                        "extensions": reg.effective_extensions(&st.id),
                        "definition_kind": st.definition_kind,
                        "enlightened": st.enlightened,
                        "platforms": st.platforms,
                        "ism_category": st.ism_category,
                        "default_mode": st.default_mode.as_str(),
                        "builtin": st.builtin,
                        "notes": st.notes,
                        "processors": processors,
                    });
                    if let Some(ref s) = settings {
                        let res = s.effective_mode_for(&st.id);
                        payload["mode_resolution"] = json!({
                            "master": res.master.as_str(),
                            "per_type": res.per_type.as_str(),
                            "effective": res.effective.as_str(),
                        });
                    }
                    print!("{}", render(&payload, format, false));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// Executes `pal verify script <path>` (#95).
pub fn run_verify_script(args: VerifyScriptArgs) -> ExitCode {
    let format = if args.json {
        Format::Json
    } else {
        Format::Table
    };
    match verify_script_cmd(&args) {
        Ok((ok, report)) => {
            print!("{}", render(&report, format, false));
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            let report = json!({ "verified": false, "error": err });
            print!("{}", render(&report, format, false));
            ExitCode::FAILURE
        }
    }
}

/// Executes `pal rule ...` (#99).
pub fn run_rule(cmd: RuleCommand) -> ExitCode {
    match cmd {
        RuleCommand::Test(args) => {
            let format = if args.json {
                Format::Json
            } else {
                Format::Table
            };
            match rule_test(&args) {
                Ok(report) => {
                    print!("{}", render(&report, format, false));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn load_registry(
    policy_path: Option<&Path>,
) -> Result<
    (
        ScriptRegistry,
        Option<palisade_policy::scripts::ScriptSettings>,
    ),
    String,
> {
    let Some(path) = policy_path else {
        return Ok((ScriptRegistry::builtin(), None));
    };
    let doc = load_policy_document(path)?;
    if let Some(settings) = doc.policy.settings.scripts {
        let (reg, _warnings) = settings.build_registry().map_err(|issues| {
            issues
                .into_iter()
                .map(|i| i.message)
                .collect::<Vec<_>>()
                .join("; ")
        })?;
        Ok((reg, Some(settings)))
    } else {
        Ok((ScriptRegistry::builtin(), None))
    }
}

fn load_policy_document(path: &Path) -> Result<PolicyDocument, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        PolicyDocument::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
    } else {
        dsl::from_str(&text)
            .map(|parsed| parsed.into_document())
            .map_err(|e| format!("{}: {e}", path.display()))
    }
}

fn verify_script_cmd(args: &VerifyScriptArgs) -> Result<(bool, Value), String> {
    let ext = args
        .path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let kind_override = args.kind.as_deref().map(str::to_ascii_lowercase);

    let hash_opts = HashOptions {
        algorithms: AlgorithmSet::SHA256,
        ..HashOptions::default()
    };
    let raw_sha256 = match hash_file(&args.path, &hash_opts)
        .map_err(|e| format!("{}: {e}", args.path.display()))?
    {
        HashStatus::Complete(flat) => flat.get(HashAlgorithm::Sha256).map(|d| d.to_string()),
        _ => None,
    };

    // 1. JAR signature verification (#95, #98).
    if kind_override.as_deref() == Some("jar")
        || (kind_override.is_none() && matches!(ext.as_str(), "jar" | "war" | "ear"))
    {
        let jar = verify_jar_file(&args.path, &JarOptions::default())
            .map_err(|e| format!("{}: {e}", args.path.display()))?;
        let verified = matches!(jar.signing_state, JarSigningState::Valid);
        let publisher = verified_jar_publisher(&jar);
        let mut report = json!({
            "path": args.path.display().to_string(),
            "format": "jar",
            "script_type": ScriptTypeId::JAVA_ARCHIVE,
            "size": jar.size,
            "sha256": raw_sha256,
            "signing_state": jar.signing_state,
            "verified": verified,
            "signers": jar.signers,
            "warnings": jar.warnings,
        });
        if let Some(ref policy_path) = args.policy {
            report["policy_evaluation"] = evaluate_script_against_policy(
                policy_path,
                &args.path,
                PolicyScriptKind::Java,
                ScriptTypeId::JAVA_ARCHIVE,
                raw_sha256.as_deref(),
                None,
                verified,
                publisher.as_deref(),
            )?;
        }
        return Ok((verified, report));
    }

    // 2. Python distlib/pip launcher stub inspection (#98).
    if kind_override.as_deref() == Some("python_stub") || (kind_override.is_none() && ext == "exe")
    {
        let stub = inspect_python_stub_file(&args.path, DEFAULT_MAX_STUB_FILE_SIZE)
            .map_err(|e| format!("{}: {e}", args.path.display()))?;
        let report = json!({
            "path": args.path.display().to_string(),
            "format": "python_stub",
            "script_type": ScriptTypeId::PYTHON,
            "sha256": raw_sha256,
            "is_python_stub": stub.is_python_stub,
            "stub": stub,
        });
        return Ok((stub.is_python_stub, report));
    }

    // 3. Authenticode SIP script verification (PowerShell, VBScript, JScript, WSF, etc., #95).
    let fileid_kind = match kind_override.as_deref() {
        Some("powershell" | "ps1" | "psm1" | "psd1") => Some(FileIdScriptKind::PowerShell),
        Some("ps1xml" | "psc1" | "cdxml") => Some(FileIdScriptKind::PowerShellXml),
        Some("mof") => Some(FileIdScriptKind::Mof),
        Some("vbs" | "vbscript") => Some(FileIdScriptKind::VbScript),
        Some("js" | "jscript") => Some(FileIdScriptKind::JScript),
        Some("wsf") => Some(FileIdScriptKind::WindowsScriptFile),
        Some(other) => FileIdScriptKind::from_extension(other),
        None => FileIdScriptKind::from_path(&args.path),
    };

    if let Some(kind) = fileid_kind {
        let rep = verify_script_file(&args.path, kind, &ScriptOptions::default())
            .map_err(|e| format!("{}: {e}", args.path.display()))?;
        let verified = matches!(rep.signing_state, ScriptSigningState::Valid);
        let state_str = match &rep.signing_state {
            ScriptSigningState::Unsigned => "unsigned".to_owned(),
            ScriptSigningState::Valid => "valid".to_owned(),
            ScriptSigningState::DigestMismatch => "digest_mismatch".to_owned(),
            ScriptSigningState::Invalid(reason) => format!("invalid({reason:?})"),
            ScriptSigningState::TooLargeForSignatureCheck { size, limit } => {
                format!("too_large({size}>{limit})")
            }
            other => format!("{other:?}"),
        };
        let norm_sha256 = rep.normalised_hash.as_ref().map(|d| d.to_string());
        let publisher = rep
            .signatures
            .primary
            .and_then(|idx| rep.signatures.signatures.get(idx))
            .and_then(|s| {
                s.signer
                    .as_ref()
                    .and_then(|a| s.certs_in_blob.get(a.signer_cert))
            })
            .and_then(|der| palisade_fileid::authenticode::CertSummary::from_der(der).ok())
            .and_then(|c| c.subject.common_name().map(str::to_owned));
        let stype_slug = match kind {
            FileIdScriptKind::PowerShell | FileIdScriptKind::PowerShellXml => {
                ScriptTypeId::POWERSHELL
            }
            FileIdScriptKind::VbScript | FileIdScriptKind::EncodedVbScript => {
                ScriptTypeId::VBSCRIPT
            }
            FileIdScriptKind::JScript | FileIdScriptKind::EncodedJScript => ScriptTypeId::JSCRIPT,
            FileIdScriptKind::WindowsScriptFile => ScriptTypeId::WSF,
            FileIdScriptKind::ScriptComponent => ScriptTypeId::WINDOWS_SCRIPT_COMPONENT,
            _ => "other",
        };
        let mut report = json!({
            "path": args.path.display().to_string(),
            "format": kind,
            "script_type": stype_slug,
            "size": rep.size,
            "encoding": rep.encoding,
            "sha256": raw_sha256,
            "normalised_sha256": norm_sha256,
            "signing_state": state_str,
            "verified": verified,
            "publisher": publisher,
            "warnings": rep.warnings,
        });
        if let Some(ref policy_path) = args.policy {
            let pkind = match kind {
                FileIdScriptKind::PowerShell | FileIdScriptKind::PowerShellXml => {
                    PolicyScriptKind::Powershell
                }
                FileIdScriptKind::VbScript | FileIdScriptKind::EncodedVbScript => {
                    PolicyScriptKind::Vbscript
                }
                FileIdScriptKind::JScript | FileIdScriptKind::EncodedJScript => {
                    PolicyScriptKind::Jscript
                }
                FileIdScriptKind::WindowsScriptFile => PolicyScriptKind::Wsf,
                FileIdScriptKind::ScriptComponent => PolicyScriptKind::Wsc,
                _ => PolicyScriptKind::Other,
            };
            report["policy_evaluation"] = evaluate_script_against_policy(
                policy_path,
                &args.path,
                pkind,
                stype_slug,
                raw_sha256.as_deref(),
                norm_sha256.as_deref(),
                verified,
                publisher.as_deref(),
            )?;
        }
        return Ok((verified, report));
    }

    // 4. Generic unsigned script (e.g. `.py`, `.bat`, `.cmd`, `.sh`, `.rb`, `.pl`).
    let reg = ScriptRegistry::builtin();
    let script_type = reg
        .resolve(&ext, None)
        .map_or("other", |t| t.id.as_str())
        .to_owned();
    let mut report = json!({
        "path": args.path.display().to_string(),
        "format": "script",
        "script_type": script_type,
        "sha256": raw_sha256,
        "signing_state": "unsigned",
        "verified": false,
        "note": "file format does not carry an embedded script signature block",
    });
    if let Some(ref policy_path) = args.policy {
        report["policy_evaluation"] = evaluate_script_against_policy(
            policy_path,
            &args.path,
            PolicyScriptKind::Other,
            &script_type,
            raw_sha256.as_deref(),
            None,
            false,
            None,
        )?;
    }
    Ok((false, report))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_script_against_policy(
    policy_path: &Path,
    script_path: &Path,
    kind: PolicyScriptKind,
    script_type: &str,
    raw_sha256: Option<&str>,
    normalised_sha256: Option<&str>,
    sig_valid: bool,
    publisher: Option<&str>,
) -> Result<Value, String> {
    let doc = load_policy_document(policy_path)?;
    let validated = doc.validate().map_err(|errs| {
        errs.into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    let eval = Evaluator::new(&validated).map_err(|e| e.to_string())?;
    let vars = PathVariables::new();
    let script_path_str = script_path.display().to_string();
    let mut facts = ObjectFacts::new()
        .with(Field::ScriptType, script_type)
        .with_path(PathFact::new(&script_path_str, &Default::default()));
    if let Some(h) = raw_sha256 {
        facts = facts.with(Field::HashSha256, h);
    }
    if let Some(nh) = normalised_sha256 {
        facts = facts.with(Field::HashScriptNormalisedSha256, nh);
    }
    if sig_valid {
        let mut s = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
        s.publisher = publisher.map(str::to_owned);
        facts = facts.with_signers(vec![s]);
    }
    let ctx = EvaluationContext::new();
    let decision = eval.evaluate(
        &Subject {
            object_type: ObjectType::Script(kind),
            facts: &facts,
            variables: &vars,
            context: &ctx,
        },
        TraceId([0; 16]),
    );
    Ok(json!({
        "outcome": decision.outcome(),
        "reason_code": decision.reason_code(),
        "matched_rule": decision.matched_rule().map(|r| r.rule_id.to_string()),
    }))
}

fn rule_test(args: &RuleTestArgs) -> Result<Value, String> {
    let norm = normalize_cmdline(&args.cmdline, Some(&args.image));
    let targets = extract_for_processor(&args.image, &args.cmdline);

    let validated = if let Some(ref policy_path) = args.policy {
        load_policy_document(policy_path)?
            .validate()
            .map_err(|errs| {
                errs.into_iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            })?
    } else {
        let arg_rs = builtin_argument_rule_set();
        let lolbin_rs = LolbinPack::builtin().to_mandatory_rule_set(&BTreeMap::new());
        let policy_id: PolicyId = "01900000-0000-7000-8000-000000000001"
            .parse()
            .map_err(|e| format!("builtin policy id: {e}"))?;
        let doc = PolicyDocument {
            schema_version: schema::CURRENT,
            policy: Policy {
                id: policy_id,
                name: "Built-in Script Argument & LOLBin Packs".to_owned(),
                description: None,
                revision: 1,
                precedence_model: PrecedenceModel::DenyWins,
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: PolicySettings::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![lolbin_rs.id, arg_rs.id],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Metadata::default(),
            },
            rule_sets: vec![lolbin_rs, arg_rs],
        };
        doc.validate().map_err(|errs| {
            errs.into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        })?
    };

    let eval = Evaluator::new(&validated).map_err(|e| e.to_string())?;
    let vars = PathVariables::new();
    let image_base = args.image.rsplit(['\\', '/']).next().unwrap_or(&args.image);
    let facts = ObjectFacts::new()
        .with(Field::MetaOriginalFilename, image_base)
        .with_path(PathFact::new(&args.image, &Default::default()));

    let mut ctx = EvaluationContext::new();
    ctx.user.is_admin = Some(args.admin);
    ctx.process = ProcessContext::with_command_line_for_image(&args.cmdline, Some(&args.image));

    let decision = eval.evaluate(
        &Subject {
            object_type: ObjectType::Executable,
            facts: &facts,
            variables: &vars,
            context: &ctx,
        },
        TraceId([0; 16]),
    );

    let matched_rule_name = decision.matched_rule().and_then(|mr| {
        validated
            .document()
            .rule_sets
            .iter()
            .flat_map(|rs| rs.rules.iter())
            .find(|r| r.id == mr.rule_id)
            .map(|r| r.name.clone())
    });

    Ok(json!({
        "image": args.image,
        "raw_cmdline": norm.raw,
        "normalized_cmdline": norm.normalized,
        "args": norm.args,
        "arg_count": norm.arg_count,
        "powershell_edition": norm.powershell_edition,
        "canonical_params": norm.params,
        "decoded_payloads": norm.decoded_payloads,
        "extracted_targets": targets,
        "evaluation": {
            "policy_source": args
                .policy
                .as_ref()
                .map_or_else(|| "builtin".to_owned(), |p| p.display().to_string()),
            "is_admin": args.admin,
            "outcome": decision.outcome(),
            "reason_code": decision.reason_code(),
            "matched_rule_id": decision.matched_rule().map(|r| r.rule_id.to_string()),
            "matched_rule_name": matched_rule_name,
        }
    }))
}

/// Extracts the Common Name from the verified JAR signer only.
///
/// Never attributes a multi-signer JAR's verified status to an earlier invalid
/// signature block.
fn verified_jar_publisher(jar: &JarSignatureReport) -> Option<String> {
    if !matches!(jar.signing_state, JarSigningState::Valid) {
        return None;
    }
    jar.signers
        .iter()
        .find(|s| s.status == JarSignerStatus::Valid)
        .and_then(|s| s.signer_cert.as_ref())
        .and_then(|c| c.subject.common_name())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_fileid::authenticode::CertSummary;
    use palisade_fileid::script::jar::{JarInvalidReason, JarSigner};

    const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap());
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn fake_cert(cn: &str) -> CertSummary {
        let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(0x0c, cn.as_bytes());
        let name = der_seq(&[&der_tlv(0x31, &der_seq(&[&cn_oid, &cn_val]))]);
        let version = der_tlv(0xa0, &der_tlv(0x02, &[2]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_seq(&[&der_tlv(0x06, OID_ECDSA_WITH_SHA256)]);
        let validity = der_seq(&[
            &der_tlv(0x17, b"260101000000Z"),
            &der_tlv(0x17, b"300101000000Z"),
        ]);
        let spki_alg = der_seq(&[&der_tlv(0x06, OID_EC_PUBLIC_KEY), &der_tlv(0x06, OID_P256)]);
        let mut pubkey = vec![0x00, 0x04];
        pubkey.extend_from_slice(&[0x11; 64]);
        let spki = der_seq(&[&spki_alg, &der_tlv(0x03, &pubkey)]);
        let tbs = der_seq(&[&version, &serial, &sig_alg, &name, &validity, &name, &spki]);
        let sig = der_tlv(
            0x03,
            &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        );
        let cert = der_seq(&[&tbs, &sig_alg, &sig]);
        CertSummary::from_der(&cert).unwrap()
    }

    fn fake_signer(name: &str, status: JarSignerStatus, cn: &str) -> JarSigner {
        JarSigner {
            block_name: format!("META-INF/{name}.EC"),
            sf_name: format!("META-INF/{name}.SF"),
            status,
            digest_algorithm: None,
            signature_algorithm: None,
            signer_cert: Some(fake_cert(cn)),
            certificates: Vec::new(),
            manifest_digest_ok: true,
            entries_checked: 1,
            entries_failed: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn verified_jar_publisher_uses_valid_signer_not_invalid_first_signer() {
        let report = JarSignatureReport {
            size: 100,
            signing_state: JarSigningState::Valid,
            signers: vec![
                fake_signer(
                    "FORGED",
                    JarSignerStatus::Invalid(JarInvalidReason::InvalidSignature),
                    "Forged Trusted Corp",
                ),
                fake_signer("REAL", JarSignerStatus::Valid, "Actual Signer"),
            ],
            warnings: Vec::new(),
        };
        assert_eq!(
            verified_jar_publisher(&report).as_deref(),
            Some("Actual Signer")
        );

        let invalid = JarSignatureReport {
            signing_state: JarSigningState::DigestMismatch,
            ..report
        };
        assert_eq!(verified_jar_publisher(&invalid), None);
    }
}
