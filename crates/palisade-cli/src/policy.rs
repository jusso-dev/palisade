//! Interactive policy tester (`pal policy test`, #71).
//!
//! Evaluates recorded events (JSON/NDJSON or `FactsSnapshot` files), file
//! SHA-256 hashes, or file paths against either:
//! - a local policy file (YAML, JSON, canonical CBOR bundle, or signed policy
//!   envelope) via the E02 evaluator (`palisade_policy::trace::simulate`), or
//! - a management server endpoint (`POST /dev/v1/policy/test`), optionally
//!   selecting a target group, policy revision, or draft policy override.
//!
//! Outputs per-item decisions, simulated-deny metadata (`simulated`,
//! `decision_trace_ref`, `rule_ids`, `mode_source`), full `DecisionTrace`
//! (`--json`) or rendered human explanation, and `unsimulatable` rule
//! warnings.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use clap::Args;
use palisade_policy::bundle::{BundleLimits, BundleSets, PolicyBundle};
use palisade_policy::decision::Outcome;
use palisade_policy::model::{Field, Mode, ObjectType, PolicyDocument};
use palisade_policy::scope::NoLibrary;
use palisade_policy::trace::simulate::{
    Candidate, Change, FactsSnapshot, FidelityAccumulator, FidelityIndex, SimDecision, Simulator,
    SnapshotContext, SnapshotFacts, SnapshotPath, SnapshotState, SnapshotVolume, UnsimulatableRule,
    mode_source_of, read_snapshots,
};
use palisade_policy::trace::{
    Catalog, Trace, TraceLevel, TraceOptions, Verbosity, explain, render_text,
};
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::replay;
use palisade_proto::events::{Event, Uuid7};
use palisade_proto::policy_bundle::envelope::Envelope;
use palisade_proto::secrets::token::{MAX_TOKEN_LEN, ParsedToken};
use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Maximum policy or events input file size read by `pal policy test` (16 MiB).
const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Arguments for `pal policy test`.
#[derive(Debug, Args)]
pub struct TestArgs {
    /// Policy file (YAML, JSON, canonical CBOR bundle, or signed envelope).
    /// Required for local evaluation; optional draft override with `--server`.
    #[arg(long, value_name = "PATH")]
    policy: Option<PathBuf>,
    /// Optional candidate/draft policy file to compare decisions against.
    #[arg(long, value_name = "PATH")]
    candidate: Option<PathBuf>,
    /// Server origin for remote evaluation (`POST /dev/v1/policy/test`),
    /// such as `https://localhost:8443`.
    #[arg(long, value_name = "URL")]
    server: Option<String>,
    /// Target device group UUIDv7 when evaluating against `--server`.
    #[arg(long, value_name = "UUID")]
    group: Option<Uuid7>,
    /// Expected policy revision to verify against the target policy.
    #[arg(long, value_name = "REVISION")]
    policy_version: Option<u64>,
    /// PEM CA certificate for `--server` HTTPS connections.
    #[arg(long, value_name = "PATH")]
    ca: Option<PathBuf>,
    /// Private file containing an optional bearer token for `--server`.
    #[arg(long, value_name = "PATH")]
    token_file: Option<PathBuf>,
    /// Events input file (JSON event, JSON array, NDJSON/JSONL, or
    /// FactsSnapshot YAML/JSON; `-` reads stdin). Repeatable.
    #[arg(long = "events", value_name = "PATH")]
    events: Vec<PathBuf>,
    /// Recorded event UUIDv7 to evaluate on `--server` (repeatable).
    #[arg(long = "event-id", value_name = "UUID")]
    event_ids: Vec<Uuid7>,
    /// File SHA-256 hex digest to test (repeatable).
    #[arg(long = "hash", value_name = "SHA256")]
    hashes: Vec<String>,
    /// File path to test (repeatable).
    #[arg(long = "path", value_name = "FILE_PATH")]
    paths: Vec<String>,
    /// Object class for `--hash` and `--path` inputs (for example
    /// `executable`, `library`, `driver`, `installer`, `script.powershell`).
    #[arg(long, default_value = "executable", value_name = "TYPE")]
    object_type: String,
    /// Override device enforcement mode for `--hash` and `--path` inputs
    /// (`enforce`, `audit`, `monitor`, `learning`, `disabled`).
    #[arg(long, value_name = "MODE")]
    mode: Option<String>,
    /// User SID context for `--hash` and `--path` inputs.
    #[arg(long, value_name = "SID")]
    user_sid: Option<String>,
    /// Whether `--path` inputs are user-writable (`true` or `false`).
    #[arg(long, value_name = "BOOL")]
    user_writable: Option<bool>,
    /// Volume kind for `--path` inputs (`fixed`, `removable`, `optical`, `network`).
    #[arg(long, value_name = "VOLUME")]
    volume: Option<String>,
    /// Path variable binding as `NAME=VALUE` (repeatable, for example
    /// `--var PROGRAMFILES=C:\Program Files`).
    #[arg(long = "var", value_name = "NAME=VALUE")]
    vars: Vec<String>,
    /// Print structured JSON with per-item decisions, full decision traces,
    /// and `unsimulatable` rule warnings.
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum InputKind {
    Event,
    Hash,
    Path,
}

struct TestItem {
    kind: InputKind,
    input_ref: String,
    snapshot: FactsSnapshot,
}

#[derive(Serialize)]
struct LocalItemResult {
    input_kind: InputKind,
    input_ref: String,
    event_id: String,
    object_type: String,
    simulated: bool,
    decision_trace_ref: String,
    rule_ids: Vec<String>,
    mode_source: String,
    decision: SimDecision,
    trace: Trace,
    explanation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate: Option<SimDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    change: Option<Change>,
    unsimulatable_rules: Vec<UnsimulatableRule>,
}

#[derive(Serialize)]
struct LocalTestReport {
    policy: (String, u64),
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_policy: Option<(String, u64)>,
    results: Vec<LocalItemResult>,
    unsimulatable_rules: Vec<UnsimulatableRule>,
}

/// Executes `pal policy test`.
pub fn run(args: TestArgs) -> ExitCode {
    match execute(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pal policy test: {err}");
            ExitCode::FAILURE
        }
    }
}

fn execute(args: TestArgs) -> Result<(), String> {
    if args.server.is_some() {
        run_remote(&args)
    } else {
        run_local(&args)
    }
}

fn parse_object_type(raw: &str) -> Result<ObjectType, String> {
    serde_json::from_value(Value::String(raw.to_owned()))
        .map_err(|_| format!("invalid --object-type `{raw}`"))
}

fn parse_mode(raw: &str) -> Result<Mode, String> {
    serde_json::from_value(Value::String(raw.to_owned()))
        .map_err(|_| format!("invalid --mode `{raw}`"))
}

fn parse_volume(raw: &str) -> Result<SnapshotVolume, String> {
    serde_json::from_value(Value::String(raw.to_owned())).map_err(|_| {
        format!("invalid --volume `{raw}` (expected fixed, removable, optical, or network)")
    })
}

fn parse_vars(vars: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in vars {
        let (name, value) = entry
            .split_once('=')
            .ok_or_else(|| format!("invalid --var `{entry}` (expected NAME=VALUE)"))?;
        let name = name.trim().trim_matches('%');
        let value = value.trim();
        if name.is_empty() || value.is_empty() {
            return Err(format!("invalid --var `{entry}` (empty name or value)"));
        }
        out.entry(name.to_ascii_uppercase())
            .or_default()
            .push(value.to_owned());
    }
    Ok(out)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    if path == Path::new("-") {
        std::io::stdin()
            .take(MAX_INPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
    } else {
        let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        file.take(MAX_INPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    }
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(format!(
            "{} exceeds the {} byte limit",
            path.display(),
            MAX_INPUT_BYTES
        ));
    }
    Ok(bytes)
}

fn load_policy(path: &Path) -> Result<(ValidatedPolicy, Option<BundleSets>), String> {
    let bytes = read_bounded(path)?;
    let limits = BundleLimits::DEFAULT;
    if let Ok(env) = Envelope::decode(&bytes, &limits)
        && let Ok(bundle) = PolicyBundle::decode(env.payload(), &limits)
    {
        let validated = bundle.validate().map_err(|e| {
            format!(
                "signed bundle {} is invalid: {} errors",
                path.display(),
                e.len()
            )
        })?;
        return Ok((validated, Some(BundleSets::new(&bundle))));
    }
    if let Ok(bundle) = PolicyBundle::decode(&bytes, &limits) {
        let validated = bundle.validate().map_err(|e| {
            format!(
                "policy bundle {} is invalid: {} errors",
                path.display(),
                e.len()
            )
        })?;
        return Ok((validated, Some(BundleSets::new(&bundle))));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        format!(
            "{} is neither a policy bundle nor UTF-8 YAML/JSON",
            path.display()
        )
    })?;
    let trimmed = text.trim_start();
    let doc = if trimmed.starts_with('{') {
        PolicyDocument::from_json(text)
            .map_err(|e| format!("invalid JSON policy {}: {e}", path.display()))?
    } else {
        PolicyDocument::from_yaml(text)
            .or_else(|yaml_err| PolicyDocument::from_json(text).map_err(|_| yaml_err))
            .map_err(|e| format!("invalid YAML/JSON policy {}: {e}", path.display()))?
    };
    let validated = doc.validate().map_err(|e| {
        format!(
            "policy {} failed validation ({} findings)",
            path.display(),
            e.len()
        )
    })?;
    Ok((validated, None))
}

fn load_local_events(path: &Path) -> Result<Vec<TestItem>, String> {
    let bytes = read_bounded(path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }

    // 1. FactsSnapshot file (YAML or JSON)
    if let Ok(file) = read_snapshots(trimmed) {
        return Ok(file
            .snapshots
            .into_iter()
            .map(|snap| TestItem {
                kind: InputKind::Event,
                input_ref: snap.event_id.clone(),
                snapshot: snap,
            })
            .collect());
    }

    // 2. Single canonical Event JSON object or JSON array of Events
    if trimmed.starts_with('{') {
        if let Ok(ev) = Event::from_json(trimmed) {
            let snap = replay::snapshot(&ev).ok_or_else(|| {
                format!(
                    "event {} in {} is not a replayable file decision",
                    ev.event_id,
                    path.display()
                )
            })?;
            return Ok(vec![TestItem {
                kind: InputKind::Event,
                input_ref: ev.event_id.to_string(),
                snapshot: snap,
            }]);
        }
    } else if trimmed.starts_with('[') {
        let arr: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON event array in {}: {e}", path.display()))?;
        let mut out = Vec::new();
        for (idx, val) in arr.into_iter().enumerate() {
            let ev = Event::from_json(&val.to_string())
                .map_err(|e| format!("invalid event at index {idx} in {}: {e}", path.display()))?;
            if let Some(snap) = replay::snapshot(&ev) {
                out.push(TestItem {
                    kind: InputKind::Event,
                    input_ref: ev.event_id.to_string(),
                    snapshot: snap,
                });
            }
        }
        if out.is_empty() {
            return Err(format!(
                "no replayable file decision events found in {}",
                path.display()
            ));
        }
        return Ok(out);
    }

    // 3. NDJSON / JSONL stream of canonical Events
    let mut out = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let ev = Event::from_json(line).map_err(|e| {
            format!(
                "invalid event at line {} of {}: {e}",
                idx + 1,
                path.display()
            )
        })?;
        if let Some(snap) = replay::snapshot(&ev) {
            out.push(TestItem {
                kind: InputKind::Event,
                input_ref: ev.event_id.to_string(),
                snapshot: snap,
            });
        }
    }
    if out.is_empty() {
        return Err(format!(
            "no replayable file decision events found in {}",
            path.display()
        ));
    }
    Ok(out)
}

fn load_remote_events(path: &Path) -> Result<Vec<Value>, String> {
    let bytes = read_bounded(path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    if trimmed.starts_with('[') {
        let arr: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON array in {}: {e}", path.display()))?;
        return Ok(arr);
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        return Ok(vec![val]);
    }
    let mut out = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line).map_err(|e| {
            format!(
                "invalid JSON event at line {} of {}: {e}",
                idx + 1,
                path.display()
            )
        })?;
        out.push(val);
    }
    Ok(out)
}

fn run_local(args: &TestArgs) -> Result<(), String> {
    if !args.event_ids.is_empty() {
        return Err("--event-id requires --server".to_owned());
    }
    let policy_path = args.policy.as_deref().ok_or(
        "pass --policy <PATH> for local evaluation or --server <URL> for remote evaluation",
    )?;
    let (policy, sets) = load_policy(policy_path)?;
    if let Some(expected) = args.policy_version
        && policy.document().policy.revision != expected
    {
        return Err(format!(
            "policy revision is {}, not requested --policy-version {expected}",
            policy.document().policy.revision
        ));
    }
    let (candidate_policy, candidate_sets) = match &args.candidate {
        Some(path) => {
            let (candidate, sets) = load_policy(path)?;
            let resolved = Candidate::Document(Box::new(candidate.document().clone()))
                .resolve(&policy)
                .map_err(|e| format!("candidate policy cannot be used: {e}"))?;
            (Some(resolved), sets)
        }
        None => (None, None),
    };

    let object_type = parse_object_type(&args.object_type)?;
    let mode = args.mode.as_deref().map(parse_mode).transpose()?;
    let volume = args.volume.as_deref().map(parse_volume).transpose()?;
    let variables = parse_vars(&args.vars)?;
    let context = SnapshotContext {
        user_sid: args.user_sid.clone(),
        ..SnapshotContext::default()
    };
    let device_state = SnapshotState {
        mode,
        ..SnapshotState::default()
    };

    let mut items = Vec::new();
    for event_path in &args.events {
        items.extend(load_local_events(event_path)?);
    }
    for (idx, hash) in args.hashes.iter().enumerate() {
        let trimmed = hash.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid --hash `{trimmed}` (expected 64 hexadecimal SHA-256 characters)"
            ));
        }
        let hex = trimmed.to_ascii_lowercase();
        let mut values = BTreeMap::new();
        values.insert(Field::HashSha256, hex.clone());
        items.push(TestItem {
            kind: InputKind::Hash,
            input_ref: hex.clone(),
            snapshot: FactsSnapshot {
                event_id: format!("hash:{idx}:{hex}"),
                device_id: None,
                timestamp: None,
                object_type,
                facts: SnapshotFacts {
                    values,
                    path: None,
                    signers: None,
                },
                variables: variables.clone(),
                context: context.clone(),
                device_state,
                recorded: None,
            },
        });
    }
    for (idx, raw_path) in args.paths.iter().enumerate() {
        if raw_path.trim().is_empty() {
            return Err("--path must not be empty".to_owned());
        }
        items.push(TestItem {
            kind: InputKind::Path,
            input_ref: raw_path.clone(),
            snapshot: FactsSnapshot {
                event_id: format!("path:{idx}:{raw_path}"),
                device_id: None,
                timestamp: None,
                object_type,
                facts: SnapshotFacts {
                    values: BTreeMap::new(),
                    path: Some(SnapshotPath {
                        path: raw_path.clone(),
                        alias: None,
                        short_name_unresolved: false,
                        fold_unknown: false,
                        user_writable: args.user_writable,
                        volume,
                    }),
                    signers: None,
                },
                variables: variables.clone(),
                context: context.clone(),
                device_state,
                recorded: None,
            },
        });
    }
    if items.is_empty() {
        return Err("supply at least one --events, --hash, or --path input".to_owned());
    }

    let library: &dyn palisade_policy::scope::ScopeLibrary = match &sets {
        Some(s) => s,
        None => &NoLibrary,
    };
    let sim = Simulator::with_library(&policy, library)
        .map_err(|e| format!("policy does not compile: {e:?}"))?;
    // A document-only draft uses the current library. A bundle carries its own resolved sets.
    let candidate_library: &dyn palisade_policy::scope::ScopeLibrary = match &candidate_sets {
        Some(sets) => sets,
        None => library,
    };
    let candidate_sim = candidate_policy
        .as_ref()
        .map(|p| Simulator::with_library(p, candidate_library))
        .transpose()
        .map_err(|e| format!("candidate policy does not compile: {e:?}"))?;

    let fidelity = FidelityIndex::new(&policy);
    let mut fidelity_acc = FidelityAccumulator::default();
    let trace_opts = TraceOptions::at(TraceLevel::Full);
    let catalog = Catalog::english();

    let mut results = Vec::with_capacity(items.len());
    for item in &items {
        let trace = sim
            .trace(&item.snapshot, &trace_opts)
            .map_err(|e| format!("item {}: {e}", item.input_ref))?;
        let d = trace.decision.as_ref();
        let decision = SimDecision::of(d);
        let simulated = d.is_some_and(|dec| {
            dec.outcome() == Outcome::AllowedAudit && dec.would_have_been().stops()
        });
        let decision_trace_ref = trace.trace_id.to_string();
        let rule_ids: Vec<String> = d
            .and_then(|dec| dec.matched_rule())
            .map(|r| r.rule_id.to_string())
            .into_iter()
            .collect();
        let mode_source = mode_source_of(&policy, &item.snapshot, d).to_owned();
        let explanation = render_text(&explain(&trace, Verbosity::Normal), &catalog);
        let item_unsimulatable = fidelity.check_with_trace(&item.snapshot, &trace);
        fidelity_acc.merge_rules(&fidelity, &item_unsimulatable);

        let (candidate, change) = if let Some(csim) = &candidate_sim {
            let batch = csim
                .replay_batch(std::slice::from_ref(&item.snapshot), None)
                .map_err(|e| format!("item {}: {e}", item.input_ref))?;
            let cand_res = batch
                .into_iter()
                .next()
                .ok_or_else(|| "candidate evaluation returned no result".to_owned())?
                .map_err(|e| format!("item {}: {e}", item.input_ref))?;
            let cd = SimDecision::of(cand_res.current.as_ref());
            let ch = decision.change_to(&cd);
            (Some(cd), Some(ch))
        } else {
            (None, None)
        };

        results.push(LocalItemResult {
            input_kind: item.kind,
            input_ref: item.input_ref.clone(),
            event_id: item.snapshot.event_id.clone(),
            object_type: item.snapshot.object_type.to_string(),
            simulated,
            decision_trace_ref,
            rule_ids,
            mode_source,
            decision,
            trace,
            explanation,
            candidate,
            change,
            unsimulatable_rules: item_unsimulatable,
        });
    }

    let doc = &policy.document().policy;
    let report = LocalTestReport {
        policy: (doc.id.to_string(), doc.revision),
        candidate_policy: candidate_policy.as_ref().map(|p| {
            (
                p.document().policy.id.to_string(),
                p.document().policy.revision,
            )
        }),
        results,
        unsimulatable_rules: fidelity_acc.finish(&fidelity),
    };
    let value = serde_json::to_value(&report).map_err(|e| format!("cannot encode results: {e}"))?;
    print_report(&value, args.json)
}

fn validate_server_origin(server: &str) -> Result<(&str, bool), String> {
    let base = server.trim_end_matches('/');
    let (host, is_https) = if let Some(h) = base.strip_prefix("https://") {
        (h, true)
    } else if let Some(h) = base.strip_prefix("http://") {
        let host_only = h.split(':').next().unwrap_or("").trim_matches(['[', ']']);
        if !matches!(host_only, "localhost" | "127.0.0.1" | "::1") {
            return Err("non-loopback servers require an https:// origin".to_owned());
        }
        (h, false)
    } else {
        return Err("server origin must start with https:// (or http:// for loopback)".to_owned());
    };
    if host.is_empty()
        || host.contains(['/', '\\', '@', '#', '?'])
        || host.chars().any(char::is_whitespace)
    {
        return Err("invalid server origin".to_owned());
    }
    Ok((base, is_https))
}

fn run_remote(args: &TestArgs) -> Result<(), String> {
    let server = args.server.as_deref().ok_or("missing --server")?;
    let (base, is_https) = validate_server_origin(server)?;

    let mut body = serde_json::Map::new();
    if let Some(policy_path) = &args.policy {
        let (policy, _) = load_policy(policy_path)?;
        let val = serde_json::to_value(policy.document())
            .map_err(|e| format!("cannot serialise policy: {e}"))?;
        body.insert("policy".to_owned(), val);
    }
    if let Some(cand_path) = &args.candidate {
        let (cand, _) = load_policy(cand_path)?;
        let val = serde_json::to_value(cand.document())
            .map_err(|e| format!("cannot serialise candidate: {e}"))?;
        body.insert("candidate".to_owned(), val);
    }
    if let Some(group) = args.group {
        body.insert("group".to_owned(), json!(group));
    }
    if let Some(ver) = args.policy_version {
        body.insert("policy_version".to_owned(), json!(ver));
    }
    if !args.event_ids.is_empty() {
        body.insert("event_ids".to_owned(), json!(args.event_ids));
    }
    if !args.events.is_empty() {
        let mut events = Vec::new();
        for path in &args.events {
            events.extend(load_remote_events(path)?);
        }
        body.insert("events".to_owned(), Value::Array(events));
    }
    if !args.hashes.is_empty() {
        body.insert("hashes".to_owned(), json!(args.hashes));
    }
    if !args.paths.is_empty() {
        body.insert("paths".to_owned(), json!(args.paths));
    }
    let object_type = parse_object_type(&args.object_type)?;
    body.insert("object_type".to_owned(), json!(object_type));
    if let Some(mode_raw) = &args.mode {
        body.insert("mode".to_owned(), json!(parse_mode(mode_raw)?));
    }
    if let Some(uw) = args.user_writable {
        body.insert("user_writable".to_owned(), json!(uw));
    }
    if let Some(vol_raw) = &args.volume {
        body.insert("volume".to_owned(), json!(parse_volume(vol_raw)?));
    }
    let vars = parse_vars(&args.vars)?;
    if !vars.is_empty() {
        body.insert("variables".to_owned(), json!(vars));
    }
    if let Some(sid) = &args.user_sid {
        body.insert("context".to_owned(), json!({ "user_sid": sid }));
    }

    let payload = serde_json::to_vec(&Value::Object(body))
        .map_err(|e| format!("cannot encode request: {e}"))?;

    let token = match &args.token_file {
        Some(path) => Some(read_token_file(path)?),
        None => None,
    };

    let mut curl = Command::new("curl");
    curl.args([
        "-q",
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--globoff",
        "--proto",
        if is_https { "=https" } else { "=http,https" },
        "--connect-timeout",
        "10",
        "--max-time",
        "60",
        "--header",
        "Content-Type: application/json",
    ]);
    if let Some(ca) = &args.ca {
        curl.arg("--cacert").arg(ca);
    }

    // If a bearer token is configured, send it via `--header @-` on stdin so it
    // never appears in argv, and pass the JSON payload via a temporary file
    // cleaned up on drop.
    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let output = if let Some(ref tok) = token {
        let tmp = create_private_temp_payload(&payload)?;
        let _cleanup = TempCleanup(tmp.clone());
        let mut data_arg = std::ffi::OsString::from("@");
        data_arg.push(&tmp);
        curl.args(["--header", "@-", "--data-binary"])
            .arg(data_arg)
            .arg("--url")
            .arg(format!("{base}/dev/v1/policy/test"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = curl
            .spawn()
            .map_err(|e| format!("cannot start curl: {e}"))?;
        let sent = child
            .stdin
            .take()
            .ok_or("curl stdin unavailable")
            .and_then(|mut stdin| {
                writeln!(stdin, "Authorization: Bearer {}", tok.as_str())
                    .map_err(|_| "cannot send authorization header")
            });
        if let Err(err) = sent {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err.to_owned());
        }
        child
            .wait_with_output()
            .map_err(|e| format!("cannot read curl response: {e}"))?
    } else {
        curl.args(["--data-binary", "@-"])
            .arg("--url")
            .arg(format!("{base}/dev/v1/policy/test"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = curl
            .spawn()
            .map_err(|e| format!("cannot start curl: {e}"))?;
        let sent = child
            .stdin
            .take()
            .ok_or("curl stdin unavailable")
            .and_then(|mut stdin| {
                stdin
                    .write_all(&payload)
                    .map_err(|_| "cannot write request body to curl")
            });
        if let Err(err) = sent {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err.to_owned());
        }
        child
            .wait_with_output()
            .map_err(|e| format!("cannot read curl response: {e}"))?
    };

    if !output.status.success() {
        return Err(format_remote_error(
            output.status,
            &output.stdout,
            &output.stderr,
            token.as_deref().map(String::as_str),
        ));
    }

    let data: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "server returned invalid JSON".to_owned())?;
    if let Some(ref tok) = token
        && data.to_string().contains(tok.as_str())
    {
        return Err("server response contained a credential".to_owned());
    }
    print_report(&data, args.json)
}

/// Creates a unique, owner-only temporary file (`O_CREAT | O_EXCL`, `0o600` on
/// Unix) for passing the JSON request body to `curl`, avoiding predictable
/// `/tmp` symlink races and world-readable request payloads.
fn create_private_temp_payload(payload: &[u8]) -> Result<PathBuf, String> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    use std::fmt::Write as _;

    let rng = SystemRandom::new();
    let dir = std::env::temp_dir();
    for _ in 0..16 {
        let mut raw = [0u8; 16];
        rng.fill(&mut raw)
            .map_err(|_| "cannot generate random temporary file name".to_owned())?;
        let mut hex = String::with_capacity(32);
        for b in raw {
            let _ = write!(hex, "{b:02x}");
        }
        let path = dir.join(format!("pal-policy-test-{hex}.json"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(payload) {
                    let _ = std::fs::remove_file(&path);
                    return Err(format!("cannot write temporary request body: {e}"));
                }
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create temporary request body: {e}")),
        }
    }
    Err("cannot allocate unique temporary request body file".to_owned())
}

fn print_report(data: &Value, json_output: bool) -> Result<(), String> {
    if json_output {
        let rendered =
            serde_json::to_string_pretty(data).map_err(|e| format!("cannot format JSON: {e}"))?;
        println!("{rendered}");
        return Ok(());
    }

    let policy_id = data["policy"][0].as_str().unwrap_or("(unknown)");
    let policy_rev = data["policy"][1].as_u64().unwrap_or(0);
    println!("Policy: {policy_id} (revision {policy_rev})");
    if let Some(cand) = data.get("candidate_policy").and_then(Value::as_array)
        && cand.len() == 2
    {
        println!(
            "Candidate: {} (revision {})",
            cand[0].as_str().unwrap_or("(unknown)"),
            cand[1].as_u64().unwrap_or(0)
        );
    }

    let results = data["results"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    for item in results {
        let kind = item["input_kind"].as_str().unwrap_or("item");
        let input_ref = item["input_ref"].as_str().unwrap_or("");
        let outcome = item["decision"]["outcome"].as_str().unwrap_or("unknown");
        let whb = item["decision"]["would_have_been"]
            .as_str()
            .unwrap_or("none");
        let mode = item["decision"]["mode"].as_str().unwrap_or("unknown");
        let mode_source = item["mode_source"].as_str().unwrap_or("unknown");
        let simulated = item["simulated"].as_bool().unwrap_or(false);
        let trace_ref = item["decision_trace_ref"].as_str().unwrap_or("");
        let rule_ids: Vec<&str> = item["rule_ids"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        println!();
        println!("[{kind}] {input_ref}");
        println!(
            "  outcome: {outcome} (would_have_been: {whb}, mode: {mode}, mode_source: {mode_source}, simulated: {simulated})"
        );
        println!("  trace_ref: {trace_ref}");
        if rule_ids.is_empty() {
            println!("  rule_ids: (none / implicit deny)");
        } else {
            println!("  rule_ids: {}", rule_ids.join(", "));
        }
        if let Some(cand) = item.get("candidate").filter(|v| !v.is_null()) {
            let cand_out = cand["outcome"].as_str().unwrap_or("unknown");
            let change = item["change"].as_str().unwrap_or("unchanged");
            println!("  candidate: {cand_out} (change: {change})");
        }
        if let Some(explanation) = item["explanation"].as_str()
            && !explanation.trim().is_empty()
        {
            println!("  trace:");
            for line in explanation.lines() {
                println!("    {line}");
            }
        }
        if let Some(warnings) = item["unsimulatable_rules"].as_array()
            && !warnings.is_empty()
        {
            println!("  unsimulatable_rules:");
            for w in warnings {
                let rid = w["rule_id"].as_str().unwrap_or("");
                let name = w["rule_name"].as_str().unwrap_or("");
                let reasons = join_str_array(&w["reasons"]);
                let missing = join_str_array(&w["missing_facts"]);
                println!("    - {rid} ({name}): [{reasons}] missing: {missing}");
            }
        }
    }

    if let Some(warnings) = data["unsimulatable_rules"].as_array()
        && !warnings.is_empty()
    {
        println!();
        println!("Summary: {} unsimulatable rule(s) flagged:", warnings.len());
        for w in warnings {
            let rid = w["rule_id"].as_str().unwrap_or("");
            let name = w["rule_name"].as_str().unwrap_or("");
            let count = w["affected_events"].as_u64().unwrap_or(0);
            let reasons = join_str_array(&w["reasons"]);
            let missing = join_str_array(&w["missing_facts"]);
            println!(
                "  - {rid} ({name}): affected {count} item(s), [{reasons}], missing: {missing}"
            );
        }
    }
    Ok(())
}

fn join_str_array(v: &Value) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// Reads and validates a bearer token from a regular, owner-only file
/// (matching `inbox::read_token` checks on the open handle).
fn read_token_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) => {
            // On Windows, opening a directory fails with ERROR_ACCESS_DENIED
            // rather than returning a handle whose metadata reports !is_file().
            if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
                return Err("token file is not a regular file".to_owned());
            }
            return Err(format!("cannot read token file: {e}"));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect token file: {e}"))?;
    if !meta.is_file() {
        return Err("token file is not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "token file {} has mode {mode:04o}, which lets the group or others read it; restrict it to the owner (chmod 600)",
                path.display()
            ));
        }
    }
    let mut buf = Zeroizing::new(String::new());
    file.take((MAX_TOKEN_LEN + 3) as u64)
        .read_to_string(&mut buf)
        .map_err(|e| format!("cannot read token file: {e}"))?;
    if buf.len() > MAX_TOKEN_LEN + 2 {
        return Err("invalid token file".to_owned());
    }
    while buf.ends_with(['\r', '\n']) {
        buf.pop();
    }
    ParsedToken::parse(buf.as_str()).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Formats a non-2xx remote response error, redacting any reflected bearer
/// token and escaping terminal control sequences.
fn format_remote_error(
    status: std::process::ExitStatus,
    stdout: &[u8],
    stderr: &[u8],
    token: Option<&str>,
) -> String {
    if let Some(tok) = token
        && !tok.is_empty()
    {
        let needle = tok.as_bytes();
        let leaked = stdout.windows(needle.len()).any(|w| w == needle)
            || stderr.windows(needle.len()).any(|w| w == needle);
        if leaked {
            return format!(
                "server request failed ({status}): server response contained a credential"
            );
        }
    }
    let detail = String::from_utf8_lossy(stdout);
    let err_text = String::from_utf8_lossy(stderr);
    let raw = if !detail.trim().is_empty() {
        detail.trim()
    } else {
        err_text.trim()
    };
    let escaped = crate::output::escape(raw);
    format!("server request failed ({status}): {escaped}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::secrets::token::GeneratedToken;

    #[test]
    fn token_file_enforces_regular_file_and_owner_only_permissions() {
        let dir = std::env::temp_dir().join(format!("pal-policy-tok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Directory is rejected as non-regular.
        let err = read_token_file(&dir).unwrap_err();
        assert!(err.contains("regular file"), "{err}");

        let tok_path = dir.join("admin.token");
        let generated = GeneratedToken::generate("dev").unwrap();
        let secret = generated.into_secret();
        std::fs::write(&tok_path, format!("{}\n", secret.as_str())).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = read_token_file(&tok_path).unwrap_err();
            assert!(err.contains("chmod 600"), "{err}");
            assert!(!err.contains(secret.as_str()));

            std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let loaded = read_token_file(&tok_path).unwrap();
        assert_eq!(loaded.as_str(), secret.as_str());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_error_redacts_reflected_token_and_escapes_control_sequences() {
        #[cfg(unix)]
        let status = {
            use std::os::unix::process::ExitStatusExt as _;
            std::process::ExitStatus::from_raw(22 << 8)
        };
        #[cfg(windows)]
        let status = {
            use std::os::windows::process::ExitStatusExt as _;
            std::process::ExitStatus::from_raw(22)
        };
        let generated = GeneratedToken::generate("dev").unwrap();
        let secret = generated.into_secret();
        let reflected = format!("unauthorized: bad token {}", secret.as_str());
        let msg = format_remote_error(status, reflected.as_bytes(), b"", Some(secret.as_str()));
        assert!(!msg.contains(secret.as_str()), "{msg}");
        assert!(msg.contains("contained a credential"), "{msg}");

        let ansi = b"bad request \x1b[31mred\x1b[0m";
        let escaped = format_remote_error(status, ansi, b"", Some(secret.as_str()));
        assert!(!escaped.contains('\x1b'), "{escaped}");
    }
}
