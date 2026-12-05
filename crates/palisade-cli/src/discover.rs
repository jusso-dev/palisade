//! `pal discover`: import offline discovery artefacts (EVTX logs and CSV telemetry) into a
//! structured discovery bundle or upload them to `palisade-server` (#73).

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode, Stdio};

use clap::{Args, Subcommand};
use palisade_proto::discovery::{
    DiscoveryItem, DiscoverySource, ImportError, Limits, Outcome, csv, evtx, osquery, read_bounded,
};
use palisade_proto::events::Uuid7;
use palisade_proto::mapping::MappingSet;
use palisade_proto::secrets::token::{MAX_TOKEN_LEN, ParsedToken};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::output::escape;

/// Schema identifier emitted for local discovery import bundles.
pub const DISCOVERY_BUNDLE_SCHEMA: &str = "palisade.discovery-bundle.v1";

/// Subcommands under `pal discover`.
#[expect(
    clippy::enum_variant_names,
    reason = "clap subcommand names map to import-evtx, import-csv, and import-osquery"
)]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Parse one or more exported `.evtx` files with the pure-Rust EVTX reader
    /// and shared event decoders, emitting a structured discovery bundle or
    /// uploading them to `palisade-server`.
    ImportEvtx(ImportArgs),
    /// Import endpoint telemetry CSV with the built-in or a custom column profile.
    ImportCsv {
        #[command(flatten)]
        args: ImportArgs,
        /// JSON column mapping file, e.g. {"columns":{"When":"timestamp","What":"action_type","Hash":"sha256"}}.
        #[arg(long, value_name = "JSON")]
        profile: Option<PathBuf>,
    },
    /// Import osquery JSON logger output or `osqueryi --json` exports.
    ImportOsquery(ImportArgs),
}

/// Arguments shared by discovery imports.
#[derive(Debug, Args)]
pub struct ImportArgs {
    /// One or more files to import.
    #[arg(required = true, value_name = "FILE")]
    pub files: Vec<PathBuf>,
    /// Write the structured discovery bundle JSON to this path instead of stdout.
    #[arg(long, value_name = "PATH", conflicts_with = "server")]
    pub out: Option<PathBuf>,
    /// Fallback device name for records that do not carry a computer name.
    #[arg(long, value_name = "NAME")]
    pub device: Option<String>,
    /// Maximum size in bytes accepted for a single input file (default: 2 GiB).
    #[arg(long, default_value_t = Limits::DEFAULT.max_bytes, value_name = "BYTES")]
    pub max_bytes: usize,
    /// Maximum number of discovery items accepted per input file.
    #[arg(long, default_value_t = Limits::DEFAULT.max_items, value_name = "COUNT")]
    pub max_items: usize,
    /// Upload each validated input file to this `palisade-server` HTTPS origin
    /// instead of writing a local discovery bundle.
    #[arg(long, value_name = "HTTPS_ORIGIN")]
    pub server: Option<String>,
    /// Target device group UUID on the server (`/api/v1/groups/{group}/discovery/imports`).
    /// Requires `--server` and `--token-file`.
    #[arg(long, value_name = "UUID", requires_all = ["server", "token_file"])]
    pub group: Option<Uuid7>,
    /// Private file containing the operator bearer token for `--server`.
    #[arg(long, value_name = "PATH", requires = "server")]
    pub token_file: Option<PathBuf>,
    /// PEM CA certificate for a private HTTPS server listener.
    #[arg(long, value_name = "PEM", requires = "server")]
    pub ca: Option<PathBuf>,
    /// Optional uploader label sent on `X-Palisade-Uploader` when using the
    /// development discovery route (without `--group`).
    #[arg(
        long,
        value_name = "NAME",
        requires = "server",
        conflicts_with = "group"
    )]
    pub uploader: Option<String>,
}

/// Executes `pal discover`.
pub fn run(command: Command) -> ExitCode {
    let (name, result) = match command {
        Command::ImportEvtx(args) => ("import-evtx", run_import_evtx(&args)),
        Command::ImportCsv { args, profile } => {
            ("import-csv", run_import_csv(&args, profile.as_deref()))
        }
        Command::ImportOsquery(args) => ("import-osquery", run_import_osquery(&args)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("pal discover {name}: {}", escape(&msg));
            ExitCode::FAILURE
        }
    }
}

struct ParsedFile {
    upload: Option<UploadCopy>,
    file_name: String,
    bytes_len: usize,
    outcome: Outcome,
}

/// Keep the bytes validated by the parser until curl opens the request body.
struct UploadCopy(PathBuf);

impl UploadCopy {
    fn stage(bytes: &[u8]) -> io::Result<Self> {
        use std::hash::{BuildHasher as _, RandomState};

        let suffix = RandomState::new().hash_one(std::process::id());
        let path = std::env::temp_dir().join(format!("pal-discovery-{suffix:016x}.upload"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let copy = Self(path);
        let result = file.write_all(bytes);
        drop(file);
        result.map(|()| copy)
    }
}

impl Drop for UploadCopy {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn limits_for(args: &ImportArgs) -> Result<Limits, String> {
    if args.max_bytes == 0 {
        return Err("--max-bytes must be greater than zero".to_owned());
    }
    if args.max_items == 0 {
        return Err("--max-items must be greater than zero".to_owned());
    }
    Ok(Limits {
        max_bytes: args.max_bytes,
        max_items: args.max_items,
        max_rejected_listed: Limits::DEFAULT.max_rejected_listed,
    })
}

fn parse_files(
    args: &ImportArgs,
    source: DiscoverySource,
    parse: impl Fn(&[u8], Limits) -> Result<Outcome, ImportError>,
) -> Result<Vec<ParsedFile>, String> {
    let limits = limits_for(args)?;
    let fallback_device = args
        .device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut parsed = Vec::with_capacity(args.files.len());
    for path in &args.files {
        let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{}: not a regular file", path.display()));
        }
        let bytes = read_bounded(file, &limits).map_err(|e| format!("{}: {e}", path.display()))?;
        let bytes_len = bytes.len();
        let mut outcome = parse(&bytes, limits).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(dev) = fallback_device {
            for item in &mut outcome.items {
                if item.device_name.is_none() {
                    item.device_name = Some(dev.to_owned());
                }
            }
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("import.{}", source.as_str()), str::to_owned);
        let upload = if args.server.is_some() {
            if source == DiscoverySource::Csv && outcome.truncated {
                return Err(format!(
                    "{}: incomplete CSV import; inspect the local bundle before uploading",
                    path.display()
                ));
            }
            Some(UploadCopy::stage(&bytes).map_err(|e| format!("cannot stage upload: {e}"))?)
        } else {
            None
        };
        parsed.push(ParsedFile {
            upload,
            file_name,
            bytes_len,
            outcome,
        });
    }
    Ok(parsed)
}

fn build_bundle(source: DiscoverySource, parsed: &[ParsedFile]) -> Value {
    let mut total_imported: u64 = 0;
    let mut total_skipped: u64 = 0;
    let mut total_rejected: u64 = 0;
    let mut file_summaries = Vec::with_capacity(parsed.len());
    let mut items: Vec<&DiscoveryItem> = Vec::new();

    for entry in parsed {
        let imported = entry.outcome.items.len();
        let imported_u64 = u64::try_from(imported).unwrap_or(u64::MAX);
        total_imported = total_imported.saturating_add(imported_u64);
        total_skipped = total_skipped.saturating_add(entry.outcome.skipped);
        total_rejected = total_rejected.saturating_add(entry.outcome.rejected_total);
        file_summaries.push(json!({
            "file": entry.file_name,
            "bytes": entry.bytes_len,
            "imported": imported,
            "skipped": entry.outcome.skipped,
            "rejected": entry.outcome.rejected_total,
            "truncated": entry.outcome.truncated,
            "rejected_sample": entry.outcome.rejected,
        }));
        items.extend(entry.outcome.items.iter());
    }

    json!({
        "schema": DISCOVERY_BUNDLE_SCHEMA,
        "source": source.as_str(),
        "summary": {
            "files": parsed.len(),
            "imported": total_imported,
            "skipped": total_skipped,
            "rejected": total_rejected,
        },
        "files": file_summaries,
        "items": items,
    })
}

fn write_json_output(out: Option<&Path>, value: &Value) -> Result<(), String> {
    let encoded = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("could not encode discovery bundle JSON: {e}"))?;
    if let Some(path) = out {
        fs::write(path, &encoded).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        return Ok(());
    }
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout
        .write_all(&encoded)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(format!("write failed: {err}"));
    }
    Ok(())
}

fn validate_https_origin(server: &str) -> Result<&str, String> {
    let base = server.trim_end_matches('/');
    let host = base
        .strip_prefix("https://")
        .ok_or_else(|| "the server URL must use an HTTPS origin".to_owned())?;
    if host.is_empty()
        || host.contains(['/', '\\', '@', '#', '?'])
        || host.chars().any(char::is_whitespace)
    {
        return Err("invalid HTTPS server origin".to_owned());
    }
    Ok(base)
}

fn read_bearer_token(path: &Path) -> Result<Zeroizing<String>, String> {
    let mut token = Zeroizing::new(String::new());
    File::open(path)
        .and_then(|file| {
            file.take((MAX_TOKEN_LEN + 3) as u64)
                .read_to_string(&mut token)
        })
        .map_err(|e| format!("cannot read token file {}: {e}", path.display()))?;
    if token.len() > MAX_TOKEN_LEN + 2 {
        return Err("invalid bearer token file".to_owned());
    }
    let trimmed = token.trim_end_matches(['\r', '\n']).to_owned();
    ParsedToken::parse(&trimmed).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(trimmed))
}

fn encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn build_upload_url(
    base: &str,
    source: DiscoverySource,
    group: Option<Uuid7>,
    file_name: &str,
    device: Option<&str>,
) -> String {
    let route = match group {
        Some(g) => format!("{base}/api/v1/groups/{g}/discovery/imports"),
        None => format!("{base}/dev/v1/discovery/imports"),
    };
    let mut url = format!(
        "{route}?source={}&file_name={}",
        source.as_str(),
        encode_query_component(file_name)
    );
    if let Some(dev) = device.map(str::trim).filter(|s| !s.is_empty()) {
        url.push_str("&device=");
        url.push_str(&encode_query_component(dev));
    }
    url
}

fn upload_file(
    url: &str,
    path: &Path,
    token: Option<&Zeroizing<String>>,
    ca: Option<&Path>,
    uploader: Option<&str>,
    profile: Option<&str>,
) -> Result<Value, String> {
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("cannot locate {}: {e}", path.display()))?;
    let mut file_arg = OsString::from("@");
    file_arg.push(&canonical);

    let mut curl = ProcessCommand::new("curl");
    curl.args([
        "-q",
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--globoff",
        "--proto",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        "300",
        "--header",
        "Content-Type: application/octet-stream",
    ]);
    if let Some(ca_path) = ca {
        curl.arg("--cacert").arg(ca_path);
    }
    if let Some(who) = uploader.map(str::trim).filter(|s| !s.is_empty()) {
        if who.contains(['\r', '\n']) {
            return Err("--uploader must not contain line breaks".to_owned());
        }
        curl.arg("--header")
            .arg(format!("X-Palisade-Uploader: {who}"));
    }
    if let Some(profile) = profile {
        curl.arg("--header")
            .arg(format!("X-Palisade-Csv-Profile: {profile}"));
    }
    if token.is_some() {
        curl.args(["--header", "@-"]);
    }
    curl.arg("--data-binary")
        .arg(file_arg)
        .arg("--url")
        .arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if token.is_some() {
        curl.stdin(Stdio::piped());
    } else {
        curl.stdin(Stdio::null());
    }

    let mut child = curl
        .spawn()
        .map_err(|e| format!("cannot start curl: {e}"))?;
    if let Some(secret) = token {
        let sent = child
            .stdin
            .take()
            .ok_or_else(|| "curl stdin unavailable".to_owned())
            .and_then(|mut stdin| {
                writeln!(stdin, "Authorization: Bearer {}", secret.as_str())
                    .map_err(|_| "cannot send authorization header".to_owned())
            });
        if let Err(err) = sent {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("cannot read upload response: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let problem = serde_json::from_slice::<Value>(&output.stdout).ok();
        let detail = problem
            .as_ref()
            .and_then(|p| p["detail"].as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| stderr.trim());
        if token.is_some_and(|s| detail.contains(s.as_str())) {
            return Err("the server response contained a credential".into());
        }
        return Err(format!(
            "upload failed ({}): {}",
            output.status,
            detail.chars().take(1024).collect::<String>()
        ));
    }
    let data: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| format!("server returned non-JSON response for {}", path.display()))?;
    if let Some(secret) = token
        && data.to_string().contains(secret.as_str())
    {
        return Err("the server response contained a credential".to_owned());
    }
    Ok(data)
}

fn run_import_evtx(args: &ImportArgs) -> Result<(), String> {
    let mappings = MappingSet::builtin()
        .map_err(|e| format!("built-in event mappings failed to load: {e}"))?;
    let parsed = parse_files(args, DiscoverySource::Evtx, |bytes, limits| {
        evtx::import(bytes, &mappings, limits)
    })?;
    finish_import(args, DiscoverySource::Evtx, &parsed, None)
}

/// Encode a validated mapping as one ASCII HTTP header, including non-ASCII column names.
fn csv_header(raw: &str) -> Result<String, String> {
    let json: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let mut header = String::new();
    for c in json.to_string().chars() {
        if c.is_ascii_graphic() || c == ' ' {
            header.push(c);
        } else {
            use std::fmt::Write as _;
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(header, "\\u{unit:04x}");
            }
        }
    }
    if header.len() > 64 * 1024 {
        return Err("encoded profile exceeds the server's 64 KiB limit".into());
    }
    Ok(header)
}

fn run_import_csv(args: &ImportArgs, profile_path: Option<&Path>) -> Result<(), String> {
    let (profile, header) = match profile_path {
        None => (csv::Profile::builtin(), None),
        Some(path) => {
            let mut raw = String::new();
            File::open(path)
                .and_then(|f| f.take(64 * 1024 + 1).read_to_string(&mut raw))
                .map_err(|e| format!("cannot read profile {}: {e}", path.display()))?;
            // Validate the original JSON first, including duplicate mappings.
            let profile = csv::Profile::from_json(&raw)?;
            let wire = if args.server.is_some() {
                Some(csv_header(&raw)?)
            } else {
                None
            };
            (profile, wire)
        }
    };
    let parsed = parse_files(args, DiscoverySource::Csv, |bytes, limits| {
        csv::import(bytes, &profile, limits)
    })?;
    finish_import(args, DiscoverySource::Csv, &parsed, header.as_deref())
}

fn run_import_osquery(args: &ImportArgs) -> Result<(), String> {
    let parsed = parse_files(args, DiscoverySource::Osquery, |bytes, limits| {
        osquery::import(bytes, args.device.as_deref(), limits)
    })?;
    finish_import(args, DiscoverySource::Osquery, &parsed, None)
}

fn finish_import(
    args: &ImportArgs,
    source: DiscoverySource,
    parsed: &[ParsedFile],
    profile: Option<&str>,
) -> Result<(), String> {
    let total_imported: usize = parsed.iter().map(|f| f.outcome.items.len()).sum();
    let total_skipped: u64 = parsed.iter().map(|f| f.outcome.skipped).sum();
    let total_rejected: u64 = parsed.iter().map(|f| f.outcome.rejected_total).sum();

    if let Some(server) = args.server.as_deref() {
        let base = validate_https_origin(server)?;
        let token = args
            .token_file
            .as_deref()
            .map(read_bearer_token)
            .transpose()?;
        let mut uploads = Vec::with_capacity(parsed.len());
        let report = |receipts: &[Value]| {
            json!({
                "source": source.as_str(),
                "uploaded": receipts.len(),
                "uploads": receipts,
            })
        };
        for entry in parsed {
            let url = build_upload_url(
                base,
                source,
                args.group,
                &entry.file_name,
                args.device.as_deref(),
            );
            let sent = upload_file(
                &url,
                &entry
                    .upload
                    .as_ref()
                    .ok_or("validated upload unavailable")?
                    .0,
                token.as_ref(),
                args.ca.as_deref(),
                args.uploader.as_deref(),
                profile,
            );
            let response = match sent {
                Ok(response) => response,
                Err(e) => {
                    if !uploads.is_empty() {
                        write_json_output(None, &report(&uploads))?;
                    }
                    return Err(format!("{}: {e}", entry.file_name));
                }
            };
            uploads.push(json!({
                "file": entry.file_name,
                "response": response,
            }));
        }
        write_json_output(None, &report(&uploads))?;
        eprintln!(
            "Uploaded {} {} file(s) ({} item(s) validated, {} skipped, {} rejected).",
            parsed.len(),
            source.as_str().to_ascii_uppercase(),
            total_imported,
            total_skipped,
            total_rejected,
        );
        return Ok(());
    }

    let bundle = build_bundle(source, parsed);
    write_json_output(args.out.as_deref(), &bundle)?;
    eprintln!(
        "Imported {} item(s) from {} {} file(s) ({} skipped, {} rejected).",
        total_imported,
        parsed.len(),
        source.as_str().to_ascii_uppercase(),
        total_skipped,
        total_rejected,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../palisade-proto/tests/fixtures/native-import/installer-client.evtx")
    }

    fn base_args(files: Vec<PathBuf>) -> ImportArgs {
        ImportArgs {
            files,
            out: None,
            device: None,
            max_bytes: Limits::DEFAULT.max_bytes,
            max_items: Limits::DEFAULT.max_items,
            server: None,
            group: None,
            token_file: None,
            ca: None,
            uploader: None,
        }
    }

    fn parse_evtx_files(args: &ImportArgs) -> Result<Vec<ParsedFile>, String> {
        let mappings = MappingSet::builtin().unwrap();
        parse_files(args, DiscoverySource::Evtx, |bytes, limits| {
            evtx::import(bytes, &mappings, limits)
        })
    }

    #[test]
    fn imports_real_evtx_fixture_into_structured_bundle() {
        let fixture = fixture_path();
        let args = base_args(vec![fixture]);
        let parsed = parse_evtx_files(&args).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].outcome.items.len() >= 200);

        let bundle = build_bundle(DiscoverySource::Evtx, &parsed);
        assert_eq!(bundle["schema"], DISCOVERY_BUNDLE_SCHEMA);
        assert_eq!(bundle["source"], "evtx");
        assert_eq!(bundle["summary"]["files"], 1);
        assert_eq!(
            bundle["summary"]["imported"].as_u64(),
            u64::try_from(parsed[0].outcome.items.len()).ok()
        );
        assert_eq!(
            bundle["items"].as_array().map(Vec::len),
            Some(parsed[0].outcome.items.len())
        );
    }

    #[test]
    fn imports_multiple_files_and_writes_out_file() {
        let fixture = fixture_path();
        let out = std::env::temp_dir().join(format!(
            "palisade-cli-discover-evtx-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&out);

        let mut args = base_args(vec![fixture.clone(), fixture]);
        args.out = Some(out.clone());
        run_import_evtx(&args).unwrap();

        let written = fs::read(&out).unwrap();
        let _ = fs::remove_file(&out);
        let doc: Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(doc["summary"]["files"], 2);
        assert_eq!(doc["files"].as_array().map(Vec::len), Some(2));
        assert!(doc["summary"]["imported"].as_u64().unwrap() >= 400);
    }

    #[test]
    fn enforces_max_bytes_fail_closed() {
        let fixture = fixture_path();
        let mut args = base_args(vec![fixture]);
        args.max_bytes = 128;
        let err = parse_evtx_files(&args).err().unwrap();
        assert!(err.contains("limit"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_invalid_evtx_payload() {
        let bad = std::env::temp_dir().join(format!(
            "palisade-cli-discover-bad-{}.evtx",
            std::process::id()
        ));
        fs::write(&bad, b"not an evtx file").unwrap();
        let args = base_args(vec![bad.clone()]);
        let err = parse_evtx_files(&args).err().unwrap();
        let _ = fs::remove_file(&bad);
        assert!(!err.is_empty());
    }

    #[test]
    fn csv_bundle_preserves_mapped_fields_and_rejection_lines() {
        let input = UploadCopy::stage(
            format!(
                "Quoi,Quand,Identité\nObserved,2026-11-24T03:15:22Z,{}\nObserved,invalid,bad\n",
                "ab".repeat(32)
            )
            .as_bytes(),
        )
        .unwrap();
        let mapping = r#"{ "columns": { "Quand": "timestamp", "Quoi": "action_type", "Identité": "sha256" } }"#;
        let profile = UploadCopy::stage(mapping.as_bytes()).unwrap();
        let output = UploadCopy::stage(b"").unwrap();
        let mut args = base_args(vec![input.0.clone()]);
        args.device = Some("workstation".into());
        args.out = Some(output.0.clone());
        run_import_csv(&args, Some(&profile.0)).unwrap();
        let bundle: Value = serde_json::from_slice(&fs::read(&output.0).unwrap()).unwrap();
        assert_eq!(bundle["source"], "csv");
        assert_eq!(bundle["items"][0]["sha256"], "ab".repeat(32));
        assert_eq!(bundle["items"][0]["device_name"], "workstation");
        assert_eq!(bundle["files"][0]["rejected_sample"][0]["at"], 3);
        assert_eq!(bundle["summary"]["rejected"], 1);
        let header = csv_header(mapping).unwrap();
        assert!(header.is_ascii() && !header.contains(['\n', '\r']));
        assert_eq!(
            csv::Profile::from_json(&header),
            csv::Profile::from_json(mapping)
        );
    }

    #[test]
    fn csv_upload_uses_validated_bytes_and_refuses_truncated_files() {
        let data = format!(
            "Timestamp,ActionType,SHA256\n2026-11-24T03:15:22Z,Observed,{}\n",
            "ab".repeat(32)
        );
        let original = UploadCopy::stage(data.as_bytes()).unwrap();
        let mut args = base_args(vec![original.0.clone()]);
        args.server = Some("https://localhost".into());
        let parse = |bytes: &[u8], limits| csv::import(bytes, &csv::Profile::builtin(), limits);
        let files = parse_files(&args, DiscoverySource::Csv, parse).unwrap();
        fs::write(&original.0, b"changed after validation").unwrap();
        assert_eq!(
            fs::read(&files[0].upload.as_ref().unwrap().0).unwrap(),
            data.as_bytes()
        );

        fs::write(&original.0, format!("{data}malformed\"cell\nmore data\n")).unwrap();
        let error = parse_files(&args, DiscoverySource::Csv, parse)
            .err()
            .unwrap();
        assert!(error.contains("incomplete CSV import"), "{error}");
    }

    #[test]
    fn upload_url_encodes_query_parameters() {
        let url = build_upload_url(
            "https://palisade.example:8443",
            DiscoverySource::Evtx,
            None,
            "Code Integrity 01.evtx",
            Some("WKSTN 01"),
        );
        assert_eq!(
            url,
            "https://palisade.example:8443/dev/v1/discovery/imports?source=evtx&file_name=Code%20Integrity%2001.evtx&device=WKSTN%2001"
        );
    }

    #[test]
    fn rejects_non_https_server_origin() {
        assert!(validate_https_origin("http://localhost:8080").is_err());
        assert!(validate_https_origin("https://localhost:8443/extra").is_err());
        assert_eq!(
            validate_https_origin("https://localhost:8443/").unwrap(),
            "https://localhost:8443"
        );
    }
}
