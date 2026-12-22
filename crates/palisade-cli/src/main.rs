#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use std::{ffi::OsString, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand, ValueEnum};
use palisade_proto::local::Request;

mod capture;
mod cr;
mod diagnostics;
mod discover;
mod enrol;
mod evidence;
mod exit;
mod fileid;
mod inbox;
mod local_file;
mod mgmt;
mod native;
#[cfg(windows)]
mod os_ids;
mod output;
mod pki;
mod policy;
mod policy_convert;
mod policy_lint;
mod policy_validate;
mod recommend;
mod scan;
mod scripts;
mod unlock;
mod update;
mod verify;

/// Palisade command-line tool.
#[derive(Debug, Parser)]
#[command(name = "pal", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect file identities: hashes, signatures, version information and
    /// the masquerade assessment.
    #[command(alias = "file")]
    Fileid {
        #[command(subcommand)]
        command: fileid::Command,
    },
    /// Import offline discovery artefacts from EVTX logs or endpoint telemetry CSV.
    Discover {
        #[command(subcommand)]
        command: discover::Command,
    },
    /// Capture a running process or folder/share into a `palisade.capture.v1` file.
    Capture {
        #[command(subcommand)]
        command: capture::Command,
    },
    /// Scan local files or directories for air-gapped discovery. Use --out scan.palscan
    /// to sign and compress the inventory.
    Scan(scan::ScanArgs),
    /// Explain the active policy decision for a file and record its redacted trace.
    Explain(ExplainArgs),
    /// Inspect and administer the installed endpoint agent (#67).
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Manage or test policies.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Compile, validate, merge, and inspect OS-native code integrity and legacy rule-collection policies.
    Native {
        #[command(subcommand)]
        command: native::Command,
    },
    /// List, inspect and triage applications on the admin listener.
    Inbox(inbox::Inbox),
    /// Run, list, inspect, accept and dismiss rule recommendations on the admin listener.
    Recommend(recommend::Recommend),
    /// Verify a release MSI or inspect and verify a script offline (`pal verify script`).
    Verify(verify::Args),
    /// Verify assessor evidence packs offline (`pal evidence verify pack.zip`).
    Evidence {
        #[command(subcommand)]
        command: evidence::Command,
    },
    /// List and inspect built-in and custom script types and processors (#92).
    ScriptTypes {
        #[command(subcommand)]
        command: scripts::ScriptTypesCommand,
    },
    /// Test command-line normalisation, script target extraction, and argument/LOLBin rules (#99).
    Rule {
        #[command(subcommand)]
        command: scripts::RuleCommand,
    },
    /// Sign and verify the signed update manifest of a release.
    Update {
        #[command(subcommand)]
        command: update::Command,
    },
    /// Offline break-glass unlock utilities (QR code rendering and secret hashing).
    Unlock {
        #[command(subcommand)]
        command: unlock::Command,
    },
    /// Offline Challenge/Response code generation and verification for helpdesk operators (#121).
    Cr {
        #[command(subcommand)]
        command: cr::Command,
    },
    /// Run offline PKI root ceremonies, key generation and emergency key
    /// rotation.
    Pki {
        #[command(subcommand)]
        command: pki::Command,
    },
    /// Run compliance and coverage self-tests (e.g. `pal selftest e8`).
    Selftest {
        #[command(subcommand)]
        command: SelftestCommand,
    },
    /// Log in to a management server with a token read from stdin, and save the profile.
    Login {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(flatten)]
        args: mgmt::session::LoginArgs,
    },
    /// Forget the stored token of the selected profile.
    Logout {
        #[command(flatten)]
        global: mgmt::Global,
    },
    /// Show who the current token authenticates as.
    Whoami {
        #[command(flatten)]
        global: mgmt::Global,
    },
    /// Print credentials for use by other tools.
    Auth {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::session::AuthCommand,
    },
    /// Manage connection profiles in the config file.
    Profile {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::session::ProfileCommand,
    },
    /// Print the CLI version and, when a server is configured, its version and API compatibility.
    Version {
        #[command(flatten)]
        global: mgmt::Global,
    },
    /// Print a shell completion script (bash, zsh, fish, powershell or elvish).
    Completion(mgmt::session::CompletionArgs),
    /// List, inspect, quarantine and revoke enrolled devices.
    #[command(visible_alias = "computer")]
    Device {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::DeviceCommand,
    },
    /// List, approve, deny, escalate and expire approval requests.
    #[command(visible_alias = "request")]
    Approval {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::ApprovalCommand,
    },
    /// List and control staged policy deployments.
    Deployment {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::DeploymentCommand,
    },
    /// List, wait for and cancel background jobs.
    Job {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::JobCommand,
    },
    /// List and inspect tenants.
    Tenant {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::TenantCommand,
    },
    /// Search and stream execution events.
    Events {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::EventsCommand,
    },
    /// List, pull and verify the admin audit log.
    Audit {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::AuditCommand,
    },
    /// Compliance evidence: the audit chain and enforcement-readiness reports.
    Compliance {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(subcommand)]
        command: mgmt::resources::ComplianceCommand,
    },
    /// Send an authenticated, tenant-aware request to any API path.
    Api {
        #[command(flatten)]
        global: mgmt::Global,
        #[command(flatten)]
        args: mgmt::resources::ApiArgs,
    },
}

#[derive(Debug, Subcommand)]
enum SelftestCommand {
    /// Run the Essential Eight coverage self-test across all 16 E8 file types (#103, #230).
    E8 {
        /// Print the signed E8 evidence report as JSON.
        #[arg(long)]
        json: bool,
        /// Agent install-time configuration file for policy-cache lookup.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Protected persistent HMAC signing key file (>= 32 raw bytes or >= 64 hex chars, or `-` for stdin)
        /// so saved JSON evidence can be verified with `E8EvidenceReport::verify_signature`.
        #[arg(long, value_name = "PATH")]
        signing_key_file: Option<PathBuf>,
        /// Allow execution when live override/maintenance state is active or unavailable offline (marks report non-representative).
        #[arg(long)]
        force_non_representative: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Enrol the installed agent with a management server using a registration code file or stdin.
    Enrol(enrol::EnrolArgs),
    /// Explain the installed policy's decision for a file.
    Explain(ExplainArgs),
    /// Read the coarse live service state from the local Windows diagnostic pipe.
    Status {
        /// Print the state as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read live subsystem checks with the installed signed CLI as an elevated administrator.
    Subsystems {
        /// Print state, check status and restart counts as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the latest redacted health snapshot and return its health exit code
    /// (0 healthy, 1 degraded, 3 unhealthy/unprotected, 4 unknown).
    Health {
        /// Print the exit code and snapshot as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show agent, event schema, OS and architecture versions.
    Version {
        /// Print versions as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the 7-check agent self-test suite (exit 0 ok, 1 warn, 3 fail).
    Selftest {
        /// Print self-test results as JSON.
        #[arg(long)]
        json: bool,
        /// Agent install-time configuration file for offline execution.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Query the live Windows service over the versioned local IPC pipe.
        #[arg(long)]
        live: bool,
    },
    /// Inspect effective agent configuration (respects tamper.config_read_level).
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Inspect, import or roll back the agent's local policy.
    Policy {
        #[command(subcommand)]
        command: AgentPolicyCommand,
    },
    /// Query or rescan the agent's local file inventory.
    Inventory {
        #[command(subcommand)]
        command: AgentInventoryCommand,
    },
    /// Inspect a file's identity through the agent's cache (offline fallback uses local fileid).
    Identity {
        /// Target file path.
        path: PathBuf,
        /// Print identity as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect recent agent events.
    Events {
        #[command(subcommand)]
        command: AgentEventsCommand,
    },
    /// List processes currently tracked by the agent.
    Processes {
        /// Display parent-child hierarchy.
        #[arg(long)]
        tree: bool,
        /// Print process list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect server communication status.
    Comms {
        #[command(subcommand)]
        command: AgentCommsCommand,
    },
    /// Inspect agent self-update status.
    Update {
        #[command(subcommand)]
        command: AgentUpdateCommand,
    },
    /// Inspect per-rule evaluation counters.
    Rules {
        #[command(subcommand)]
        command: AgentRulesCommand,
    },
    /// Trigger an immediate server check-in (mutating; audited).
    Checkin {
        /// Request rapid check-in cadence.
        #[arg(long)]
        rapid: bool,
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Manage local agent caches (mutating; audited).
    Cache {
        #[command(subcommand)]
        command: AgentCacheCommand,
    },
    /// Temporarily adjust agent log verbosity with bounded auto-expiry (mutating; audited).
    Loglevel {
        /// Target log level.
        level: AgentLogLevel,
        /// Optional subsystem scope (omit for global).
        #[arg(long)]
        subsystem: Option<String>,
        /// Override duration in seconds (default 3600 = 1 h, maximum 86400 = 24 h).
        #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(u32).range(1..=86_400))]
        duration: u32,
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Collect redacted and encrypted diagnostics support bundles (mutating; audited).
    Diag {
        #[command(subcommand)]
        command: AgentDiagCommand,
    },
    /// Control the local agent service (mutating; audited).
    Service {
        #[command(subcommand)]
        command: AgentServiceCommand,
    },
    /// Manage cached AD/local group memberships (mutating; audited).
    Groups {
        #[command(subcommand)]
        command: AgentGroupsCommand,
    },
    /// Prepare a stopped endpoint image for golden-image / VDI cloning (#68).
    Image {
        #[command(subcommand)]
        command: AgentImageCommand,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AgentLogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl AgentLogLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Print the effective agent configuration with secrets redacted.
    Show {
        /// Print the configuration as JSON.
        #[arg(long)]
        json: bool,
        /// Read from a specific install-time configuration file instead of the live service.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Query the live Windows service over the versioned local IPC pipe.
        #[arg(long)]
        live: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentPolicyCommand {
    /// Show the active policy metadata (and optionally rule summaries).
    Show {
        /// Include redacted rule summaries.
        #[arg(long)]
        rules: bool,
        /// Print policy version metadata only.
        #[arg(long)]
        version: bool,
        /// Print as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show local policy activation and rollback history.
    History {
        /// Print as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify and activate a signed offline policy bundle.
    Import {
        /// Signed policy envelope.
        bundle: PathBuf,
        /// Agent install-time configuration.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Roll back to the previous last-known-good policy bundle (mutating; audited).
    Rollback {
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentInventoryCommand {
    /// Search the local file inventory by name, hash or path substring.
    Find {
        /// File name, SHA-256 hash or path substring.
        query: String,
        /// Print matches as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show local inventory scan state and store statistics.
    Stats {
        /// Print statistics as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Trigger an inventory rescan at level 0-3 (mutating; audited).
    Rescan {
        /// Scan depth level (0-3).
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(0..=3))]
        level: u32,
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentEventsCommand {
    /// Show recent agent events, optionally filtered by type.
    Tail {
        /// Filter by event type name.
        #[arg(long = "type", value_name = "TYPE")]
        event_type: Option<String>,
        /// Maximum number of events to return (1-1000).
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
        /// Print events as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommsCommand {
    /// Show server endpoint, last check-in and push channel status.
    Status {
        /// Print comms status as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentUpdateCommand {
    /// Show self-update status and staged rollout state.
    Status {
        /// Print update status as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentRulesCommand {
    /// Show per-rule evaluation match counters.
    Counters {
        /// Print counters as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCacheCommand {
    /// Flush hash and/or catalog caches (mutating; audited).
    Flush {
        /// Flush the file hash cache.
        #[arg(long)]
        hash: bool,
        /// Flush the catalog index cache.
        #[arg(long)]
        catalog: bool,
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentDiagCommand {
    /// Probe every configured endpoint: DNS, TCP, TLS and pin, mTLS, a request
    /// round trip and the path MTU (exit 0 first endpoint ok, 1 fallback only, 3 none).
    Connectivity {
        /// Print the per-endpoint results as JSON.
        #[arg(long)]
        json: bool,
        /// Agent install-time configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Collect diagnostics. Local output prompts for a passphrase unless an encryption option is supplied.
    Collect {
        /// Write an encrypted support bundle to this file.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Capture a short ETL trace of the agent's own provider.
        #[arg(long)]
        etl: bool,
        /// ETL capture duration in seconds (default 60, maximum 600 = 10 min).
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..=600))]
        duration: u32,
        /// Path to the tenant X25519 support public key file.
        #[arg(long, value_name = "PATH", conflicts_with = "password_file")]
        encrypt_key: Option<PathBuf>,
        /// Path to a passphrase file (>= 12 chars) or `-` to read from stdin (never pass secrets inline).
        #[arg(long, value_name = "PATH", conflicts_with = "encrypt_key")]
        password_file: Option<PathBuf>,
        /// Include policy rule bodies in addition to version metadata.
        #[arg(long)]
        include_policy: bool,
        /// Disable PII pseudonymisation (secrets are still always redacted).
        #[arg(long)]
        no_redact_pii: bool,
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Agent install-time configuration file for local collection.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentServiceCommand {
    /// Request an audited restart of the endpoint agent service (mutating; audited).
    Restart {
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentGroupsCommand {
    /// Refresh cached AD and local group memberships (mutating; audited).
    Refresh {
        /// File containing the local admin code or #222 break-glass token, or `-` for stdin.
        #[arg(long, value_name = "PATH")]
        auth_code_file: Option<PathBuf>,
        /// Print result as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentImageCommand {
    /// Seal a stopped agent installation before golden-image capture or Sysprep (`palisade-agent --seal-image`, #68).
    Prepare,
}

#[derive(Debug, clap::Args)]
struct ExplainArgs {
    /// File path, or a decimal PID of a running Windows process.
    #[arg(value_name = "FILE_OR_PID")]
    file: PathBuf,
    /// Evaluate for this Windows user SID, without recording a hypothetical decision.
    #[arg(long, value_name = "SID")]
    user: Option<OsString>,
    /// Print a structured trace.
    #[arg(long)]
    json: bool,
    /// Agent install-time configuration.
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Validate a local YAML or JSON policy with the policy engine, including rule references and schema version.
    Validate {
        /// Policy source file.
        file: PathBuf,
        /// Emit machine-readable findings.
        #[arg(long)]
        json: bool,
    },
    /// Lint a local YAML or JSON policy with static analysis and rule guardrails (G001-G011).
    Lint(policy_lint::LintArgs),
    /// Verify and activate a signed policy bundle on the enrolled device.
    Import {
        /// Signed policy envelope.
        bundle: PathBuf,
        /// Agent install-time configuration.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Evaluate events, file hashes, or paths against a policy with full decision traces.
    Test(Box<policy::TestArgs>),
    /// Convert OS-native code integrity or legacy rule-collection XML, or a CSV,
    /// JSON or hash list, into a draft policy with a fidelity report (#194).
    Convert(Box<policy_convert::ConvertArgs>),
    /// Export a policy as canonical YAML or as one CSV row per rule (#194).
    Export(policy_convert::ExportArgs),
    #[command(flatten)]
    Remote(mgmt::resources::PolicyRemoteCommand),
}

fn spawn_agent(args: &[OsString]) -> std::io::Result<ExitCode> {
    let mut agent = std::env::current_exe()?;
    agent.set_file_name(format!("palisade-agent{}", std::env::consts::EXE_SUFFIX));
    let mut child = std::process::Command::new(agent);
    child.args(args);
    Ok(
        match child.status()?.code().and_then(|v| u8::try_from(v).ok()) {
            Some(code) => ExitCode::from(code),
            None => ExitCode::FAILURE,
        },
    )
}

fn agent_command(
    flag: &str,
    path: Option<PathBuf>,
    config: Option<PathBuf>,
    json: bool,
    user: Option<OsString>,
) -> std::io::Result<ExitCode> {
    let mut argv = vec![OsString::from(flag)];
    if let Some(path) = path {
        argv.push(path.into_os_string());
    }
    if json {
        argv.push(OsString::from("--json"));
    }
    if let Some(sid) = user {
        argv.push(OsString::from("--user"));
        argv.push(sid);
    }
    if let Some(path) = config {
        argv.push(OsString::from("--config"));
        argv.push(path.into_os_string());
    }
    spawn_agent(&argv)
}

fn run_mutating(
    auth_code_file: Option<&std::path::Path>,
    json: bool,
    build: impl FnOnce(String) -> Request,
) -> ExitCode {
    let code = match diagnostics::read_auth_code(auth_code_file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Cannot read authorisation code: {e}");
            return ExitCode::FAILURE;
        }
    };
    let req = build((*code).clone());
    diagnostics::run(req, json)
}

fn run_agent(command: AgentCommand) -> ExitCode {
    match command {
        AgentCommand::Enrol(args) => enrol::run(args),
        AgentCommand::Explain(args) => agent_command(
            "--explain",
            Some(args.file),
            args.config,
            args.json,
            args.user,
        )
        .unwrap_or_else(|error| {
            eprintln!("Cannot run the installed agent: {error}");
            ExitCode::FAILURE
        }),
        AgentCommand::Health { json } => agent_command("--status", None, None, json, None)
            .unwrap_or_else(|error| {
                eprintln!("Cannot run the installed agent: {error}");
                ExitCode::FAILURE
            }),
        AgentCommand::Status { json } => diagnostics::run(Request::Status, json),
        AgentCommand::Subsystems { json } => diagnostics::run(Request::Subsystems, json),
        AgentCommand::Version { json } => {
            if cfg!(windows) {
                diagnostics::run(Request::Version, json)
            } else {
                diagnostics::run_version_offline(json)
            }
        }
        AgentCommand::Selftest { json, config, live } => {
            if live && cfg!(windows) {
                diagnostics::run(Request::Selftest, json)
            } else {
                agent_command("--selftest", None, config, json, None).unwrap_or_else(|error| {
                    eprintln!("Cannot run the installed agent: {error}");
                    ExitCode::FAILURE
                })
            }
        }
        AgentCommand::Config {
            command: ConfigCommand::Show { json, config, live },
        } => {
            if live || (cfg!(windows) && config.is_none()) {
                diagnostics::run(Request::ConfigShow, json)
            } else {
                agent_command("--show-config", None, config, json, None).unwrap_or_else(|error| {
                    eprintln!("Cannot run the installed agent: {error}");
                    ExitCode::FAILURE
                })
            }
        }
        AgentCommand::Policy { command } => match command {
            AgentPolicyCommand::Show {
                rules,
                version,
                json,
            } => diagnostics::run(
                Request::PolicyShow {
                    rules,
                    version_only: version,
                },
                json,
            ),
            AgentPolicyCommand::History { json } => diagnostics::run(Request::PolicyHistory, json),
            AgentPolicyCommand::Import { bundle, config } => {
                agent_command("--policy-import", Some(bundle), config, false, None).unwrap_or_else(
                    |error| {
                        eprintln!("Cannot run the installed policy importer: {error}");
                        ExitCode::FAILURE
                    },
                )
            }
            AgentPolicyCommand::Rollback {
                auth_code_file,
                json,
            } => run_mutating(auth_code_file.as_deref(), json, |auth_code| {
                Request::PolicyRollback { auth_code }
            }),
        },
        AgentCommand::Inventory { command } => match command {
            AgentInventoryCommand::Find { query, json } => {
                diagnostics::run(Request::InventoryFind { query }, json)
            }
            AgentInventoryCommand::Stats { json } => {
                diagnostics::run(Request::InventoryStats, json)
            }
            AgentInventoryCommand::Rescan {
                level,
                auth_code_file,
                json,
            } => run_mutating(auth_code_file.as_deref(), json, |auth_code| {
                Request::InventoryRescan { level, auth_code }
            }),
        },
        AgentCommand::Identity { path, json } => {
            if cfg!(windows) {
                diagnostics::run(
                    Request::Identity {
                        path: path.to_string_lossy().into_owned(),
                    },
                    json,
                )
            } else {
                diagnostics::run_identity_offline(&path, json)
            }
        }
        AgentCommand::Events {
            command:
                AgentEventsCommand::Tail {
                    event_type,
                    limit,
                    json,
                },
        } => diagnostics::run(
            Request::EventsTail {
                event_type: event_type.unwrap_or_default(),
                limit,
            },
            json,
        ),
        AgentCommand::Processes { tree, json } => {
            diagnostics::run(Request::Processes { tree }, json)
        }
        AgentCommand::Comms {
            command: AgentCommsCommand::Status { json },
        } => diagnostics::run(Request::CommsStatus, json),
        AgentCommand::Update {
            command: AgentUpdateCommand::Status { json },
        } => diagnostics::run(Request::UpdateStatus, json),
        AgentCommand::Rules {
            command: AgentRulesCommand::Counters { json },
        } => diagnostics::run(Request::RulesCounters, json),
        AgentCommand::Checkin {
            rapid,
            auth_code_file,
            json,
        } => run_mutating(auth_code_file.as_deref(), json, |auth_code| {
            Request::CheckIn { rapid, auth_code }
        }),
        AgentCommand::Cache {
            command:
                AgentCacheCommand::Flush {
                    hash,
                    catalog,
                    auth_code_file,
                    json,
                },
        } => {
            let (hash, catalog) = if !hash && !catalog {
                (true, true)
            } else {
                (hash, catalog)
            };
            run_mutating(auth_code_file.as_deref(), json, |auth_code| {
                Request::CacheFlush {
                    hash,
                    catalog,
                    auth_code,
                }
            })
        }
        AgentCommand::Loglevel {
            level,
            subsystem,
            duration,
            auth_code_file,
            json,
        } => run_mutating(auth_code_file.as_deref(), json, |auth_code| {
            Request::LogLevel {
                level: level.as_str().to_owned(),
                subsystem: subsystem.unwrap_or_default(),
                duration_secs: duration,
                auth_code,
            }
        }),
        AgentCommand::Diag {
            command: AgentDiagCommand::Connectivity { json, config },
        } => {
            agent_command("--diag-connectivity", None, config, json, None).unwrap_or_else(|error| {
                eprintln!("Cannot run the installed agent: {error}");
                ExitCode::FAILURE
            })
        }
        AgentCommand::Diag {
            command:
                AgentDiagCommand::Collect {
                    out,
                    etl,
                    duration,
                    encrypt_key,
                    password_file,
                    include_policy,
                    no_redact_pii,
                    auth_code_file,
                    config,
                    json,
                },
        } => {
            if let Some(out_path) = out {
                let mut argv = vec![
                    OsString::from("--support-bundle"),
                    out_path.into_os_string(),
                ];
                if let Some(k) = encrypt_key {
                    argv.push(OsString::from("--encrypt-key"));
                    argv.push(k.into_os_string());
                }
                if let Some(p) = password_file {
                    argv.push(OsString::from("--password-file"));
                    argv.push(p.into_os_string());
                }
                if etl {
                    argv.push(OsString::from("--etl"));
                    argv.push(OsString::from("--duration"));
                    argv.push(OsString::from(duration.to_string()));
                }
                if include_policy {
                    argv.push(OsString::from("--include-policy"));
                }
                if no_redact_pii {
                    argv.push(OsString::from("--no-redact-pii"));
                }
                if let Some(cfg) = config {
                    argv.push(OsString::from("--config"));
                    argv.push(cfg.into_os_string());
                }
                spawn_agent(&argv).unwrap_or_else(|error| {
                    eprintln!("Cannot run the installed agent: {error}");
                    ExitCode::FAILURE
                })
            } else {
                run_mutating(auth_code_file.as_deref(), json, |auth_code| {
                    Request::DiagCollect {
                        etl,
                        duration_secs: if etl { duration } else { 0 },
                        include_policy,
                        redact_pii: !no_redact_pii,
                        auth_code,
                    }
                })
            }
        }
        AgentCommand::Service {
            command:
                AgentServiceCommand::Restart {
                    auth_code_file,
                    json,
                },
        } => run_mutating(auth_code_file.as_deref(), json, |auth_code| {
            Request::ServiceRestart { auth_code }
        }),
        AgentCommand::Groups {
            command:
                AgentGroupsCommand::Refresh {
                    auth_code_file,
                    json,
                },
        } => run_mutating(auth_code_file.as_deref(), json, |auth_code| {
            Request::GroupsRefresh { auth_code }
        }),
        AgentCommand::Image {
            command: AgentImageCommand::Prepare,
        } => {
            let argv = vec![OsString::from("--seal-image")];
            spawn_agent(&argv).unwrap_or_else(|error| {
                eprintln!("Cannot run the installed agent: {error}");
                ExitCode::FAILURE
            })
        }
    }
}

/// Ends quietly when the reader of stdout goes away, as in `pal ... | head`.
/// `println!` panics then. The code is the generic failure: the output was cut
/// short, so a script must not take it for a clean result.
fn quiet_on_closed_stdout() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let closed = info.payload_as_str().is_some_and(|m| {
            m.starts_with("failed printing to stdout")
                // EPIPE; ERROR_BROKEN_PIPE and ERROR_NO_DATA on Windows.
                && ["(os error 32)", "(os error 109)", "(os error 232)"]
                    .iter()
                    .any(|code| m.ends_with(code))
        });
        if closed {
            std::process::exit(i32::from(exit::GENERIC));
        }
        report(info);
    }));
}

fn main() -> ExitCode {
    quiet_on_closed_stdout();
    // clap exits 2 on a usage error, the documented code.
    let cli = Cli::parse();
    match cli.command {
        Command::Capture { command } => capture::run(command),
        Command::Fileid { command } => fileid::run(command),
        Command::Policy {
            command: PolicyCommand::Validate { file, json },
        } => policy_validate::run(&file, json),
        Command::Policy {
            command: PolicyCommand::Lint(args),
        } => policy_lint::run(args),
        Command::Policy {
            command: PolicyCommand::Import { bundle, config },
        } => agent_command("--policy-import", Some(bundle), config, false, None).unwrap_or_else(
            |error| {
                eprintln!("Cannot run the installed policy importer: {error}");
                ExitCode::FAILURE
            },
        ),
        Command::Policy {
            command: PolicyCommand::Test(args),
        } => policy::run(*args),
        Command::Policy {
            command: PolicyCommand::Convert(args),
        } => policy_convert::run_convert(&args),
        Command::Policy {
            command: PolicyCommand::Export(args),
        } => policy_convert::run_export(&args),
        Command::Policy {
            command: PolicyCommand::Remote(command),
        } => mgmt::run(|| mgmt::resources::policy(&command)),
        Command::Login { global, args } => mgmt::run(|| mgmt::session::login(&global, &args)),
        Command::Logout { global } => mgmt::run(|| mgmt::session::logout(&global)),
        Command::Whoami { global } => mgmt::run(|| mgmt::session::whoami(&global)),
        Command::Auth {
            global,
            command: mgmt::session::AuthCommand::Token,
        } => mgmt::run(|| mgmt::session::auth_token(&global)),
        Command::Profile { global, command } => {
            mgmt::run(|| mgmt::session::profile(&global, &command))
        }
        Command::Version { global } => mgmt::run(|| mgmt::session::version(&global)),
        Command::Completion(args) => {
            mgmt::session::completion(&args);
            ExitCode::SUCCESS
        }
        Command::Device { global, command } => {
            mgmt::run(|| mgmt::resources::device(&global, &command))
        }
        Command::Approval { global, command } => {
            mgmt::run(|| mgmt::resources::approval(&global, &command))
        }
        Command::Deployment { global, command } => {
            mgmt::run(|| mgmt::resources::deployment(&global, &command))
        }
        Command::Job { global, command } => mgmt::run(|| mgmt::resources::job(&global, &command)),
        Command::Tenant { global, command } => {
            mgmt::run(|| mgmt::resources::tenant(&global, &command))
        }
        Command::Events { global, command } => {
            mgmt::run(|| mgmt::resources::events(&global, &command))
        }
        Command::Audit { global, command } => {
            mgmt::run(|| mgmt::resources::audit(&global, &command))
        }
        Command::Compliance { global, command } => {
            mgmt::run(|| mgmt::resources::compliance(&global, &command))
        }
        Command::Api { global, args } => mgmt::run(|| mgmt::resources::api(&global, &args)),
        Command::Native { command } => native::run(command),
        Command::Explain(args) => agent_command(
            "--explain",
            Some(args.file),
            args.config,
            args.json,
            args.user,
        )
        .unwrap_or_else(|error| {
            eprintln!("Cannot run the installed agent: {error}");
            ExitCode::FAILURE
        }),
        Command::Discover { command } => discover::run(command),
        Command::Agent { command } => run_agent(command),
        Command::Inbox(args) => args.run(),
        Command::Recommend(args) => args.run(),
        Command::Scan(args) => scan::run(args),
        Command::Verify(args) => verify::run(args),
        Command::Evidence { command } => evidence::run(command),
        Command::ScriptTypes { command } => scripts::run_script_types(command),
        Command::Rule { command } => scripts::run_rule(command),
        Command::Update { command } => update::run(command),
        Command::Unlock { command } => unlock::run(command),
        Command::Cr { command } => cr::run(command),
        Command::Pki { command } => pki::run(command),
        Command::Selftest {
            command:
                SelftestCommand::E8 {
                    json,
                    config,
                    signing_key_file,
                    force_non_representative,
                },
        } => {
            let mut argv = vec![OsString::from("--selftest-e8")];
            if json {
                argv.push(OsString::from("--json"));
            }
            if force_non_representative {
                argv.push(OsString::from("--force-non-representative"));
            }
            if let Some(path) = signing_key_file {
                argv.push(OsString::from("--signing-key-file"));
                argv.push(path.into_os_string());
            }
            if let Some(path) = config {
                argv.push(OsString::from("--config"));
                argv.push(path.into_os_string());
            }
            spawn_agent(&argv).unwrap_or_else(|error| {
                eprintln!("Cannot run the installed agent: {error}");
                ExitCode::FAILURE
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    /// Enforces #227: `pal` must never accept raw secrets as CLI flags
    /// (secrets must come from stdin, a private `--*-file`, or environment).
    #[test]
    fn cli_never_accepts_raw_secret_flags() {
        const SECRET_SEGMENTS: &[&str] = &[
            "password",
            "passwd",
            "passphrase",
            "secret",
            "token",
            "credential",
            "credentials",
            "apikey",
            "stopcode",
            "regcode",
            "pepper",
        ];

        fn check_cmd(cmd: &clap::Command, path: &str) {
            for arg in cmd.get_arguments() {
                let names: Vec<&str> = arg
                    .get_long_and_visible_aliases()
                    .unwrap_or_default()
                    .into_iter()
                    .chain(std::iter::once(arg.get_id().as_str()))
                    .collect();
                for name in names {
                    let lower = name.to_ascii_lowercase();
                    let segments: Vec<&str> =
                        lower.split(['-', '_']).filter(|s| !s.is_empty()).collect();
                    let is_safe_source = matches!(
                        segments.last().copied(),
                        Some("file" | "files" | "path" | "paths" | "stdin" | "env")
                    );
                    let has_secret_segment = segments.iter().any(|s| SECRET_SEGMENTS.contains(s));
                    assert!(
                        !has_secret_segment || is_safe_source,
                        "CLI command `{path}` defines raw secret argument `--{name}` (#227); use `--*-file`, stdin, or env instead"
                    );
                }
            }
            for sub in cmd.get_subcommands() {
                check_cmd(sub, &format!("{path} {}", sub.get_name()));
            }
        }

        let cmd = Cli::command();
        check_cmd(&cmd, "pal");

        // Raw secret flags like `--token` or `--password` must be rejected.
        for rejected in [
            &[
                "pal",
                "inbox",
                "--token",
                "pal_prod_12345678_secret",
                "list",
            ][..],
            &["pal", "inbox", "--password", "hunter2", "list"][..],
            &["pal", "update", "sign", ".", "--secret", "raw"][..],
        ] {
            assert!(
                Cli::try_parse_from(rejected).is_err(),
                "accepted raw secret CLI args: {rejected:?}"
            );
        }
    }

    #[test]
    fn cli_parses_all_agent_read_and_mutating_subcommands() {
        let cases: &[&[&str]] = &[
            &["pal", "agent", "version", "--json"],
            &["pal", "agent", "selftest", "--json"],
            &["pal", "agent", "policy", "show", "--rules"],
            &["pal", "agent", "policy", "show", "--version"],
            &["pal", "agent", "policy", "history"],
            &[
                "pal",
                "agent",
                "policy",
                "rollback",
                "--auth-code-file",
                "-",
            ],
            &["pal", "agent", "inventory", "find", "cmd.exe"],
            &["pal", "agent", "inventory", "stats"],
            &["pal", "agent", "inventory", "rescan", "--level", "2"],
            &["pal", "agent", "identity", "cmd.exe"],
            &[
                "pal", "agent", "events", "tail", "--type", "allow", "--limit", "10",
            ],
            &["pal", "agent", "processes", "--tree"],
            &["pal", "agent", "comms", "status"],
            &["pal", "agent", "update", "status"],
            &["pal", "agent", "rules", "counters"],
            &["pal", "agent", "checkin", "--rapid"],
            &["pal", "agent", "cache", "flush", "--hash", "--catalog"],
            &["pal", "agent", "loglevel", "debug", "--duration", "600"],
            &[
                "pal",
                "agent",
                "diag",
                "collect",
                "--etl",
                "--duration",
                "60",
                "--encrypt-key",
                "pub.key",
            ],
            &["pal", "agent", "diag", "collect", "--password-file", "-"],
            &["pal", "agent", "diag", "connectivity"],
            &[
                "pal",
                "agent",
                "diag",
                "connectivity",
                "--json",
                "--config",
                "agent.toml",
            ],
            &["pal", "agent", "service", "restart"],
            &["pal", "agent", "groups", "refresh"],
            &["pal", "selftest", "e8", "--json"],
            &[
                "pal",
                "selftest",
                "e8",
                "--json",
                "--signing-key-file",
                "e8.key",
                "--force-non-representative",
            ],
        ];
        for argv in cases {
            Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed for {argv:?}: {e}"));
        }
    }

    #[test]
    fn cli_refuses_raw_password_and_invalid_bounds() {
        // #227: raw --password flag must not exist on diag collect.
        assert!(
            Cli::try_parse_from(["pal", "agent", "diag", "collect", "--password", "secret"])
                .is_err()
        );
        // Mutually exclusive encryption flags.
        assert!(
            Cli::try_parse_from([
                "pal",
                "agent",
                "diag",
                "collect",
                "--encrypt-key",
                "pub.key",
                "--password-file",
                "pass.txt",
            ])
            .is_err()
        );
        // Bounds checks.
        assert!(
            Cli::try_parse_from(["pal", "agent", "inventory", "rescan", "--level", "4"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["pal", "agent", "loglevel", "debug", "--duration", "86401"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["pal", "agent", "diag", "collect", "--duration", "601"]).is_err()
        );
    }
}
