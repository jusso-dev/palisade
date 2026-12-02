//! The `palisade-agent` binary. See the crate README for details.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use palisade_agent::{
    cli::{self, Mode},
    host,
};

fn main() -> ExitCode {
    let args = match cli::parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("palisade-agent: {e}\n\n{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };
    match args.mode {
        Mode::Help => {
            println!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Mode::Version => {
            println!("palisade-agent {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Mode::Console => host::run_console(&args),
        #[cfg(windows)]
        Mode::Service => palisade_agent::service::run_service(args),
        #[cfg(not(windows))]
        Mode::Service => {
            eprintln!("palisade-agent: --service is only available on Windows; use --console");
            ExitCode::FAILURE
        }
        Mode::Simulate => simulate(&args),
        Mode::Status => status(args.json),
        Mode::ShowConfig => show_config(&args),
        Mode::Selftest => selftest_cmd(&args),
        Mode::Explain | Mode::ExplainPid(_) => explain_cmd(&args),
        Mode::PolicyImport => policy_import_cmd(&args),
        Mode::SupportBundle => support_bundle(&args),
        Mode::StashToken => stash(&args),
        #[cfg(windows)]
        Mode::SealImage => palisade_agent::image::run_seal(),
        #[cfg(not(windows))]
        Mode::SealImage => {
            eprintln!("palisade-agent: --seal-image is only available on Windows");
            ExitCode::FAILURE
        }
        Mode::UnlockStop => unlock(&args, palisade_proto::pki::unlock::Operation::Stop),
        Mode::UnlockUninstall => unlock(&args, palisade_proto::pki::unlock::Operation::Uninstall),
    }
}

/// `--unlock-stop` / `--unlock-uninstall`: redeem an unlock token (#222).
#[cfg(windows)]
fn unlock(args: &cli::Args, op: palisade_proto::pki::unlock::Operation) -> ExitCode {
    match &args.unlock_token {
        Some(token) => palisade_agent::tamper::windows::run_unlock(op, token),
        None => ExitCode::from(2),
    }
}

/// The unlock modes off Windows.
#[cfg(not(windows))]
fn unlock(_: &cli::Args, _: palisade_proto::pki::unlock::Operation) -> ExitCode {
    eprintln!("palisade-agent: --unlock-stop and --unlock-uninstall are only available on Windows");
    ExitCode::FAILURE
}

/// `--status`: prints the health snapshot.
fn status(json: bool) -> ExitCode {
    use palisade_agent::{admin, health};
    let snapshot = match health::data_dir(|k| std::env::var(k).ok()) {
        Some(dir) => match health::read_snapshot(&dir) {
            Ok(s) => s,
            Err(e) => {
                // A JSON decoding error can quote the rejected field verbatim.
                eprintln!(
                    "palisade-agent: cannot read the health snapshot ({})",
                    e.kind()
                );
                None
            }
        },
        None => None,
    };
    let (text, code) = admin::status_text(snapshot.as_ref(), admin::now_micros());
    if json {
        println!(
            "{}",
            serde_json::json!({ "exit_code": code, "snapshot": snapshot })
        );
    } else {
        print!("{text}");
    }
    ExitCode::from(code)
}

/// Loads the configuration for an admin command, without starting logging.
fn admin_config(args: &cli::Args) -> Result<palisade_agent::config::LoadedConfig, ExitCode> {
    palisade_agent::config::load(args.config.as_deref()).map_err(|e| {
        eprintln!("palisade-agent: {e}");
        ExitCode::FAILURE
    })
}

/// `--show-config`: prints the effective configuration, redacted.
fn show_config(args: &cli::Args) -> ExitCode {
    match admin_config(args) {
        Ok(loaded) => {
            // Respect `tamper.config_read_level` when checking an explicit or
            // local configuration without an active SYSTEM service context:
            // explicit `--config` files on dev/admin hosts or SYSTEM callers
            // are allowed; on Windows installed paths without SYSTEM, level >= 1
            // requires the live service IPC or maintenance unlock.
            let tier = if args.config.is_some() || !cfg!(windows) {
                palisade_proto::local::AccessTier::System
            } else {
                palisade_proto::local::AccessTier::Admin
            };
            let result = if args.json {
                palisade_agent::admin::config_json_checked(&loaded, None, tier, false, |k| {
                    std::env::var(k).ok()
                })
                .map(|j| format!("{j}\n"))
            } else {
                palisade_agent::admin::config_text_checked(&loaded, None, tier, false, |k| {
                    std::env::var(k).ok()
                })
            };
            match result {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(denied) => {
                    eprintln!("palisade-agent: {denied}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(code) => code,
    }
}

/// Explains the active policy for a file or running Windows PID (#61, #67).
fn explain_cmd(args: &cli::Args) -> ExitCode {
    use palisade_agent::policy_cache::trace_store::DecisionTraceStore;
    use palisade_agent::{admin, health};
    use palisade_proto::events::Timestamp;

    #[cfg(not(windows))]
    if matches!(args.mode, Mode::ExplainPid(_)) {
        eprintln!("palisade-agent: process ID explanations require Windows");
        return ExitCode::FAILURE;
    }
    #[cfg(windows)]
    let pid_request = {
        let authorized = match args.mode {
            Mode::ExplainPid(pid) => admin::PidExplanation::authorize(pid).map(Some),
            _ => admin::authorize_explanation().map(|()| None),
        };
        match authorized {
            Ok(request) => request,
            Err(error) => {
                eprintln!("palisade-agent: {error}");
                return ExitCode::FAILURE;
            }
        }
    };
    let config = match admin_config(args) {
        Ok(loaded) => loaded.config,
        Err(code) => return code,
    };
    let now = Timestamp::from_unix_micros(admin::now_micros()).unwrap_or(Timestamp::MIN);
    let data_dir = health::data_dir(|k| std::env::var(k).ok());
    let cache = match admin::open_configured_policy_cache(data_dir.as_deref(), now, &config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return ExitCode::FAILURE;
        }
    };
    let active = cache.current();
    #[cfg(windows)]
    if let Some(request) = pid_request {
        return print_explanation(request.explain(&active, args.user.as_ref(), now, args.json));
    }
    let Some(file_path) = &args.bundle else {
        return ExitCode::from(2);
    };
    let result = if let Some(user) = &args.user {
        admin::explain_for_user(file_path, &active, user, now, args.json)
    } else {
        let traces = data_dir
            .as_deref()
            .and_then(|d| DecisionTraceStore::load_from_file(d, now).ok());
        admin::explain_and_record(
            file_path,
            &active,
            traces.as_ref(),
            data_dir.as_deref(),
            now,
            args.json,
        )
    };
    print_explanation(result)
}

fn print_explanation(result: Result<String, String>) -> ExitCode {
    match result {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--policy-import <bundle>`: verifies and activates a signed offline policy bundle (#61).
fn policy_import_cmd(args: &cli::Args) -> ExitCode {
    use palisade_agent::policy_cache::Activated;
    use palisade_agent::{admin, health};
    use palisade_proto::events::Timestamp;

    let config = match admin_config(args) {
        Ok(loaded) => loaded.config,
        Err(code) => return code,
    };
    let Some(bundle_path) = &args.bundle else {
        return ExitCode::from(2);
    };
    let now = Timestamp::from_unix_micros(admin::now_micros()).unwrap_or(Timestamp::MIN);
    let data_dir = health::data_dir(|k| std::env::var(k).ok());
    let cache = match admin::open_configured_policy_cache(data_dir.as_deref(), now, &config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return ExitCode::FAILURE;
        }
    };
    match admin::policy_import(bundle_path, &cache, now) {
        Ok(Activated::Activated(meta)) => {
            println!(
                "palisade-agent: activated policy version {} ({})",
                meta.version, meta.sha256
            );
            ExitCode::SUCCESS
        }
        Ok(Activated::AlreadyCurrent) => {
            println!("palisade-agent: policy bundle is already active");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--selftest`: runs the 7-check self-test suite (#67).
fn selftest_cmd(args: &cli::Args) -> ExitCode {
    use palisade_agent::{admin, health, health::selftest, platform::SystemClock};
    use palisade_proto::events::Timestamp;
    let config = match admin_config(args) {
        Ok(loaded) => loaded.config,
        Err(code) => return code,
    };
    let now = Timestamp::from_unix_micros(admin::now_micros()).unwrap_or(Timestamp::MIN);
    let data_dir = health::data_dir(|k| std::env::var(k).ok());
    let cache = admin::open_configured_policy_cache(data_dir.as_deref(), now, &config)
        .ok()
        .map(std::sync::Arc::new);
    let probe = selftest::LocalSelftestProbe::offline(
        cache,
        data_dir,
        std::env::var("PALISADE_SERVER").ok(),
    );
    let report = selftest::run(&probe, &SystemClock);
    if args.json {
        match report.render_json() {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("palisade-agent: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", report.render_text());
    }
    ExitCode::from(report.exit_code())
}

/// `--support-bundle <path>`: writes a redacted directory or encrypted support bundle (#67).
fn support_bundle(args: &cli::Args) -> ExitCode {
    use palisade_agent::admin::{
        BundleInputs,
        bundle_collect::{
            BundleEncryption, EncryptedBundleOptions, LocalPlatformCollector,
            collect_encrypted_bundle,
        },
        support_bundle,
    };
    let loaded = match admin_config(args) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let Some(out) = &args.bundle else {
        return ExitCode::from(2);
    };
    let data_dir = palisade_agent::health::data_dir(|k| std::env::var(k).ok());
    let inputs = BundleInputs {
        loaded: &loaded,
        data_dir: data_dir.clone(),
        log_dir: palisade_agent::config::log_dir().ok().flatten(),
        log_files: loaded.config.log_files.files,
    };
    if args.encrypt_key.is_some() || args.password_file.is_some() {
        let encryption = if let Some(key_path) = &args.encrypt_key {
            match std::fs::read_to_string(key_path)
                .map_err(|e| format!("cannot read {}: {e}", key_path.display()))
                .and_then(|txt| {
                    palisade_proto::support_bundle::SupportPublicKey::parse_text(&txt)
                        .map_err(|e| e.to_string())
                }) {
                Ok(pk) => BundleEncryption::PublicKey(pk),
                Err(e) => {
                    eprintln!("palisade-agent: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else if let Some(pass_path) = &args.password_file {
            match read_secret_from_file_or_stdin(pass_path) {
                Ok(pass) => BundleEncryption::Passphrase(pass),
                Err(e) => {
                    eprintln!("palisade-agent: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            return ExitCode::from(2);
        };
        let options = EncryptedBundleOptions {
            include_policy: args.include_policy,
            redact_pii: !args.no_redact_pii,
            include_etl: args.etl,
            etl_duration_secs: args.duration_secs.unwrap_or(60),
            encryption,
            max_bytes: palisade_agent::admin::MAX_SUPPORT_BUNDLE_BYTES,
        };
        let collector = LocalPlatformCollector { data_dir };
        match collect_encrypted_bundle(
            &inputs,
            &collector,
            &options,
            &palisade_agent::platform::SystemClock,
            |k| std::env::var(k).ok(),
        ) {
            Ok(collected) => {
                if let Err(e) = std::fs::write(out, &collected.bytes) {
                    eprintln!("palisade-agent: cannot write {}: {e}", out.display());
                    return ExitCode::FAILURE;
                }
                println!(
                    "palisade-agent: wrote encrypted bundle ({} bytes, {} files, sha256={}) to {}",
                    collected.bytes.len(),
                    collected.files.len(),
                    collected.sha256,
                    out.display()
                );
                for s in &collected.skipped {
                    println!("  skipped {s}");
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("palisade-agent: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    match support_bundle(out, &inputs, |k| std::env::var(k).ok()) {
        Ok(bundle) => {
            println!(
                "palisade-agent: wrote {} files to {}",
                bundle.files.len(),
                out.display()
            );
            for s in &bundle.skipped {
                println!("  skipped {s}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read_secret_from_file_or_stdin(
    path: &std::path::Path,
) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read as _;
    let mut raw = zeroize::Zeroizing::new(String::new());
    if path == std::path::Path::new("-") {
        std::io::stdin()
            .take(4096)
            .read_to_string(&mut raw)
            .map_err(|e| format!("cannot read passphrase from stdin: {e}"))?;
    } else {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        file.take(4096)
            .read_to_string(&mut raw)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']).to_owned();
    Ok(zeroize::Zeroizing::new(trimmed))
}

/// `--stash-enroll-token=<token>`: the installer stores the token.
#[cfg(windows)]
fn stash(args: &cli::Args) -> ExitCode {
    match &args.enroll_token {
        Some(token) => palisade_agent::bootstrap::run_stash(token),
        None => ExitCode::from(2),
    }
}

/// `--stash-enroll-token` off Windows.
#[cfg(not(windows))]
fn stash(_: &cli::Args) -> ExitCode {
    eprintln!("palisade-agent: --stash-enroll-token is only available on Windows");
    ExitCode::FAILURE
}

/// `--simulate`: replays a scenario and prints its events as JSON lines,
/// or uploads them to the server in `PALISADE_SERVER`.
#[cfg(feature = "test-util")]
fn simulate(args: &cli::Args) -> ExitCode {
    use palisade_agent::simulate::{self, JsonLines, Scenario};
    let scenario = match &args.scenario {
        Some(path) => Scenario::load(path),
        None => Scenario::from_toml(simulate::scenario::DEFAULT),
    };
    let scenario = match scenario {
        Ok(scenario) => scenario,
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return ExitCode::from(2);
        }
    };
    match palisade_agent::comms::config_from_env(|k| std::env::var(k).ok()) {
        Ok(Some(config)) => return simulate_online(&scenario, &config),
        Ok(None) => {}
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return ExitCode::from(2);
        }
    }
    let stdout = std::io::stdout();
    let mut sink = JsonLines(stdout.lock());
    match simulate::run(&scenario, &mut sink) {
        Ok(count) => {
            eprintln!("palisade-agent: simulated {count} events");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: simulation failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--simulate` with `PALISADE_SERVER` set: enrol, check in and upload.
#[cfg(feature = "test-util")]
fn simulate_online(
    scenario: &palisade_agent::simulate::Scenario,
    config: &palisade_agent::comms::CommsConfig,
) -> ExitCode {
    match palisade_agent::simulate::online::run_online_blocking(scenario, config) {
        Ok(report) => {
            eprintln!(
                "palisade-agent: enrolled as {}; uploaded {} events ({} stored, {} duplicates, {} rejected, {} batches)",
                report.device,
                report.simulated,
                report.delivery.stored,
                report.delivery.duplicates,
                report.delivery.rejected,
                report.delivery.batches
            );
            let protocol = |grpc| if grpc { "grpc" } else { "https" };
            eprintln!(
                "palisade-agent: checkin={} events={}",
                protocol(report.grpc_checkin),
                protocol(report.grpc_events)
            );
            if report.delivery.rejected > 0 {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: simulation failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--simulate` without the `test-util` feature.
#[cfg(not(feature = "test-util"))]
fn simulate(_: &cli::Args) -> ExitCode {
    eprintln!(
        "palisade-agent: --simulate is a development feature; build with \
         `cargo run -p palisade-agent --features test-util -- --simulate`"
    );
    ExitCode::from(2)
}
