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
        Mode::Relay => relay_cmd(&args),
        Mode::Simulate => simulate(&args),
        Mode::Enrol => enrol_cmd(&args),
        Mode::Status => status(args.json),
        Mode::InventoryStats => inventory_stats(args.json),
        Mode::ShowConfig => show_config(&args),
        Mode::Selftest => selftest_cmd(&args),
        Mode::SelftestE8 => selftest_e8_cmd(&args),
        Mode::DiagConnectivity => diag_connectivity_cmd(&args),
        Mode::Explain | Mode::ExplainPid(_) => explain_cmd(&args),
        Mode::PolicyImport => policy_import_cmd(&args),
        Mode::SupportBundle => support_bundle(&args),
        Mode::StashToken => stash(&args),
        Mode::StashProxyAuth => stash_proxy(&args),
        Mode::ImportConfig => import_config(&args),
        #[cfg(windows)]
        Mode::SealImage => palisade_agent::image::run_seal(),
        #[cfg(not(windows))]
        Mode::SealImage => {
            eprintln!("palisade-agent: --seal-image is only available on Windows");
            ExitCode::FAILURE
        }
        Mode::UnlockStop => unlock(&args, palisade_proto::pki::unlock::Operation::Stop),
        Mode::UnlockUninstall => unlock(&args, palisade_proto::pki::unlock::Operation::Uninstall),
        Mode::UnlockDowngrade => unlock(&args, palisade_proto::pki::unlock::Operation::Downgrade),
        #[cfg(windows)]
        Mode::DeregisterUninstall => palisade_agent::comms::deregister::run_deregister_uninstall(),
        #[cfg(not(windows))]
        Mode::DeregisterUninstall => {
            eprintln!("palisade-agent: --deregister-uninstall is only available on Windows");
            ExitCode::FAILURE
        }
        #[cfg(windows)]
        Mode::RemoveNativePolicy => palisade_agent::native::windows::run_remove(),
        #[cfg(not(windows))]
        Mode::RemoveNativePolicy => {
            eprintln!("palisade-agent: --remove-native-policy is only available on Windows");
            ExitCode::FAILURE
        }
        #[cfg(windows)]
        Mode::PurgeData => palisade_agent::bootstrap::run_purge_data(),
        #[cfg(not(windows))]
        Mode::PurgeData => {
            eprintln!("palisade-agent: --purge-data is only available on Windows");
            ExitCode::FAILURE
        }
    }
}

/// `--unlock-stop` / `--unlock-uninstall`: redeem an unlock token (#222).
#[cfg(windows)]
fn unlock(args: &cli::Args, op: palisade_proto::pki::unlock::Operation) -> ExitCode {
    palisade_agent::tamper::memory::harden_process_crash_dumps();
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

/// `--relay`: runs the allowlisted HTTP `CONNECT` forwarding relay until Ctrl-C / SIGTERM (#62).
fn relay_cmd(args: &cli::Args) -> ExitCode {
    let Some(bind) = args.relay.bind else {
        return ExitCode::from(2);
    };
    let loaded = match admin_config(args) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let runtime = match host::build_runtime(&loaded.config.runtime) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("palisade-agent: cannot start async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let config = palisade_agent::comms::relay::RelayConfig::new(bind, args.relay.upstreams.clone());
    let result = runtime.block_on(async move {
        let signals = host::ConsoleSignals::register()?;
        let handle = palisade_agent::comms::relay::RelayServer::spawn(
            config,
            std::sync::Arc::new(palisade_agent::platform::SystemClock),
        )
        .await?;
        eprintln!(
            "palisade-agent relay listening on {}",
            handle.endpoint_url()
        );
        let _ = signals.recv().await;
        handle.shutdown().await;
        Ok::<(), std::io::Error>(())
    });
    host::finish_runtime(runtime);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("palisade-agent: relay failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--enrol`: enrols this device with the management server using a
/// registration code read from a file or stdin (`-`), never a CLI flag (#223, #227).
fn enrol_cmd(args: &cli::Args) -> ExitCode {
    use palisade_agent::comms::{
        CommsConfig,
        enrol::{EnrolConfig, parse_pin},
        transport::{Endpoint, Proxy, bypasses},
    };
    use palisade_proto::events::Timestamp;
    use std::io::Read as _;
    use zeroize::Zeroizing;

    const MAX_CODE_BYTES: u64 = 1024;

    let loaded = match admin_config(args) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let Some(server_raw) = &args.enrol.server else {
        return ExitCode::from(2);
    };
    let Some(code_file) = &args.enrol.code_file else {
        return ExitCode::from(2);
    };
    let server = match Endpoint::parse(server_raw) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("palisade-agent: invalid --server URL: {e}");
            return ExitCode::from(2);
        }
    };
    let pin_raw = match args
        .enrol
        .ca_pin
        .clone()
        .or_else(|| std::env::var("PALISADE_CA_PIN").ok())
    {
        Some(p) => p,
        None => {
            eprintln!("palisade-agent: --ca-pin or PALISADE_CA_PIN is required for enrolment");
            return ExitCode::from(2);
        }
    };
    let ca_pin = match parse_pin(&pin_raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("palisade-agent: invalid CA pin: {e}");
            return ExitCode::from(2);
        }
    };
    let raw_code = if code_file.as_os_str() == "-" {
        let mut buf = Zeroizing::new(Vec::new());
        if let Err(e) = std::io::stdin()
            .take(MAX_CODE_BYTES + 1)
            .read_to_end(&mut buf)
        {
            eprintln!("palisade-agent: cannot read registration code from stdin: {e}");
            return ExitCode::FAILURE;
        }
        buf
    } else {
        let file = match std::fs::File::open(code_file) {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "palisade-agent: cannot open code file {}: {e}",
                    code_file.display()
                );
                return ExitCode::FAILURE;
            }
        };
        let mut buf = Zeroizing::new(Vec::new());
        if let Err(e) = file.take(MAX_CODE_BYTES + 1).read_to_end(&mut buf) {
            eprintln!(
                "palisade-agent: cannot read code file {}: {e}",
                code_file.display()
            );
            return ExitCode::FAILURE;
        }
        buf
    };
    if raw_code.len() as u64 > MAX_CODE_BYTES {
        eprintln!("palisade-agent: registration code input is too large");
        return ExitCode::from(2);
    }
    let code_str = match std::str::from_utf8(&raw_code) {
        Ok(s) => Zeroizing::new(s.trim().to_owned()),
        Err(_) => {
            eprintln!("palisade-agent: registration code must be valid UTF-8");
            return ExitCode::from(2);
        }
    };
    if code_str.is_empty() {
        eprintln!("palisade-agent: registration code input is empty");
        return ExitCode::from(2);
    }

    let data_dir = match args.enrol.data_dir.clone() {
        Some(dir) => dir,
        None => match palisade_agent::comms::data_dir(|k| std::env::var(k).ok()) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("palisade-agent: cannot determine data directory: {e}");
                return ExitCode::FAILURE;
            }
        },
    };
    let proxy = match std::env::var("PALISADE_PROXY")
        .ok()
        .map(|p| Proxy::parse(&p))
        .transpose()
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("palisade-agent: invalid PALISADE_PROXY: {e}");
            return ExitCode::from(2);
        }
    };
    let no_proxy: Vec<String> = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .map(|v| v.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    let crypto_profile = args
        .enrol
        .crypto_profile
        .unwrap_or(loaded.config.crypto.profile);
    let trust_mode = args
        .enrol
        .trust_mode
        .unwrap_or(loaded.config.transport.trust);
    let comms_cfg = CommsConfig {
        data_dir,
        enrol: Some(EnrolConfig {
            server: server.clone(),
            code: (*code_str).clone(),
            ca_pin,
            no_proxy: no_proxy.clone(),
            proxy: proxy.clone().filter(|_| !bypasses(&no_proxy, &server.host)),
            crypto_profile,
            trust_mode,
            require_hardware_key: false,
        }),
        bootstrap: Some((server, ca_pin)),
        proxy,
        no_proxy,
        crypto_profile,
        trust_mode,
        require_hardware_key: false,
    };
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "palisade-host".to_owned());
    let env = palisade_agent::platform::StdEnvironment::capture();
    let hw = palisade_agent::comms::platform_hardware_facts();
    let Some(facts) = palisade_agent::comms::device_facts_for_platform(&hostname, &[], &env, &hw)
    else {
        eprintln!("palisade-agent: cannot build device facts for enrolment");
        return ExitCode::FAILURE;
    };
    let now =
        Timestamp::from_unix_micros(palisade_agent::admin::now_micros()).unwrap_or(Timestamp::MIN);
    #[cfg(windows)]
    let protector: Box<dyn palisade_agent::policy_cache::Protector> =
        palisade_agent::policy_cache::protect::platform();
    #[cfg(not(windows))]
    let protector: Box<dyn palisade_agent::policy_cache::Protector> =
        match palisade_agent::policy_cache::MemoryProtector::new() {
            Ok(p) => Box::new(p),
            Err(e) => {
                eprintln!("palisade-agent: cannot initialise identity protector: {e}");
                return ExitCode::FAILURE;
            }
        };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("palisade-agent: cannot start async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(palisade_agent::comms::load_or_enrol(
        &comms_cfg, protector, facts, now,
    )) {
        Ok((identity, _)) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "device_id": identity.device,
                        "tenant_id": identity.tenant,
                        "group_id": identity.group,
                        "checkin_url": identity.checkin_url,
                        "key_protection": identity.key_protection,
                        "daily_code_escrowed": identity.daily_code_secret.is_some(),
                    })
                );
            } else {
                println!("palisade-agent: enrolled device {}", identity.device.0);
                println!("  tenant:         {}", identity.tenant.0);
                println!("  group:          {}", identity.group);
                println!("  check-in URL:   {}", identity.checkin_url);
                println!("  key protection: {:?}", identity.key_protection);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: enrolment failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--status`: prints the health snapshot.
fn status(json: bool) -> ExitCode {
    use palisade_agent::{admin, health, native::subsystem};
    let dir = health::data_dir(|k| std::env::var(k).ok());
    let native = dir.as_deref().and_then(subsystem::read_status);
    let snapshot = match &dir {
        Some(dir) => match health::read_snapshot(dir) {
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
        let mut out = serde_json::json!({ "exit_code": code, "snapshot": snapshot });
        if let Some(native) = native {
            out["native_policy"] = serde_json::json!(native);
        }
        println!("{out}");
    } else {
        print!("{text}");
        if let Some(native) = &native {
            print!("{}", subsystem::status_text(native));
        }
    }
    ExitCode::from(code)
}

/// Read the persisted scan state without listing paths or starting the service.
fn inventory_stats(json: bool) -> ExitCode {
    use palisade_agent::inventory::store::sqlite::diagnostic_stats;
    let result = palisade_agent::health::data_dir(|k| std::env::var(k).ok())
        .map_or(Ok(None), |dir| diagnostic_stats(&dir));
    if json {
        println!(
            "{}",
            serde_json::json!(result.as_ref().ok().and_then(Option::as_ref))
        );
    }
    let stats = match result {
        Ok(Some(stats)) => stats,
        Ok(None) => {
            eprintln!("palisade-agent: no local inventory database");
            return ExitCode::from(palisade_agent::admin::EXIT_UNKNOWN);
        }
        Err(error) => {
            eprintln!(
                "palisade-agent: cannot read inventory statistics ({})",
                error.kind()
            );
            return ExitCode::FAILURE;
        }
    };
    if !json {
        println!("inventory entries: {}", stats.entries);
        println!("  present:         {}", stats.present);
        println!("  deleted:         {}", stats.deleted);
        println!("  unreadable:      {}", stats.unreadable);
        println!("  deferred:        {}", stats.deferred);
        println!("journal cursors:   {}", stats.journal_cursors);
        println!("scans in progress: {}", stats.scans_in_progress);
    }
    ExitCode::SUCCESS
}

/// Loads the configuration for an admin command, without starting logging.
fn admin_config(args: &cli::Args) -> Result<palisade_agent::config::LoadedConfig, ExitCode> {
    palisade_agent::config::load(args.config.as_deref()).map_err(|e| {
        eprintln!("palisade-agent: {e}");
        ExitCode::FAILURE
    })
}

#[cfg(any(windows, test))]
fn access_tier_from_token(
    user_sid: &str,
    elevated: bool,
    groups: &[palisade_core::platform::GroupMembership],
) -> palisade_proto::local::AccessTier {
    use palisade_proto::local::AccessTier;
    if user_sid == "S-1-5-18" {
        AccessTier::System
    } else if elevated
        && groups
            .iter()
            .any(|g| !g.deny_only && g.sid == "S-1-5-32-544")
    {
        AccessTier::Admin
    } else {
        AccessTier::Interactive
    }
}

#[cfg(windows)]
fn current_process_access_tier() -> palisade_proto::local::AccessTier {
    use palisade_agent::platform::windows::{WindowsIdentity, WindowsProcesses};
    use palisade_core::platform::{IdentityProvider as _, ProcessInfo as _};
    let Ok(proc_record) = WindowsProcesses.by_pid(std::process::id()) else {
        return palisade_proto::local::AccessTier::Interactive;
    };
    let identity = WindowsIdentity::with_directory_cache(None);
    let Ok(token) = identity.token(proc_record.key) else {
        return palisade_proto::local::AccessTier::Interactive;
    };
    access_tier_from_token(&token.user_sid, token.elevated, &token.groups)
}

#[cfg(not(windows))]
const fn current_process_access_tier() -> palisade_proto::local::AccessTier {
    palisade_proto::local::AccessTier::Admin
}

fn active_signed_policy_settings(
    active: &palisade_agent::policy_cache::Active,
) -> Option<palisade_agent::settings::PolicySettings> {
    use palisade_proto::policy_bundle::select::Load;
    matches!(
        active.load(),
        Load::Active { signed: true, .. } | Load::Previous(_)
    )
    .then(|| {
        let snapshot = active.policy();
        palisade_agent::settings::PolicySettings::from_policy(
            &snapshot.policy().document().policy.settings,
        )
    })
}

fn format_show_config(
    loaded: &palisade_agent::config::LoadedConfig,
    policy: Option<&palisade_agent::settings::PolicySettings>,
    tier: palisade_proto::local::AccessTier,
    json: bool,
    var: impl Fn(&str) -> Option<String>,
) -> Result<String, palisade_agent::settings::ConfigReadDenied> {
    if json {
        palisade_agent::admin::config_json_checked(loaded, policy, tier, false, var)
            .map(|j| format!("{j}\n"))
    } else {
        palisade_agent::admin::config_text_checked(loaded, policy, tier, false, var)
    }
}

#[cfg(windows)]
fn show_config_primary_data_dir() -> Result<Option<std::path::PathBuf>, String> {
    // Ignore caller-supplied `PALISADE_DATA_DIR` on Windows so a CLI caller
    // cannot point `--show-config` at an empty directory to bypass a
    // policy-raised `tamper.config_read_level`.
    palisade_agent::comms::data_dir(|k| {
        if k == "PALISADE_DATA_DIR" {
            None
        } else {
            std::env::var(k).ok()
        }
    })
    .map(Some)
}

#[cfg(not(windows))]
fn show_config_primary_data_dir() -> Result<Option<std::path::PathBuf>, String> {
    Ok(palisade_agent::health::data_dir(|k| std::env::var(k).ok()))
}

fn show_config_policy_dirs(
    primary: Option<std::path::PathBuf>,
    config_source: Option<&std::path::Path>,
) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = primary {
        dirs.push(dir);
    }
    if let Some(source) = config_source
        && let Some(parent) = source.parent()
    {
        let sibling = if parent.as_os_str().is_empty() {
            std::path::PathBuf::from("data")
        } else {
            parent.join("data")
        };
        if !dirs.iter().any(|d| d == &sibling) {
            dirs.push(sibling);
        }
    }
    dirs
}

fn merge_stricter_policy_settings(
    current: Option<palisade_agent::settings::PolicySettings>,
    candidate: palisade_agent::settings::PolicySettings,
) -> palisade_agent::settings::PolicySettings {
    let Some(mut cur) = current else {
        return candidate;
    };
    let cur_level = cur
        .layer
        .tamper
        .as_ref()
        .and_then(|t| t.config_read_level)
        .unwrap_or(0);
    let cand_level = candidate
        .layer
        .tamper
        .as_ref()
        .and_then(|t| t.config_read_level)
        .unwrap_or(0);
    if cand_level > cur_level {
        let tamper = cur.layer.tamper.get_or_insert_default();
        tamper.config_read_level = Some(cand_level);
    }
    cur
}

/// `--show-config`: prints the effective configuration, redacted.
fn show_config(args: &cli::Args) -> ExitCode {
    let loaded = match admin_config(args) {
        Ok(l) => l,
        Err(code) => return code,
    };
    // Always derive the caller's access tier from the actual process token
    // (never promote via `--config`) and overlay the active signed policy's
    // settings so policy-raised `tamper.config_read_level` holds.
    let tier = current_process_access_tier();
    let now =
        palisade_proto::events::Timestamp::from_unix_micros(palisade_agent::admin::now_micros())
            .unwrap_or(palisade_proto::events::Timestamp::MIN);
    let primary_dir = match show_config_primary_data_dir() {
        Ok(dir) => dir,
        Err(e) if tier != palisade_proto::local::AccessTier::System => {
            eprintln!("palisade-agent: cannot determine installed data directory: {e}");
            return ExitCode::FAILURE;
        }
        Err(_) => None,
    };
    let policy_dirs = show_config_policy_dirs(primary_dir, loaded.source.as_deref());
    let mut policy: Option<palisade_agent::settings::PolicySettings> = None;
    for dir in &policy_dirs {
        match palisade_agent::admin::open_configured_policy_cache(Some(dir), now, &loaded.config) {
            Ok(cache) => {
                if let Some(signed) = active_signed_policy_settings(&cache.current()) {
                    policy = Some(merge_stricter_policy_settings(policy, signed));
                }
            }
            Err(e) if tier != palisade_proto::local::AccessTier::System => {
                eprintln!("palisade-agent: cannot open active policy cache: {e}");
                return ExitCode::FAILURE;
            }
            Err(_) => {}
        }
    }
    match format_show_config(&loaded, policy.as_ref(), tier, args.json, |k| {
        std::env::var(k).ok()
    }) {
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

/// `--diag-connectivity`: probes every configured endpoint (#239).
fn diag_connectivity_cmd(args: &cli::Args) -> ExitCode {
    use palisade_proto::events::Timestamp;
    let config = match admin_config(args) {
        Ok(loaded) => loaded.config,
        Err(code) => return code,
    };
    let now =
        Timestamp::from_unix_micros(palisade_agent::admin::now_micros()).unwrap_or(Timestamp::MIN);
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("palisade-agent: cannot start async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let report = match runtime.block_on(palisade_agent::comms::diag::run_installed(&config, now)) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return ExitCode::from(3);
        }
    };
    if args.json {
        match serde_json::to_string_pretty(&report) {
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

/// `--selftest-e8`: runs the Essential Eight coverage self-test (`pal selftest e8`, #103, #230).
fn selftest_e8_cmd(args: &cli::Args) -> ExitCode {
    use palisade_agent::{
        admin, health,
        health::selftest_e8::{E8SelfTestRunner, ExecutionGuardState},
        platform::SystemClock,
    };
    use palisade_proto::events::Timestamp;

    let config = match admin_config(args) {
        Ok(loaded) => loaded.config,
        Err(code) => return code,
    };
    let now_micros = admin::now_micros();
    let now = Timestamp::from_unix_micros(now_micros).unwrap_or(Timestamp::MIN);
    let data_dir = health::data_dir(|k| std::env::var(k).ok());
    let cache = match admin::open_configured_policy_cache(data_dir.as_deref(), now, &config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("palisade-agent: cannot open configured policy cache: {e}");
            return ExitCode::from(3);
        }
    };

    // Load a persistent verifiable signing key from `--signing-key-file` (or stdin `-`)
    // or `<data_dir>/selftest_e8.key`. Never derive a predictable or discarded key.
    let key_source = args
        .signing_key_file
        .clone()
        .or_else(|| data_dir.as_ref().map(|d| d.join("selftest_e8.key")));
    let Some(key_path) = key_source else {
        eprintln!(
            "palisade-agent: E8 evidence signing requires a protected persistent key (>= 32 bytes); pass --signing-key-file <path|->"
        );
        return ExitCode::from(2);
    };
    let raw_key_bytes = if key_path.as_os_str() == "-" {
        match read_bounded_signing_key(std::io::stdin(), MAX_SELFTEST_SIGNING_KEY_BYTES) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("palisade-agent: cannot read --signing-key-file from stdin: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        match std::fs::File::open(&key_path)
            .and_then(|f| read_bounded_signing_key(f, MAX_SELFTEST_SIGNING_KEY_BYTES))
        {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!(
                    "palisade-agent: cannot read E8 evidence signing key `{}` ({e}); supply a protected persistent key via --signing-key-file <path|->",
                    key_path.display()
                );
                return ExitCode::from(2);
            }
        }
    };
    let signing_key = decode_selftest_signing_key(&raw_key_bytes);
    if signing_key.len() < 32 {
        eprintln!(
            "palisade-agent: E8 evidence signing key must be at least 32 bytes (or 64 hex chars)"
        );
        return ExitCode::from(2);
    }

    let host_id = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".to_owned());

    // Offline CLI execution can inspect the active policy's diagnostic window,
    // but cannot query the live Windows service's in-memory override session state.
    // Fail closed (`relaxation_state_unknown: true`) unless `--force-non-representative` is set.
    let active = cache.current();
    let maintenance_window_active =
        active.policy().policy().document().policy.mode != palisade_policy::model::Mode::Enforce;
    let runner = E8SelfTestRunner::default();
    let guard = ExecutionGuardState {
        override_session_active: false,
        maintenance_window_active,
        relaxation_state_unknown: true,
        force_non_representative: args.force_non_representative,
    };
    let report = match runner.run_policy_simulation(
        &cache,
        &SystemClock,
        host_id,
        guard,
        None,
        &signing_key,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return ExitCode::from(3);
        }
    };
    if args.json {
        match report.to_json_pretty() {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("palisade-agent: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "E8 self-test ({:?}): policy_version={} representative={} simulation_all_blocked={} overall_pass={} probes={}",
            report.payload.execution_mode,
            report.payload.policy_version,
            report.payload.representative,
            report.payload.simulation_all_blocked,
            report.payload.overall_pass,
            report.payload.results.len(),
        );
    }
    if report.payload.overall_pass || report.payload.simulation_all_blocked {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

const MAX_SELFTEST_SIGNING_KEY_BYTES: usize = 4096;

/// Reads up to `max_bytes + 1` bytes from `reader` and rejects oversized input
/// instead of silently truncating a signing key prefix.
fn read_bounded_signing_key(
    reader: impl std::io::Read,
    max_bytes: usize,
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read as _;
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    reader.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("signing key exceeds maximum length of {max_bytes} bytes"),
        ));
    }
    Ok(buf)
}

/// Decodes an E8 evidence HMAC key file: accepts trimmed even-length hex (>= 64 hex chars)
/// or raw bytes (>= 32 bytes).
fn decode_selftest_signing_key(raw: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len() >= 64
            && trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let mut decoded = Vec::with_capacity(trimmed.len() / 2);
            let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
            for pair in pairs {
                if let Ok(s) = std::str::from_utf8(pair)
                    && let Ok(byte) = u8::from_str_radix(s, 16)
                {
                    decoded.push(byte);
                }
            }
            return zeroize::Zeroizing::new(decoded);
        }
    }
    zeroize::Zeroizing::new(raw.to_vec())
}

/// `--support-bundle <path>`: writes an encrypted support bundle (#67).
fn support_bundle(args: &cli::Args) -> ExitCode {
    use palisade_agent::admin::{
        BundleInputs,
        bundle_collect::{
            EncryptedBundleOptions, LocalPlatformCollector, collect_encrypted_bundle,
        },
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
    let encryption = match local_bundle_encryption(args) {
        Ok(encryption) => encryption,
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return ExitCode::FAILURE;
        }
    };
    let options = EncryptedBundleOptions {
        include_policy: args.include_policy,
        redact_pii: !args.no_redact_pii,
        include_etl: args.etl,
        etl_duration_secs: args.duration_secs.unwrap_or(60),
        encryption,
        max_bytes: palisade_agent::admin::MAX_SUPPORT_BUNDLE_BYTES,
    };
    let collector = LocalPlatformCollector {
        data_dir,
        policy_cache: None,
    };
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
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn local_bundle_encryption(
    args: &cli::Args,
) -> Result<palisade_agent::admin::bundle_collect::BundleEncryption, String> {
    use palisade_agent::admin::bundle_collect::BundleEncryption;
    use palisade_proto::support_bundle::{BundleError, MIN_PASSPHRASE_LEN, SupportPublicKey};

    if let Some(path) = &args.encrypt_key {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        return SupportPublicKey::parse_text(&text)
            .map(BundleEncryption::PublicKey)
            .map_err(|e| e.to_string());
    }
    let pass = match &args.password_file {
        Some(path) => read_secret_from_file_or_stdin(path)?,
        None => palisade_agent::admin::bundle_collect::prompt_passphrase()
            .map_err(|e| format!("cannot prompt for support bundle passphrase: {e}"))?,
    };
    if pass.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(BundleError::PassphraseTooShort.to_string());
    }
    Ok(BundleEncryption::Passphrase(pass))
}

fn read_secret_from_file_or_stdin(
    path: &std::path::Path,
) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read as _;
    let mut raw = zeroize::Zeroizing::new(String::new());
    if path == std::path::Path::new("-") {
        std::io::stdin()
            .take(4097)
            .read_to_string(&mut raw)
            .map_err(|e| format!("cannot read passphrase from stdin: {e}"))?;
    } else {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        file.take(4097)
            .read_to_string(&mut raw)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    }
    if raw.len() > 4096 {
        return Err("passphrase input exceeds 4 KiB".to_owned());
    }
    let len = raw.trim_end_matches(['\r', '\n']).len();
    raw.truncate(len);
    Ok(raw)
}

/// `--stash-enroll-token=<token>`: the installer stores the token.
#[cfg(windows)]
fn stash(args: &cli::Args) -> ExitCode {
    palisade_agent::tamper::memory::harden_process_crash_dumps();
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

/// `--stash-proxy-auth=<user>:<pass>`: the installer stores proxy credentials.
#[cfg(windows)]
fn stash_proxy(args: &cli::Args) -> ExitCode {
    match &args.proxy_auth {
        Some(creds) => palisade_agent::bootstrap::run_stash_proxy(creds),
        None => ExitCode::from(2),
    }
}

/// `--stash-proxy-auth` off Windows.
#[cfg(not(windows))]
fn stash_proxy(_: &cli::Args) -> ExitCode {
    eprintln!("palisade-agent: --stash-proxy-auth is only available on Windows");
    ExitCode::FAILURE
}

/// `--import-config <path>`: the installer verifies and imports a signed `CONFIGFILE`.
#[cfg(windows)]
fn import_config(args: &cli::Args) -> ExitCode {
    match &args.bundle {
        Some(path) => palisade_agent::bootstrap::config_file::run_import_config(path),
        None => ExitCode::from(2),
    }
}

/// `--import-config` off Windows.
#[cfg(not(windows))]
fn import_config(_: &cli::Args) -> ExitCode {
    eprintln!("palisade-agent: --import-config is only available on Windows");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bounded_signing_key_accepts_exact_limit_and_rejects_oversized() {
        let exact = vec![0xABu8; MAX_SELFTEST_SIGNING_KEY_BYTES];
        let got = read_bounded_signing_key(&exact[..], MAX_SELFTEST_SIGNING_KEY_BYTES)
            .expect("exact limit must succeed");
        assert_eq!(got.len(), MAX_SELFTEST_SIGNING_KEY_BYTES);

        let oversized = vec![0xABu8; MAX_SELFTEST_SIGNING_KEY_BYTES + 1];
        let err = read_bounded_signing_key(&oversized[..], MAX_SELFTEST_SIGNING_KEY_BYTES)
            .expect_err("oversized key must be rejected instead of silently truncated");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn access_tier_from_token_distinguishes_system_admin_and_interactive() {
        use palisade_core::platform::GroupMembership;
        use palisade_proto::local::AccessTier;

        let admin_group = vec![GroupMembership {
            sid: "S-1-5-32-544".to_owned(),
            deny_only: false,
        }];
        let filtered_admin = vec![GroupMembership {
            sid: "S-1-5-32-544".to_owned(),
            deny_only: true,
        }];
        let user_groups = vec![GroupMembership {
            sid: "S-1-5-32-545".to_owned(),
            deny_only: false,
        }];

        assert_eq!(
            access_tier_from_token("S-1-5-18", true, &[]),
            AccessTier::System
        );
        assert_eq!(
            access_tier_from_token("S-1-5-21-1-2-3-500", true, &admin_group),
            AccessTier::Admin
        );
        assert_eq!(
            access_tier_from_token("S-1-5-21-1-2-3-500", false, &admin_group),
            AccessTier::Interactive
        );
        assert_eq!(
            access_tier_from_token("S-1-5-21-1-2-3-500", true, &filtered_admin),
            AccessTier::Interactive
        );
        assert_eq!(
            access_tier_from_token("S-1-5-21-1-2-3-1001", false, &user_groups),
            AccessTier::Interactive
        );
    }

    #[test]
    fn show_config_enforces_token_tier_and_policy_read_level() {
        use palisade_agent::config::{AgentConfig, LoadedConfig, TamperLayer};
        use palisade_agent::settings::PolicySettings;
        use palisade_proto::local::AccessTier;

        let mut cfg = AgentConfig::default();
        cfg.tamper.config_read_level = 0;
        let loaded = LoadedConfig {
            config: cfg,
            source: Some(std::path::PathBuf::from("explicit.toml")),
        };

        // Interactive callers are denied even at config_read_level = 0 and explicit `--config`.
        assert!(
            format_show_config(&loaded, None, AccessTier::Interactive, false, |_| None).is_err()
        );
        // Elevated Admin is allowed at level 0 with no restrictive policy.
        assert!(format_show_config(&loaded, None, AccessTier::Admin, false, |_| None).is_ok());

        // Policy raising config_read_level to 1 blocks Admin (text and JSON), allows System.
        let mut policy = PolicySettings::default();
        policy.layer.tamper = Some(TamperLayer {
            level: None,
            config_read_level: Some(1),
        });
        assert!(
            format_show_config(&loaded, Some(&policy), AccessTier::Admin, false, |_| None).is_err()
        );
        assert!(
            format_show_config(&loaded, Some(&policy), AccessTier::Admin, true, |_| None).is_err()
        );
        assert!(
            format_show_config(&loaded, Some(&policy), AccessTier::System, false, |_| None).is_ok()
        );

        // Unenrolled cache yields no signed policy settings.
        let cache = palisade_agent::policy_cache::PolicyCache::unenrolled(
            Default::default(),
            std::sync::Arc::new(palisade_agent::policy_cache::BoundedSink::default()),
        );
        assert!(active_signed_policy_settings(&cache.current()).is_none());
    }

    #[test]
    fn show_config_checks_sibling_data_dir_and_merges_stricter_policy() {
        use palisade_agent::config::TamperLayer;
        use palisade_agent::settings::PolicySettings;
        use std::path::{Path, PathBuf};

        let primary = PathBuf::from("/tmp/overridden/Palisade/data");
        let cfg_path = Path::new("/ProgramData/Palisade/agent.toml");
        let dirs = show_config_policy_dirs(Some(primary.clone()), Some(cfg_path));
        assert_eq!(
            dirs,
            vec![primary, PathBuf::from("/ProgramData/Palisade/data")]
        );

        // Identical primary and sibling directories are deduplicated.
        let same = PathBuf::from("/ProgramData/Palisade/data");
        assert_eq!(
            show_config_policy_dirs(Some(same.clone()), Some(cfg_path)),
            vec![same]
        );

        // Merging two signed policies keeps the stricter `config_read_level`.
        let with_level = |level: u8| {
            let mut p = PolicySettings::default();
            p.layer.tamper = Some(TamperLayer {
                level: None,
                config_read_level: Some(level),
            });
            p
        };
        let raised = merge_stricter_policy_settings(Some(with_level(0)), with_level(2));
        assert_eq!(
            raised
                .layer
                .tamper
                .as_ref()
                .and_then(|t| t.config_read_level),
            Some(2)
        );
        let kept = merge_stricter_policy_settings(Some(with_level(2)), with_level(1));
        assert_eq!(
            kept.layer.tamper.as_ref().and_then(|t| t.config_read_level),
            Some(2)
        );
        let from_none = merge_stricter_policy_settings(None, with_level(1));
        assert_eq!(
            from_none
                .layer
                .tamper
                .as_ref()
                .and_then(|t| t.config_read_level),
            Some(1)
        );
    }
}
