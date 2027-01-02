//! The `palisade-server` command line.
//!
//! Exit codes: `0` success (including a completed shutdown), `1` runtime
//! failure, `2` invalid configuration or command line.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tracing::level_filters::LevelFilter;

use crate::config::{self, Config, DatabaseSettings, ENV_CONFIG, ListenerKind, Loaded};
use crate::db::{self, DbError, SchemaVerdict};
use crate::health::ClockHealth;
use crate::server::{self, Server, ShutdownOutcome};
use crate::{clock, net, telemetry};

/// Exit code for an invalid configuration or command line.
const EXIT_CONFIG: u8 = 2;
/// Exit code of `migrate status` when migrations are pending.
const EXIT_PENDING: u8 = 3;
/// How often `serve` re-checks the database.
const DB_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Palisade central management server.
#[derive(Debug, Parser)]
#[command(name = "palisade-server", version, about)]
pub struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, short = 'c', global = true, env = ENV_CONFIG, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the server until SIGTERM or Ctrl-C.
    Serve,
    /// Validate the configuration, the TLS files and the certificate names,
    /// then print the effective configuration (secrets redacted).
    CheckConfig,
    /// Build an offline application report from a folder in a signed pal scan.
    CaptureFolder(crate::apps::folder::FolderArgs),
    /// Attribute files in signed packaging scans to an observed installer instance.
    CaptureInstall(crate::apps::install::InstallArgs),
    /// Print the version.
    Version,
    /// Transfer signed baseline JSON using the configured runtime database login.
    Baseline {
        /// Tenant whose baseline store to access.
        #[arg(long)]
        tenant: palisade_proto::events::Uuid7,
        #[command(subcommand)]
        action: crate::baseline::transfer::Action,
    },
    /// Compile or validate an offline catalogue source with the server's importer.
    Catalogue {
        #[command(subcommand)]
        action: CatalogueAction,
    },
    /// Show the most prevalent files in completed inventories using the configured runtime database login.
    InventoryTop {
        /// Tenant whose inventory to query.
        #[arg(long)]
        tenant: palisade_proto::events::Uuid7,
        /// Limit results to enrolled devices in this group.
        #[arg(long)]
        group: Option<palisade_proto::events::Uuid7>,
        /// Number of rows, between 1 and 100.
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: u16,
    },
    /// Manage the database schema. Uses the `[database.migration]` login
    /// (the schema owner) for `up`, and either login for the others.
    Migrate {
        #[command(subcommand)]
        action: MigrateAction,
    },
    /// Create a break-glass local Super Admin user in the configured database (#130).
    CreateAdmin {
        /// Tenant ID (UUIDv7) that owns the admin account. Defaults to the root
        /// tenant, which a new installation gets with its first administrator.
        #[arg(long)]
        tenant: Option<palisade_proto::events::Uuid7>,
        /// Username (case-insensitive, unique per tenant).
        #[arg(long)]
        username: String,
        /// Email address.
        #[arg(long)]
        email: String,
        /// Display name (defaults to username).
        #[arg(long)]
        display_name: Option<String>,
        /// Path to a restricted file containing the >=14-character password.
        #[arg(long, value_name = "PATH")]
        password_file: PathBuf,
        /// Do nothing if the installation already has an administrator, so a
        /// setup script can run again.
        #[arg(long)]
        if_new: bool,
    },
    /// Create the configured database and its two logins, with the passwords
    /// in their files. Connects once as a database administrator. Running it
    /// again sets the passwords again and changes nothing else.
    CreateDatabase {
        /// Login of the database administrator.
        #[arg(long, value_name = "NAME")]
        admin_user: String,
        /// Restricted file with the administrator's password.
        #[arg(long, value_name = "PATH")]
        admin_password_file: PathBuf,
    },
    /// Verify tamper-evident admin audit hash chains (#132, #229).
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Set up a new installation: make the certificates, keys, secrets and
    /// `server.toml` in a directory. Files that exist are kept.
    Init(crate::init::InitArgs),
    /// Development only: generate a throwaway CA and TLS files in DIR, then
    /// serve enrolment (admin listener), check-in and event upload (agent
    /// listener) on loopback with an in-memory store. Prints the
    /// registration code and the CA pin for the agent, and appends uploaded
    /// events to DIR/events.jsonl. Enrolments are ephemeral (#223, #334).
    DevServer(DevServerArgs),
    /// Development only: print a single-use break-glass unlock token (#222)
    /// for DEVICE, valid for an hour, signed with the unlock key a
    /// `dev-server` wrote to DIR. Its trust set lists that key.
    DevUnlock {
        /// The `dev-server` directory.
        dir: PathBuf,
        /// The enrolled device's ID.
        #[arg(long)]
        device: String,
        /// What the token allows: `stop`, `uninstall`, ... (comma-separated).
        #[arg(long, value_delimiter = ',', required = true)]
        op: Vec<String>,
        /// Also render a deterministic Unicode QR code for offline scanning.
        #[arg(long)]
        qr: bool,
    },
}

#[derive(Debug, clap::Args)]
struct DevServerArgs {
    /// Where to write the TLS files and the server configuration.
    dir: PathBuf,
    /// The admin listener port (enrolment).
    #[arg(long, default_value_t = 8443)]
    admin_port: u16,
    /// The agent listener port (check-in).
    #[arg(long, default_value_t = 8444)]
    agent_port: u16,
    /// Optional policy document (JSON) or canonical CBOR bundle to sign
    /// and publish for the development group at startup (#451).
    #[arg(long, value_name = "PATH")]
    policy: Option<PathBuf>,
    #[command(flatten)]
    databases: DevDatabases,
    #[command(flatten)]
    catalogue: DevCatalogue,
    /// Operator-owned TOML file pinning the dev update root and staged releases.
    #[arg(long, value_name = "PATH")]
    update_source: Option<PathBuf>,
    /// Maximum upload size in bytes accepted by discovery and offline-scan import routes (default 2 GiB).
    #[arg(long, value_name = "BYTES")]
    discovery_max_bytes: Option<usize>,
    #[command(flatten)]
    lab: DevLab,
}

/// Where a lab (#240) reaches the development server. The defaults keep it
/// on loopback, named `localhost`.
#[derive(Debug, clap::Args)]
struct DevLab {
    /// Address both listeners bind, for a fleet lab whose guests or remote
    /// console reach the server over a LAN or overlay network (#240).
    #[arg(long, default_value = "127.0.0.1", value_name = "ADDR")]
    bind: std::net::IpAddr,
    /// DNS name in the server certificate and the agent and enrolment URLs
    /// (repeatable; the first is used in URLs). `localhost` is always
    /// included.
    #[arg(long = "server-name", value_name = "NAME")]
    server_names: Vec<String>,
    /// Enrolments allowed per source address per minute (default 10). A fleet lab
    /// behind one NAT address, or many fake agents on one host, raises it (#240).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=100_000))]
    enrol_rate: Option<u32>,
    /// The check-in interval sent to agents, in seconds (default 60). At
    /// least 10, the protocol minimum agents clamp to.
    #[arg(long, value_name = "SECS", value_parser = clap::value_parser!(u32).range(10..=86_400))]
    checkin_interval: Option<u32>,
}

#[derive(Debug, clap::Args)]
struct DevDatabases {
    /// Persist inbox items, ticket requests and audit history in this migrated development database.
    #[arg(long, value_name = "PATH")]
    inbox_db_config: Option<PathBuf>,
    /// Read inventory rankings from this already migrated development database.
    #[arg(long, value_name = "PATH")]
    inventory_db_config: Option<PathBuf>,
    /// Persist authenticated device health in this migrated development database.
    #[arg(long, value_name = "PATH")]
    health_db_config: Option<PathBuf>,
    /// Persist captures and enable authenticated group baseline assignments and drift using this migrated development database.
    #[arg(long, value_name = "PATH")]
    baseline_db_config: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct DevCatalogue {
    /// Persist the catalogue in this server configuration's migrated development database.
    #[arg(long = "catalogue-db-config", value_name = "PATH")]
    db_config: Option<PathBuf>,
    /// Trusted P-384 content-signing public key (DER SubjectPublicKeyInfo), repeatable for rotation.
    #[arg(long = "catalogue-public-key", value_name = "PATH")]
    public_key: Vec<PathBuf>,
    /// HTTPS location of the signed catalogue and advisory feed.
    #[arg(long = "catalogue-url", default_value = crate::catalogue::channel::DEFAULT_URL)]
    url: String,
    /// Use signed offline imports only.
    #[arg(long = "catalogue-offline")]
    offline: bool,
}

#[derive(Debug, Subcommand)]
enum CatalogueAction {
    /// Sign a validated catalogue with a P-384 PKCS#8 DER content key.
    Sign {
        /// Catalogue file or source directory.
        source: PathBuf,
        /// Private key file readable only by the signing account, or - for a vault pipe.
        key: PathBuf,
    },
    /// Check observed coverage and a deterministic 200-match sample against independent labels.
    Pilot {
        /// Accepted catalogue source or compiled release.
        source: PathBuf,
        /// JSON array of distinct device/application observations.
        inventory: PathBuf,
        /// Separate JSON array of independently sourced labels.
        labels: PathBuf,
    },
    /// Write the JSON Schema for a compiled catalogue to standard output.
    Schema,
    /// Validate one catalogue file or a catalogue source directory.
    Validate {
        /// Catalogue YAML/JSON file or source directory.
        source: PathBuf,
    },
    /// Print the deterministic release JSON for an offline catalogue.
    Build {
        /// Catalogue YAML/JSON file or source directory.
        source: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, Subcommand)]
enum MigrateAction {
    /// Apply every pending migration, then verify the schema.
    Up,
    /// Print the applied and embedded migrations as JSON. Exits 0 when the
    /// schema is current, 3 when migrations are pending, 1 otherwise.
    Status,
    /// Check that the applied migrations match this binary byte for byte,
    /// and that every tenant table has row-level security forced. Exits 0
    /// when everything matches, 1 otherwise.
    Verify,
}

#[derive(Debug, Subcommand)]
enum AuditAction {
    /// Recompute and verify the tenant's admin_audit SHA-256 hash chain.
    Verify {
        /// Tenant ID (UUIDv7) whose audit chain to verify.
        #[arg(long)]
        tenant: palisade_proto::events::Uuid7,
    },
}

/// Parses the command line and runs the chosen command.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::CaptureFolder(args) => match args.run(std::io::stdout().lock()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("capture-folder: {e}");
                ExitCode::FAILURE
            }
        },
        Command::CaptureInstall(args) => match args.run(std::io::stdout().lock()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("capture-install: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Version => {
            println!("palisade-server {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Catalogue {
            action:
                CatalogueAction::Pilot {
                    source,
                    inventory,
                    labels,
                },
        } => match crate::catalogue::pilot::run(&source, &inventory, &labels) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Catalogue {
            action: CatalogueAction::Sign { source, key },
        } => match crate::catalogue::signed::sign_file(&source, &key) {
            Ok(release) => {
                println!("{release}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Catalogue {
            action: CatalogueAction::Schema,
        } => {
            println!(
                "{:#}",
                schemars::schema_for!(crate::catalogue::Catalogue).as_value()
            );
            ExitCode::SUCCESS
        }
        Command::Catalogue {
            action: CatalogueAction::Build { source },
        } => catalogue_source(&source, true),
        Command::Catalogue {
            action: CatalogueAction::Validate { source },
        } => catalogue_source(&source, false),
        Command::CheckConfig => check_config(cli.config.as_deref()),
        Command::Init(args) => init(&args),
        Command::Serve => serve(cli.config.as_deref()),
        Command::Migrate { action } => database_command(cli.config.as_deref(), async |settings| {
            migrate_async(settings, action).await
        }),
        Command::CreateAdmin {
            tenant,
            username,
            email,
            display_name,
            password_file,
            if_new,
        } => database_command(cli.config.as_deref(), async |settings| {
            use palisade_proto::pki::Clock as _;
            let raw = crate::secret::read_secret_file(&password_file, 4096).map_err(DbError)?;
            let password = std::str::from_utf8(raw.expose())
                .map_err(|_| DbError("password file is not valid UTF-8".to_owned()))?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            let mut settings = settings.clone();
            settings.auto_migrate = false;
            let db = db::start(&settings).await?;
            let now_secs = palisade_proto::pki::SystemClock.now().unix_micros() / 1_000_000;
            let display = display_name.as_deref().unwrap_or(&username);
            let res = async {
                let root = crate::mgmt::pg_root_tenant(&db).await?;
                if if_new && root.is_some() {
                    return Ok(None);
                }
                let tenant = match tenant {
                    Some(t) => t,
                    None => root.unwrap_or_else(|| {
                        crate::mgmt::api::new_uuid7(
                            u64::try_from(now_secs).unwrap_or(0).saturating_mul(1000),
                        )
                    }),
                };
                crate::mgmt::pg_create_break_glass_admin(
                    &db, tenant, &username, &email, display, &password, now_secs,
                )
                .await
                .map(|(user, audit)| Some((tenant, user, audit)))
            }
            .await;
            db.close().await;
            let Some((tenant, user_id, audit)) = res? else {
                eprintln!("this installation already has an administrator; nothing was changed");
                return Ok(ExitCode::SUCCESS);
            };
            print_json(&serde_json::json!({
                "user_id": user_id.to_string(),
                "tenant_id": tenant.to_string(),
                "username": username,
                "audit_seq": audit.seq,
                "audit_hash": audit.entry_hash,
            }));
            Ok(ExitCode::SUCCESS)
        }),
        Command::CreateDatabase {
            admin_user,
            admin_password_file,
        } => database_command(cli.config.as_deref(), async |settings| {
            let admin = crate::config::DbLogin {
                user: admin_user,
                password_file: admin_password_file,
            };
            db::create_database(settings, &admin).await?;
            eprintln!(
                "database {} and its logins are ready; next: palisade-server migrate up",
                settings.name
            );
            Ok(ExitCode::SUCCESS)
        }),
        Command::Audit {
            action: AuditAction::Verify { tenant },
        } => database_command(cli.config.as_deref(), async |settings| {
            let mut settings = settings.clone();
            settings.auto_migrate = false;
            let db = db::start(&settings).await?;
            let verdict = crate::mgmt::audit::pg_verify_tenant_chain(&db, tenant).await;
            db.close().await;
            let verdict = verdict?;
            if let Ok(val) = serde_json::to_value(&verdict) {
                print_json(&val);
            }
            if verdict.valid {
                eprintln!(
                    "audit chain OK: {} record(s) verified (latest seq {})",
                    verdict.checked_count, verdict.latest_seq
                );
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "audit chain BROKEN at seq {:?}: {}",
                    verdict.first_broken_seq,
                    verdict.error.as_deref().unwrap_or("verification failed")
                );
                Ok(ExitCode::FAILURE)
            }
        }),
        Command::Baseline { tenant, action } => {
            database_command(cli.config.as_deref(), async |settings| {
                let mut settings = settings.clone();
                settings.auto_migrate = false;
                let db = db::start(&settings).await?;
                let store = crate::baseline::store::PgBaselines::new(db.clone());
                let result = action
                    .run(&store, palisade_proto::events::TenantId(tenant))
                    .await;
                db.close().await;
                println!("{}", result?);
                Ok(ExitCode::SUCCESS)
            })
        }
        Command::InventoryTop {
            tenant,
            group,
            limit,
        } => database_command(cli.config.as_deref(), async |settings| {
            let mut settings = settings.clone();
            settings.auto_migrate = false;
            let db = db::start(&settings).await?;
            let rows = crate::analytics::inventory::top_inventory_files(
                &db,
                palisade_proto::events::TenantId(tenant),
                group,
                limit,
            )
            .await;
            db.close().await;
            print_json(
                &serde_json::json!({"tenant":tenant, "group":group,"inventory_files": rows?}),
            );
            Ok(ExitCode::SUCCESS)
        }),
        Command::DevServer(args) => dev_server(&args),
        Command::DevUnlock {
            dir,
            device,
            op,
            qr,
        } => dev_unlock(&dir, &device, &op, qr),
    }
}

fn catalogue_source(source: &Path, build: bool) -> ExitCode {
    let result = crate::catalogue::source::load(source).and_then(|catalogue| {
        if build {
            let json = serde_json::to_string_pretty(&catalogue).map_err(|e| e.to_string())?;
            println!("{json}");
        }
        Ok(())
    });
    if let Err(e) = result {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn dev_unlock(dir: &Path, device: &str, ops: &[String], qr: bool) -> ExitCode {
    use palisade_proto::events::{HostId, Uuid7};
    use palisade_proto::pki::Clock as _;
    use palisade_proto::pki::qr::QrCode;
    use palisade_proto::pki::unlock::{Operation, Operations};
    let Ok(device) = device.parse::<Uuid7>() else {
        eprintln!("error: --device must be a device ID (a UUIDv7)");
        return ExitCode::from(EXIT_CONFIG);
    };
    let mut parsed = Vec::new();
    for name in ops {
        match Operation::from_label(name.trim()) {
            Some(op) => parsed.push(op),
            None => {
                eprintln!("error: no operation `{name}`");
                return ExitCode::from(EXIT_CONFIG);
            }
        }
    }
    let Some(ops) = Operations::new(&parsed) else {
        eprintln!("error: give at least one --op");
        return ExitCode::from(EXIT_CONFIG);
    };
    let now = palisade_proto::pki::SystemClock.now();
    match crate::enrol::dev::issue_unlock(dir, HostId(device), ops, now) {
        Ok(token) => {
            println!("{token}");
            if qr {
                match QrCode::encode_text(&token) {
                    Ok(code) => {
                        println!();
                        print!("{}", code.render_unicode(false));
                    }
                    Err(e) => {
                        eprintln!("error: cannot render QR code: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn load(path: Option<&Path>) -> Result<Loaded, Vec<String>> {
    let Some(path) = path else {
        return Err(vec![format!(
            "no configuration file given; pass --config <PATH> or set {ENV_CONFIG}"
        )]);
    };
    let env = config::palisade_env().map_err(|e| e.0)?;
    config::load(path, &env).map_err(|e| e.0)
}

fn host_addrs_or_empty() -> Vec<net::HostAddr> {
    net::host_addrs().unwrap_or_default()
}

fn check_config(path: Option<&Path>) -> ExitCode {
    let loaded = match load(path) {
        Ok(l) => l,
        Err(errors) => return report_plain(&errors),
    };
    let prepared = match prepare_all(&loaded.config, &host_addrs_or_empty()) {
        Ok(p) => p,
        Err(errors) => return report_plain(&errors),
    };
    for w in loaded.warnings.iter().chain(&prepared.warnings) {
        eprintln!("warning: {w}");
    }
    match serde_json::to_string_pretty(&loaded.config.effective_json()) {
        Ok(text) => {
            println!("{text}");
            eprintln!("configuration OK");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: cannot render the configuration: {e}");
            ExitCode::FAILURE
        }
    }
}

/// [`server::prepare`] plus the database checks that need no connection
/// ([`db::preflight`]), management key checks, and enrolment ceremony file
/// checks, with every problem reported at once. `check-config` and `serve`
/// both run it before binding.
fn prepare_all(config: &Config, host: &[net::HostAddr]) -> Result<server::Prepared, Vec<String>> {
    use palisade_proto::pki::Clock as _;
    let prepared = server::prepare(config, host);
    let mut extra_errors = config
        .database
        .as_ref()
        .map(db::preflight)
        .unwrap_or_default();
    extra_errors.extend(crate::mgmt::persist::preflight(
        &config.management,
        config.database.is_some(),
    ));
    if let Some(enrol) = &config.enrol {
        extra_errors.extend(crate::enrol::production::preflight_with_database(
            enrol,
            config.database.is_some(),
            palisade_proto::pki::SystemClock.now(),
        ));
    }
    if let Some(syslog) = &config.syslog
        && syslog.tls.is_some()
        && let Err(e) = crate::ingest::syslog::build_syslog_tls_acceptor(
            &crate::ingest::syslog::SyslogTlsConfig {
                tls: config.tls.clone(),
                client_ca_file: syslog.tls_client_ca_file.clone(),
            },
        )
    {
        extra_errors.push(format!("syslog.tls: {e}"));
    }
    match (prepared, extra_errors.is_empty()) {
        (Ok(p), true) => Ok(p),
        (Ok(_), false) => Err(extra_errors),
        (Err(mut e), _) => {
            e.extend(extra_errors);
            Err(e)
        }
    }
}

fn report_plain(errors: &[String]) -> ExitCode {
    for e in errors {
        eprintln!("error: {e}");
    }
    eprintln!("configuration invalid ({} problem(s))", errors.len());
    ExitCode::from(EXIT_CONFIG)
}

fn init(args: &crate::init::InitArgs) -> ExitCode {
    use palisade_proto::pki::Clock as _;
    let made = match crate::init::run(args, palisade_proto::pki::SystemClock.now()) {
        Ok(made) => made,
        Err(e) => return report_plain(&[e]),
    };
    let dir = args.out_dir.display();
    for name in &made.written {
        println!("wrote {dir}/{name}");
    }
    for name in &made.kept {
        println!("kept  {dir}/{name}");
    }
    println!("\nCA pin for agents (CA_PIN): {}", made.ca_pin);
    println!(
        "Move {dir}/tls/root-ca.key to offline storage: the server never needs it.\n\
         Back up {dir}/secrets/management-kek.key: the server does not start without it."
    );
    ExitCode::SUCCESS
}

fn serve(path: Option<&Path>) -> ExitCode {
    let loaded = load(path);
    let level = loaded
        .as_ref()
        .map_or(LevelFilter::INFO, |l| l.config.log_level);
    if let Err(e) = telemetry::init_json(level) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    let Loaded { config, warnings } = match loaded {
        Ok(l) => l,
        Err(errors) => return report_logged(&errors),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("palisade-server")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(serve_async(config, warnings))
}

fn dev_server(args: &DevServerArgs) -> ExitCode {
    let DevServerArgs {
        dir,
        admin_port,
        agent_port,
        policy,
        databases,
        catalogue,
        update_source,
        discovery_max_bytes,
        lab,
    } = args;
    use crate::enrol::{EnrolSettings, dev::DevServer};
    use palisade_proto::events::DnsName;
    if let Err(e) = telemetry::init_json(LevelFilter::INFO) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    // The file paths go into server.toml, whose relative paths resolve
    // against server.toml's own folder: a relative `dir` would be applied
    // twice, and the server would not find its certificate.
    let dir = match std::path::absolute(dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {}: {e}", dir.display());
            return ExitCode::FAILURE;
        }
    };
    let dir = dir.as_path();
    let mut names: Vec<DnsName> = Vec::new();
    for raw in lab
        .server_names
        .iter()
        .map(String::as_str)
        .chain(["localhost"])
    {
        let Ok(name) = raw.parse::<DnsName>() else {
            eprintln!("error: --server-name {raw:?} is not a DNS name");
            return ExitCode::from(EXIT_CONFIG);
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let host = names
        .first()
        .map_or_else(|| "localhost".to_owned(), ToString::to_string);
    let bind = lab.bind;
    let mut dev = match DevServer::create_with_update_source(
        dir,
        &names,
        {
            let defaults = EnrolSettings::default();
            EnrolSettings {
                checkin_url: Some(format!("https://{host}:{agent_port}")),
                enrol_per_source_per_minute: lab
                    .enrol_rate
                    .unwrap_or(defaults.enrol_per_source_per_minute),
                checkin_interval_s: lab.checkin_interval.unwrap_or(defaults.checkin_interval_s),
                ..defaults
            }
        },
        std::sync::Arc::new(palisade_proto::pki::SystemClock),
        update_source.as_deref(),
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(max_bytes) = *discovery_max_bytes {
        if max_bytes == 0 {
            eprintln!("error: --discovery-max-bytes must be at least 1");
            return ExitCode::from(EXIT_CONFIG);
        }
        dev.discovery_limits.max_bytes = max_bytes;
    }
    if let Some(policy_path) = policy {
        let bytes = match std::fs::read(policy_path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: cannot read {}: {e}", policy_path.display());
                return ExitCode::from(EXIT_CONFIG);
            }
        };
        if let Err(e) = dev.publish_input(&bytes) {
            eprintln!("error: cannot publish {}: {e}", policy_path.display());
            return ExitCode::from(EXIT_CONFIG);
        }
    }
    let toml = format!(
        "# Written by `palisade-server dev-server`. Development only.\n\
         [tls]\ncert_file = {:?}\nkey_file = {:?}\n\
         [listen.admin]\nbind = \"{bind}\"\nport = {admin_port}\npublic_url = \"https://{host}:{admin_port}\"\n\
         [listen.agent]\nbind = \"{bind}\"\nport = {agent_port}\npublic_url = \"https://{host}:{agent_port}\"\nclient_ca_file = {:?}\n",
        dev.cert_file.display().to_string(),
        dev.key_file.display().to_string(),
        dev.agent_ca_file.display().to_string(),
    );
    let path = dir.join("server.toml");
    if let Err(e) = std::fs::write(&path, toml) {
        eprintln!("error: cannot write {}: {e}", path.display());
        return ExitCode::FAILURE;
    }
    let config = match config::load(&path, &[]) {
        Ok(l) => l.config,
        Err(e) => return report_plain(&e.0),
    };
    // The code is printed once, to the terminal that started the server,
    // never logged.
    println!("palisade dev server (development only)");
    println!("  enrol at:  https://{host}:{admin_port}");
    println!("  code:      {}", dev.code.expose());
    println!("  CA pin:    {}", dev.ca_pin);
    println!("  events:    {}", dev.events_file.display());
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("palisade-server")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    for path in &catalogue.public_key {
        match std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| {
                palisade_proto::pki::PublicKey::from_spki_der(&b).map_err(|e| e.to_string())
            }) {
            Ok(key) if key.key_type() == palisade_proto::pki::KeyType::P384 => {
                dev.catalogue_keys.push(key)
            }
            _ => {
                eprintln!(
                    "error: {} is not a P-384 catalogue public key",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }
    runtime.block_on(async move {
        if let Some(path) = databases.health_db_config.as_deref() {
            match dev_database(path).await {
                Ok(database) => {
                    if !dev
                        .service
                        .set_health_store(crate::enrol::health::Store::postgres(database))
                    {
                        eprintln!("error: the device health store was already initialized");
                        return ExitCode::FAILURE;
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        if let Some(path) = databases.inbox_db_config.as_deref() {
            match dev_database(path).await {
                Ok(db) => dev.inbox = std::sync::Arc::new(crate::inbox::store::PgInbox::new(db)),
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        let assignment_routes = match databases.baseline_db_config.as_deref() {
            Some(path) => match dev_database(path).await {
                Ok(db) => dev.persistent_baseline_routes(db),
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            },
            None => axum::Router::new(),
        };
        let inventory_routes = match databases.inventory_db_config.as_deref() {
            Some(path) => match dev_database(path).await {
                Ok(db) => crate::analytics::inventory::admin_routes(
                    db,
                    dev.unlock_tokens.clone(),
                    dev.clock.clone(),
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            },
            None => axum::Router::new(),
        };
        if let Some(path) = catalogue.db_config.as_deref() {
            match dev_database(path).await {
                Ok(database) => {
                    dev.catalogues =
                        std::sync::Arc::new(crate::catalogue::store::Store::postgres(database))
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        let prepared = match server::prepare(&config, &[]) {
            Ok(p) => p,
            Err(errors) => return report_logged(&errors),
        };
        let mut signals = match Signals::new() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for shutdown signals");
                return ExitCode::FAILURE;
            }
        };
        let channel = if !catalogue.offline && !dev.catalogue_keys.is_empty() {
            let Ok(id) = crate::enrol::dev::DEV_TENANT.parse() else {
                return ExitCode::FAILURE;
            };
            Some(tokio::spawn(crate::catalogue::channel::run(
                dev.catalogues.clone(),
                palisade_proto::events::TenantId(id),
                dev.catalogue_keys.clone(),
                catalogue.url.clone(),
            )))
        } else {
            None
        };
        let admin = axum::Router::new()
            .merge(dev.service.admin_routes())
            .merge(dev.service.operator_routes(dev.unlock_tokens.clone()))
            .merge(crate::enrol::health::admin_routes(
                dev.service.clone(),
                dev.unlock_tokens.clone(),
            ))
            .merge(dev.dev_routes())
            .merge(dev.fleet_routes())
            .merge(dev.readiness_routes())
            .merge(dev.discovery_routes())
            .merge(dev.catalogue_routes())
            .merge(dev.inbox_routes())
            .merge(dev.apps_routes())
            .merge(dev.recommendation_routes())
            .merge(dev.baseline_routes())
            .merge(assignment_routes)
            .merge(dev.analytics_routes())
            .merge(inventory_routes)
            .merge(dev.update_routes())
            .merge(dev.unlock_routes())
            .merge(dev.learning_routes())
            .merge(crate::console::full_admin_router({
                let mgmt = crate::mgmt::MgmtState::new(
                    crate::mgmt::auth::Argon2Params::default(),
                    dev.unlock_tokens.clone(),
                    None,
                    None,
                    dev.clock.clone(),
                );
                // osquery evidence joins the development discovery imports (#370).
                mgmt.osquery.attach_import_store(dev.imports.clone());
                mgmt
            }))
            // The unauthenticated `/dev/v1/*` routes answer loopback
            // callers only, even when `--bind` puts the listener on a lab
            // network (#240).
            .layer(axum::middleware::from_fn(dev_routes_loopback_only));
        let running = Server::new(config, prepared)
            .with_routes(ListenerKind::Admin, admin)
            .with_routes(ListenerKind::Agent, dev.service.agent_routes())
            .start();
        signals.next().await;
        if let Some(task) = channel {
            task.abort();
        }
        running.shutdown().await;
        ExitCode::SUCCESS
    })
}

/// Refuses `/dev/` paths from anything but a loopback peer (#240).
async fn dev_routes_loopback_only(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    if dev_path_refused(
        request.uri().path(),
        request
            .extensions()
            .get::<crate::http::Peer>()
            .map(|p| p.0.ip()),
    ) {
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

/// Whether a request for `path` from `peer` must be refused: a `/dev/`
/// path from a peer that is not loopback, or unknown.
fn dev_path_refused(path: &str, peer: Option<std::net::IpAddr>) -> bool {
    path.starts_with("/dev/") && !peer.is_some_and(|ip| ip.is_loopback())
}

async fn dev_database(path: &Path) -> Result<db::Database, DbError> {
    let loaded = load(Some(path)).map_err(|errors| DbError(errors.join(", ")))?;
    let mut settings = loaded
        .config
        .database
        .ok_or_else(|| DbError("no [database] in the development database configuration".into()))?;
    // This option only opens an already provisioned development database.
    settings.auto_migrate = false;
    let errors = db::preflight(&settings);
    if !errors.is_empty() {
        return Err(DbError(errors.join(", ")));
    }
    let database = db::start(&settings).await?;
    let id = crate::enrol::dev::DEV_TENANT
        .parse::<sqlx::types::Uuid>()
        .map_err(|_| DbError("invalid development tenant id".into()))?;
    let mut tx = database.tenant_tx(&db::TenantScope::one(id)).await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM palisade.tenant WHERE id=$1)")
            .bind(id)
            .fetch_one(tx.conn())
            .await?;
    tx.commit().await?;
    if !exists {
        return Err(DbError(format!(
            "provision development tenant {id} before opening its database"
        )));
    }
    Ok(database)
}

fn report_logged(errors: &[String]) -> ExitCode {
    for e in errors {
        tracing::error!("{e}");
    }
    tracing::error!(
        problems = errors.len(),
        "configuration invalid; not starting"
    );
    ExitCode::from(EXIT_CONFIG)
}

async fn serve_async(config: Config, load_warnings: Vec<String>) -> ExitCode {
    let host = tokio::task::spawn_blocking(host_addrs_or_empty)
        .await
        .unwrap_or_default();
    let prepared = match prepare_all(&config, &host) {
        Ok(p) => p,
        Err(errors) => return report_logged(&errors),
    };
    for w in load_warnings.iter().chain(&prepared.warnings) {
        tracing::warn!("{w}");
    }
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        listeners = config.listeners.len(),
        "starting palisade-server"
    );
    // Signal handlers are registered before any socket is bound, so a
    // signal that arrives as soon as the server is listening is never lost
    // or handled by the default action. The same streams serve the first
    // and the second signal.
    let mut signals = match Signals::new() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot listen for shutdown signals; not starting");
            return ExitCode::FAILURE;
        }
    };
    let database = match &config.database {
        None => {
            tracing::warn!("no [database] section; running without a database");
            None
        }
        Some(settings) => match db::start(settings).await {
            Ok(d) => Some(d),
            Err(e) => {
                tracing::error!(error = %e, "database start-up failed; not starting");
                return ExitCode::FAILURE;
            }
        },
    };
    let clock_settings = config.clock.clone();
    let syslog_settings = config.syslog.clone();
    let syslog_output_settings = config.syslog_output.clone();
    let tls_settings = config.tls.clone();
    let server_url = config
        .listeners
        .iter()
        .find(|l| l.kind == ListenerKind::Admin)
        .and_then(|l| l.public_url.as_ref())
        .map(|u| u.url.trim_end_matches('/').to_owned())
        .unwrap_or_default();
    let enrol_stack = match &config.enrol {
        Some(enrol_cfg) => match crate::enrol::production::ProductionEnrol::load(
            enrol_cfg,
            std::sync::Arc::new(palisade_proto::pki::SystemClock),
            database.as_ref(),
        ) {
            Ok(stack) => {
                tracing::info!("production enrolment, check-in and operator routes mounted");
                Some(stack.with_discovery_limits(config.discovery.limits()))
            }
            Err(e) => {
                tracing::error!(error = %e, "enrolment service start-up failed; not starting");
                if let Some(db) = &database {
                    db.close().await;
                }
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let evidence_settings = config.evidence.clone();
    let management_settings = config.management.clone();
    let mut server = Server::new(config, prepared);
    if let Some(db) = database.clone() {
        server = server.with_database_pool(db);
    }
    let mgmt_tokens: std::sync::Arc<dyn crate::token::TokenStore> = enrol_stack
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.tokens) as std::sync::Arc<dyn crate::token::TokenStore>)
        .unwrap_or_else(|| std::sync::Arc::new(crate::token::MemoryTokenStore::default()));
    let mut mgmt_state = crate::mgmt::MgmtState::production(mgmt_tokens, database.clone(), None);
    if let Some(db) = &database {
        // osquery evidence joins the tenant's discovery imports (#73, #370).
        mgmt_state.osquery.attach_import_store(std::sync::Arc::new(
            crate::discovery::store::PgImports::new(db.clone()),
        ));
    }
    mgmt_state.evidence = std::sync::Arc::new(
        crate::compliance::evidence::EvidenceStore::with_retention_days(
            evidence_settings.retention_days,
        ),
    );
    if let Some(path) = &evidence_settings.signing_key_file {
        match crate::compliance::evidence::load_signer(path) {
            Ok(signer) => {
                tracing::info!(kid = %signer.kid, "evidence pack signing key loaded");
                mgmt_state.evidence.set_signer(signer);
            }
            Err(e) => {
                tracing::error!(error = %e, "evidence pack signing key failed to load; not starting");
                if let Some(db) = &database {
                    db.close().await;
                }
                return ExitCode::FAILURE;
            }
        }
    }
    if database.is_some() {
        let attached = match &management_settings.kek_file {
            Some(path) => match crate::mgmt::persist::load_keys(
                path,
                management_settings.previous_kek_file.as_deref(),
            ) {
                Ok(keys) => mgmt_state.attach_persistence(keys).await,
                Err(e) => Err(DbError(format!("management.kek_file: {e}"))),
            },
            None => Err(DbError(crate::config::MISSING_KEK.to_owned())),
        };
        if let Err(e) = attached {
            tracing::error!(error = %e, "management state could not be loaded; not starting");
            if let Some(db) = &database {
                db.close().await;
            }
            return ExitCode::FAILURE;
        }
        if let Some(stack) = &enrol_stack
            && let Err(e) = mgmt_state
                .attach_fleet(std::sync::Arc::clone(&stack.service), server_url)
                .await
        {
            tracing::error!(error = %e, "the console could not be connected to enrolled devices; not starting");
            if let Some(db) = &database {
                db.close().await;
            }
            return ExitCode::FAILURE;
        }
        tracing::info!(
            event = "server.management_state_loaded",
            tenants = mgmt_state.tenants.list_all().len(),
            not_stored = crate::mgmt::NOT_STORED_YET.join(", "),
            "management state is stored in the database, except what `not_stored` lists"
        );
    } else {
        tracing::warn!(
            event = "server.management_state_not_persisted",
            "there is no [database] section: console and API changes are kept in memory only and \
             are lost when this process stops"
        );
    }
    let syslog_output = match &syslog_output_settings {
        Some(settings) => match crate::forward::Forwarder::start(
            settings,
            std::sync::Arc::new(palisade_proto::pki::SystemClock),
        ) {
            Ok(fwd) => {
                mgmt_state.attach_syslog_output(std::sync::Arc::clone(&fwd));
                if let Some(stack) = &enrol_stack {
                    stack.service.set_syslog_output(std::sync::Arc::clone(&fwd));
                }
                tracing::info!(
                    destinations = settings.destinations.len(),
                    queue_dir = %settings.queue_dir.display(),
                    "syslog output started"
                );
                Some(fwd)
            }
            Err(e) => {
                tracing::error!(error = %e, "syslog output start-up failed; not starting");
                if let Some(db) = &database {
                    db.close().await;
                }
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    if let Some(stack) = &enrol_stack {
        server = stack.mount_with_mgmt(server, mgmt_state.clone());
    }
    server = server.with_routes(
        ListenerKind::Admin,
        crate::console::full_admin_router(mgmt_state.clone()),
    );
    let syslog_runtime = match &syslog_settings {
        Some(syslog_cfg) => {
            let store: std::sync::Arc<dyn crate::enrol::EventStore> =
                match crate::ingest::syslog::SyslogFileStore::open(syslog_cfg.output_file.clone()) {
                    Ok(s) => std::sync::Arc::new(s),
                    Err(e) => {
                        tracing::error!(error = %e, "inbound syslog event store start-up failed; not starting");
                        if let Some(db) = &database {
                            db.close().await;
                        }
                        return ExitCode::FAILURE;
                    }
                };
            match crate::ingest::syslog::start_syslog_listeners(
                syslog_cfg,
                &tls_settings,
                store,
                std::sync::Arc::new(palisade_proto::pki::SystemClock),
            )
            .await
            {
                Ok(rt) => {
                    tracing::info!(
                        udp = ?rt.udp_addr(),
                        tcp = ?rt.tcp_addr(),
                        tls = ?rt.tls_addr(),
                        output_file = %syslog_cfg.output_file.display(),
                        "inbound syslog listeners started"
                    );
                    Some(rt)
                }
                Err(e) => {
                    tracing::error!(error = %e, "inbound syslog start-up failed; not starting");
                    if let Some(db) = &database {
                        db.close().await;
                    }
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };
    let running = server.start();
    mgmt_state.attach_process_health(running.health().clone());
    let watcher = database
        .clone()
        .map(|db| tokio::spawn(db::watch(db, running.health().clone(), DB_CHECK_INTERVAL)));
    let clock_watcher = if clock_settings.ntp_servers.is_empty() {
        tracing::warn!(
            "no clock.ntp_servers; the clock offset from NTP is not monitored (ISM-0988)"
        );
        None
    } else {
        // Unknown until the first check answers, so an unmeasured clock is
        // never reported as good.
        running.health().set_clock(ClockHealth::Unknown);
        Some(tokio::spawn(clock::watch(
            clock_settings,
            running.health().clone(),
            clock::system_clock(),
        )))
    };

    let background_saves = tokio::spawn(mgmt_state.clone().run_background_saves());
    let fleet_controller = tokio::spawn(mgmt_state.clone().run_fleet_controller());
    let event_retention = tokio::spawn(mgmt_state.clone().run_event_retention());

    // Ruleset governance sweep (#211): exception expiry, scheduled review
    // campaigns and campaign notifications.
    let governance_sweeper = tokio::spawn(crate::governance::routes::run_sweeper(
        mgmt_state.clone(),
        std::time::Duration::from_secs(15 * 60),
    ));

    // Outbound webhook dispatcher (#188): connects only to addresses that
    // passed the SSRF check, with TLS validation always on.
    let webhook_worker = match crate::notify::channels::tls_client_config(true, &[]) {
        Ok(tls) => {
            let transport =
                std::sync::Arc::new(crate::webhooks::delivery::HyperWebhookTransport::new(
                    std::sync::Arc::new(crate::notify::channels::TcpConnector::default()),
                    tls,
                ));
            mgmt_state.webhooks.attach_network(
                transport,
                std::sync::Arc::new(crate::notify::egress::SystemResolver),
            );
            Some(tokio::spawn(crate::webhooks::delivery::run_worker(
                mgmt_state.clone(),
                std::time::Duration::from_secs(1),
            )))
        }
        Err(e) => {
            tracing::warn!(error = %e, "webhook delivery disabled: no usable TLS roots");
            None
        }
    };

    // ITSM ticketing (#203): SSRF-checked egress with TLS validation always
    // on, tenant-scoped secrets from `PALISADE_ITSM_<TENANT>_<NAME>`
    // variables, and the jittered poller.
    let itsm_worker = match crate::notify::channels::tls_client_config(true, &[]) {
        Ok(tls) => {
            mgmt_state.itsm.attach_network(
                std::sync::Arc::new(crate::notify::channels::HyperTransport::new(
                    std::sync::Arc::new(crate::notify::channels::TcpConnector::default()),
                    tls,
                )),
                std::sync::Arc::new(crate::notify::egress::SystemResolver),
                std::sync::Arc::new(crate::itsm::engine::EnvSecrets),
                Some(std::sync::Arc::new(crate::itsm::engine::HyperMtlsFactory)),
            );
            Some(tokio::spawn(crate::itsm::routes::run_poller(
                mgmt_state.clone(),
                std::time::Duration::from_secs(10),
            )))
        }
        Err(e) => {
            tracing::warn!(error = %e, "ITSM ticketing disabled: no usable TLS roots");
            None
        }
    };

    let tls_reloader = running.tls_reloader();
    let tls_watcher = tokio::spawn(
        tls_reloader
            .clone()
            .watch_files(std::time::Duration::from_secs(30)),
    );

    // Periodic server-side OTLP telemetry flush worker (#200).
    let (otlp_shutdown_tx, otlp_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut otlp_worker = tokio::spawn(crate::otlp_export::run_flush_worker(
        std::sync::Arc::clone(&mgmt_state.otlp_export),
        std::sync::Arc::clone(&mgmt_state.clock),
        crate::otlp_export::DEFAULT_FLUSH_WORKER_TICK,
        otlp_shutdown_rx,
    ));

    // Automated alert-response outbox dispatcher (#201).
    let (alerting_shutdown_tx, alerting_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut alerting_worker = tokio::spawn(crate::alerting::run_mgmt_outbox_worker_with_enrol(
        mgmt_state.clone(),
        enrol_stack
            .as_ref()
            .map(|s| std::sync::Arc::clone(&s.service)),
        std::time::Duration::from_secs(1),
        alerting_shutdown_rx,
    ));

    while signals.next_event().await == SignalEvent::Reload {
        tracing::info!("reload signal received; reloading TLS certificates");
        let reloader = tls_reloader.clone();
        // The outcome is logged and counted by the reloader.
        let _ = tokio::task::spawn_blocking(move || reloader.reload()).await;
    }
    tracing::info!("shutdown signal received");
    let _ = otlp_shutdown_tx.send(true);
    let _ = alerting_shutdown_tx.send(true);
    tls_watcher.abort();
    governance_sweeper.abort();
    fleet_controller.abort();
    event_retention.abort();
    if let Some(w) = itsm_worker {
        w.abort();
    }
    if let Some(w) = webhook_worker {
        w.abort();
    }
    if let Some(w) = watcher {
        w.abort();
    }
    if let Some(w) = clock_watcher {
        w.abort();
    }
    let shutdown_all = async {
        let syslog_fut = async {
            if let Some(syslog) = syslog_runtime {
                syslog.shutdown().await;
            }
            if let Some(fwd) = &syslog_output {
                fwd.shutdown().await;
            }
        };
        let otlp_fut = async {
            if tokio::time::timeout(std::time::Duration::from_secs(5), &mut otlp_worker)
                .await
                .is_err()
            {
                otlp_worker.abort();
                tracing::warn!("OTLP flush worker did not stop in time; aborted");
            }
        };
        let alerting_fut = async {
            if tokio::time::timeout(std::time::Duration::from_secs(5), &mut alerting_worker)
                .await
                .is_err()
            {
                alerting_worker.abort();
                tracing::warn!("alerting outbox worker did not stop in time; aborted");
            }
        };
        let ((), (), (), outcome) =
            tokio::join!(syslog_fut, otlp_fut, alerting_fut, running.shutdown());
        outcome
    };
    tokio::select! {
        outcome = shutdown_all => {
            // In-flight requests have drained: save what they left for later,
            // and the pool can close.
            background_saves.abort();
            if let Err(e) = mgmt_state.save_now().await {
                tracing::warn!(error = %e, "the last changes made outside requests were not saved");
            }
            if let Some(db) = &database {
                db.close().await;
            }
            match outcome {
                ShutdownOutcome::Drained => tracing::info!("shutdown complete"),
                ShutdownOutcome::Forced => tracing::warn!("shutdown complete; some connections were dropped"),
            }
            ExitCode::SUCCESS
        }
        () = signals.next() => {
            tracing::warn!("second shutdown signal; exiting without draining");
            ExitCode::FAILURE
        }
    }
}

fn database_command(
    path: Option<&Path>,
    run: impl AsyncFnOnce(&DatabaseSettings) -> Result<ExitCode, DbError>,
) -> ExitCode {
    let loaded = match load(path) {
        Ok(l) => l,
        Err(errors) => return report_plain(&errors),
    };
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    let Some(settings) = loaded.config.database else {
        return report_plain(&["the configuration has no [database] section".to_owned()]);
    };
    let problems = db::preflight(&settings);
    if !problems.is_empty() {
        return report_plain(&problems);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(&settings)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn migrate_async(
    settings: &DatabaseSettings,
    action: MigrateAction,
) -> Result<ExitCode, DbError> {
    let options = match (action, &settings.migration) {
        (MigrateAction::Up, _) | (_, Some(_)) => db::migration_options(settings)?,
        // Status and verify only read, so the runtime login is enough.
        (_, None) => db::connect_options(settings, &settings.runtime)?,
    };
    let mut conn = db::connect(&options, settings.connect_timeout).await?;
    let result = migrate_on(&mut conn, action).await;
    let _ = sqlx::Connection::close(conn).await;
    result
}

async fn migrate_on(
    conn: &mut sqlx::PgConnection,
    action: MigrateAction,
) -> Result<ExitCode, DbError> {
    let conn = &mut *conn;
    match action {
        MigrateAction::Up => {
            let state = db::migrate_up(conn).await?;
            let problems = db::verify_structure(conn).await?;
            print_json(&state.to_json());
            if problems.is_empty() {
                eprintln!(
                    "schema is current at version {}",
                    state.applied_version().unwrap_or(0)
                );
                Ok(ExitCode::SUCCESS)
            } else {
                for p in &problems {
                    eprintln!("error: {p}");
                }
                Ok(ExitCode::FAILURE)
            }
        }
        MigrateAction::Status => {
            let state = db::schema_state(conn).await?;
            print_json(&state.to_json());
            Ok(match state.verdict() {
                SchemaVerdict::Current => ExitCode::SUCCESS,
                SchemaVerdict::Behind => ExitCode::from(EXIT_PENDING),
                SchemaVerdict::Newer | SchemaVerdict::Damaged => ExitCode::FAILURE,
            })
        }
        MigrateAction::Verify => {
            let state = db::schema_state(conn).await?;
            let mut problems: Vec<String> = Vec::new();
            for m in &state.migrations {
                if m.checksum_mismatch {
                    problems.push(format!(
                        "migration {} ({}): checksum mismatch",
                        m.version, m.description
                    ));
                }
                if m.failed {
                    problems.push(format!(
                        "migration {} ({}): failed part-way",
                        m.version, m.description
                    ));
                }
                if m.applied && !m.embedded {
                    problems.push(format!(
                        "migration {}: applied but not embedded in this binary",
                        m.version
                    ));
                }
                if m.embedded && !m.applied && !m.failed {
                    problems.push(format!(
                        "migration {} ({}): not applied",
                        m.version, m.description
                    ));
                }
            }
            problems.extend(db::verify_structure(conn).await?);
            print_json(&state.to_json());
            if problems.is_empty() {
                eprintln!("verify OK: {} migration(s) match", state.migrations.len());
                Ok(ExitCode::SUCCESS)
            } else {
                for p in &problems {
                    eprintln!("error: {p}");
                }
                Ok(ExitCode::FAILURE)
            }
        }
    }
}

fn print_json(v: &serde_json::Value) {
    match serde_json::to_string_pretty(v) {
        Ok(t) => println!("{t}"),
        Err(e) => eprintln!("error: cannot render JSON: {e}"),
    }
}

/// Signal event delivered to the `serve` main loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalEvent {
    /// Reload TLS certificates and client CA bundles (`SIGHUP` on Unix).
    #[cfg_attr(not(unix), allow(dead_code))]
    Reload,
    /// Graceful shutdown (`SIGINT`/`SIGTERM` on Unix; console/service events on Windows).
    Shutdown,
}

/// The signals the server listens for: Ctrl-C everywhere, plus SIGTERM and
/// SIGHUP (certificate hot reload) on Unix, and Ctrl-Break and the console
/// close, logoff and shutdown events on Windows.
struct Signals {
    #[cfg(unix)]
    int: tokio::signal::unix::Signal,
    #[cfg(unix)]
    term: tokio::signal::unix::Signal,
    #[cfg(unix)]
    hup: tokio::signal::unix::Signal,
    #[cfg(windows)]
    c: tokio::signal::windows::CtrlC,
    #[cfg(windows)]
    brk: tokio::signal::windows::CtrlBreak,
    #[cfg(windows)]
    close: tokio::signal::windows::CtrlClose,
    #[cfg(windows)]
    logoff: tokio::signal::windows::CtrlLogoff,
    #[cfg(windows)]
    shut: tokio::signal::windows::CtrlShutdown,
}

#[cfg(not(any(unix, windows)))]
compile_error!("palisade-server supports Unix and Windows only");

async fn recv_or_pending(r: Option<()>) {
    if r.is_none() {
        std::future::pending::<()>().await;
    }
}

impl Signals {
    fn new() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                int: signal(SignalKind::interrupt())?,
                term: signal(SignalKind::terminate())?,
                hup: signal(SignalKind::hangup())?,
            })
        }
        #[cfg(windows)]
        {
            use tokio::signal::windows;
            Ok(Self {
                c: windows::ctrl_c()?,
                brk: windows::ctrl_break()?,
                close: windows::ctrl_close()?,
                logoff: windows::ctrl_logoff()?,
                shut: windows::ctrl_shutdown()?,
            })
        }
    }

    /// Resolves on the next reload or shutdown signal.
    async fn next_event(&mut self) -> SignalEvent {
        #[cfg(unix)]
        tokio::select! {
            r = self.int.recv() => {
                recv_or_pending(r).await;
                SignalEvent::Shutdown
            }
            r = self.term.recv() => {
                recv_or_pending(r).await;
                SignalEvent::Shutdown
            }
            r = self.hup.recv() => {
                recv_or_pending(r).await;
                SignalEvent::Reload
            }
        }
        #[cfg(windows)]
        {
            self.next().await;
            SignalEvent::Shutdown
        }
    }

    /// Resolves on the next shutdown signal (ignoring `SIGHUP`). A stream that
    /// has ended (it cannot, while the runtime runs) never resolves.
    async fn next(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            r = self.int.recv() => recv_or_pending(r).await,
            r = self.term.recv() => recv_or_pending(r).await,
        }
        #[cfg(windows)]
        tokio::select! {
            r = self.c.recv() => recv_or_pending(r).await,
            r = self.brk.recv() => recv_or_pending(r).await,
            r = self.close.recv() => recv_or_pending(r).await,
            r = self.logoff.recv() => recv_or_pending(r).await,
            r = self.shut.recv() => recv_or_pending(r).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn missing_config_is_reported() {
        let e = load(None).unwrap_err();
        assert!(e[0].contains("--config"), "{e:?}");
    }

    #[test]
    fn the_checkin_interval_is_at_least_the_protocol_minimum() {
        use clap::Parser as _;
        let parse = |secs: &str| {
            Cli::try_parse_from([
                "palisade-server",
                "dev-server",
                "d",
                "--checkin-interval",
                secs,
            ])
        };
        assert!(parse("9").is_err());
        assert!(parse("5").is_err());
        assert!(parse("10").is_ok());
        assert!(parse("15").is_ok());
    }

    #[test]
    fn dev_routes_answer_loopback_only() {
        let lan = Some("192.0.2.10".parse().unwrap());
        let v4 = Some("127.0.0.1".parse().unwrap());
        let v6 = Some("::1".parse().unwrap());
        assert!(dev_path_refused("/dev/v1/policy", lan));
        assert!(dev_path_refused("/dev/v1/policy", None));
        assert!(!dev_path_refused("/dev/v1/policy", v4));
        assert!(!dev_path_refused("/dev/v1/policy", v6));
        // Authenticated API routes are reachable from the lab network.
        assert!(!dev_path_refused("/api/v1/devices", lan));
        assert!(!dev_path_refused("/v1/enrol", lan));
    }
}
