//! Command-line parsing for the `palisade-agent` binary.

#![forbid(unsafe_code)]

use palisade_proto::events::Sid;
use std::{ffi::OsString, fmt, path::PathBuf};

use crate::{
    bootstrap::{EnrollToken, ProxyCredentials},
    tamper::unlock_cli::TokenText,
};

/// Usage text printed by `--help` and after a usage error.
pub const USAGE: &str = "\
Usage: palisade-agent (--console | --service) [--config <path>]
       palisade-agent --relay --bind <addr> --upstream <host:port=ip:port> [--upstream ...]
       palisade-agent --enrol --server <url> --code-file <path|-> [--ca-pin <pin>] [--trust <mode>] [--crypto-profile <profile>] [--data-dir <path>] [--config <path>] [--json]
       palisade-agent --simulate [--scenario <path>]
       palisade-agent --stash-enroll-token=<token>
       palisade-agent --stash-proxy-auth=<user>:<pass>
       palisade-agent --import-config <path>
       palisade-agent --seal-image
       palisade-agent --unlock-stop=<token> | --unlock-uninstall=<token> | --unlock-downgrade=<token>
       palisade-agent --deregister-uninstall | --purge-data
       palisade-agent --remove-native-policy
       palisade-agent --status [--json] | --show-config [--json] [--config <path>]
       palisade-agent --inventory-stats [--json]
       palisade-agent --selftest [--json] [--config <path>]
       palisade-agent --diag-connectivity [--json] [--config <path>]
       palisade-agent --selftest-e8 [--json] [--signing-key-file <path|->] [--force-non-representative] [--config <path>]
       palisade-agent --explain <file|pid> [--user <sid>] [--json] [--config <path>]
       palisade-agent --policy-import <bundle> [--config <path>]
       palisade-agent --support-bundle <path> [--encrypt-key <path> | --password-file <path>] [--etl] [--duration <secs>] [--include-policy] [--no-redact-pii] [--config <path>]
       palisade-agent --help | --version

Modes:
  --console          Run in the foreground until Ctrl-C (any OS).
  --service          Run under the Windows service control manager.
                     The installer registers the service with this flag.
  --simulate         Development only (built with the `test-util` feature):
                     replay a scripted scenario on the mock platform and
                     write its events to standard output as JSON lines.
                     With PALISADE_SERVER, PALISADE_CA_PIN and
                     PALISADE_REGCODE set, enrol with that server and
                     upload the events to it instead.
  --stash-enroll-token=<token>
                     Run by the installer, as SYSTEM: protect the
                     enrolment token for this machine and store it for
                     the agent's first enrolment. Windows only.
  --stash-proxy-auth=<user>:<pass>
                     Run by the installer, as SYSTEM: protect proxy
                     credentials for this machine with DPAPI and store
                     them for agent comms. Windows only.
  --import-config <path>
                     Run by the installer, as SYSTEM: verify a signed
                     bootstrap agent.toml (CONFIGFILE), persist settings
                     and stashed secrets, and stage any bundled offline
                     policy into the local cache. Windows only.
  --seal-image       Windows, as an administrator with the service
                     stopped: remove this device's identity before the
                     image is generalised and captured, so every clone
                     gets its own on first boot.
  --unlock-stop=<token>, --unlock-uninstall=<token>, --unlock-downgrade=<token>
                     Windows, as an administrator: redeem a break-glass
                     unlock token (#222, #57) so the service may be
                     stopped, removed, or downgraded. Downgrades always
                     require a verified signed downgrade token.
  --deregister-uninstall
                     Run by the installer, as SYSTEM, after an authorised
                     uninstall unlock: send a best-effort authenticated
                     deregistration notice to the server. Never blocks
                     offline uninstalls. Windows only.
  --purge-data       Run by the installer, as SYSTEM, on uninstall when
                     KEEPDATA=1 is not set: remove %ProgramData%\\Palisade
                     contents without traversing symlinks. Windows only.
  --remove-native-policy
                     Windows, as an administrator: remove every OS-native
                     policy Palisade deployed, and no other. Works while
                     the service is stopped; a running one deploys its
                     policy again unless policy.native is off.
  --status           Print the agent's health from its last check (every
                     minute) and exit 0 healthy, 1 degraded, 3 unhealthy
                     or unprotected, 4 unknown (no recent check).
  --show-config      Print the effective configuration, secrets redacted.
  --inventory-stats  Count inventory entries by state, journal cursors and
                     scans in progress in the committed local store.
  --selftest         Run agent self-tests (ETW, Code Integrity, policy vectors,
                     spool R/W, store integrity, server reachability, cert).
  --diag-connectivity
                     For each configured endpoint, in route order: DNS
                     result, TCP connect, TLS handshake and pin check, mTLS,
                     one request round trip and the path MTU estimate. Exit
                     0 first endpoint reachable, 1 only a fallback, 3 none.
  --explain <file|pid>
                     Explain a file or a running Windows process. A bare
                     decimal selects a PID. Use a path for a numeric filename.
  --policy-import <bundle>
                     Verify and activate an offline signed policy bundle (#61).
  --support-bundle <path>
                     Write an encrypted, redacted support bundle. Prompts for a
                     passphrase (at least 12 characters) unless --encrypt-key
                     or --password-file is supplied.

Options:
  --config <path>    Configuration file. Without it, the agent reads
                     %ProgramData%\\Palisade\\agent.toml on Windows if it
                     exists, and uses built-in defaults otherwise.
  --json             Format --status, --show-config, --diag-connectivity or
                     --explain output as JSON.
  --user <sid>       Evaluate --explain with this user SID. Token groups,
                     elevation and other session facts remain unknown.
  --scenario <path>  The scenario for --simulate. Without it, the built-in
                     scenario runs.
  -h, --help         Print this help.
  -V, --version      Print the version.";

/// How the binary was asked to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Foreground run, stopped by Ctrl-C (or `SIGTERM` on Unix).
    Console,
    /// Run under the Windows service control manager.
    Service,
    /// Run as a forwarding and signed-artefact caching relay (#62).
    Relay,
    /// Enrol this device with a server using a code file or stdin (#223).
    Enrol,
    /// Replay a scenario on the mock platform (feature `test-util`).
    Simulate,
    /// Print usage and exit.
    Help,
    /// Print the version and exit.
    Version,
    /// Store an enrolment token for the agent (Windows; the installer).
    StashToken,
    /// Store proxy credentials protected with DPAPI (Windows; the installer).
    StashProxyAuth,
    /// Verify and import a signed bootstrap `CONFIGFILE` (Windows; the installer).
    ImportConfig,
    /// Seal a golden image (Windows).
    SealImage,
    /// Redeem an unlock token to stop the service (Windows).
    UnlockStop,
    /// Redeem an unlock token to uninstall (Windows).
    UnlockUninstall,
    /// Redeem a signed unlock token to authorise a downgrade (Windows).
    UnlockDowngrade,
    /// Send a best-effort deregistration notice on authorised uninstall (Windows).
    DeregisterUninstall,
    /// Purge `%ProgramData%\Palisade` on uninstall when `KEEPDATA` is not `1` (Windows).
    PurgeData,
    /// Remove the OS-native policies Palisade deployed (Windows).
    RemoveNativePolicy,
    /// Print the health snapshot (#67).
    Status,
    /// Read aggregate inventory counts without opening the service writer.
    InventoryStats,
    /// Print the effective configuration, redacted (#67).
    ShowConfig,
    /// Run on-demand agent self-tests (#67).
    Selftest,
    /// Run Essential Eight coverage self-test (`pal selftest e8`, #103, #230).
    SelftestE8,
    /// Probe every configured endpoint (`pal agent diag connectivity`, #239).
    DiagConnectivity,
    /// Explain what the policy decides for one file (#61, #67).
    Explain,
    /// Evaluate the image of a running Windows process.
    ExplainPid(u32),
    /// Verify and activate an offline signed policy bundle (#61).
    PolicyImport,
    /// Write a support bundle (#67).
    SupportBundle,
}

/// Parameters for [`Mode::Enrol`]. Never carries a raw registration code on
/// the command line (#223, #227).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrolCliArgs {
    /// Server HTTPS URL (`--server <URL>`).
    pub server: Option<String>,
    /// File containing the registration code, or `-` for standard input (`--code-file`).
    pub code_file: Option<PathBuf>,
    /// Optional CA pin (`sha256/<hex>`). Falls back to `PALISADE_CA_PIN`.
    pub ca_pin: Option<String>,
    /// Optional TLS crypto profile (`default` | `asd-strict`).
    pub crypto_profile: Option<crate::comms::tls::CryptoProfile>,
    /// Optional server trust mode (`pinned` | `pinned+os`).
    pub trust_mode: Option<crate::comms::tls::TrustMode>,
    /// Optional override for the agent identity data directory.
    pub data_dir: Option<PathBuf>,
}

/// Parameters for [`Mode::Relay`] (#62).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayCliArgs {
    /// Local bind address (`--bind <ip:port>`).
    pub bind: Option<std::net::SocketAddr>,
    /// Allowlisted upstream management server mappings (`--upstream <host:port=ip:port>`).
    pub upstreams: Vec<crate::comms::relay::UpstreamTarget>,
}

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// The selected mode.
    pub mode: Mode,
    /// The `--config` path, if given.
    pub config: Option<PathBuf>,
    /// The `--scenario` path, if given. Only with [`Mode::Simulate`].
    pub scenario: Option<PathBuf>,
    /// The token of [`Mode::StashToken`]. Its `Debug` never prints it.
    pub enroll_token: Option<EnrollToken>,
    /// The credentials of [`Mode::StashProxyAuth`]. Its `Debug` never prints them.
    pub proxy_auth: Option<ProxyCredentials>,
    /// The token of [`Mode::UnlockStop`], [`Mode::UnlockUninstall`], and
    /// [`Mode::UnlockDowngrade`]. Its `Debug` never prints it.
    pub unlock_token: Option<TokenText>,
    /// The output file of [`Mode::SupportBundle`], input file of [`Mode::Explain`],
    /// signed config of [`Mode::ImportConfig`], or signed bundle file of
    /// [`Mode::PolicyImport`].
    pub bundle: Option<PathBuf>,
    /// User identity for a hypothetical file explanation.
    pub user: Option<Sid>,
    /// Format a diagnostic or enrolment command as JSON.
    pub json: bool,
    /// Options for [`Mode::Enrol`].
    pub enrol: EnrolCliArgs,
    /// Options for [`Mode::Relay`].
    pub relay: RelayCliArgs,
    /// Path to tenant X25519 support public key file (`--support-bundle`).
    pub encrypt_key: Option<PathBuf>,
    /// Path to passphrase file or `-` for stdin (`--support-bundle`, >= 12 chars).
    pub password_file: Option<PathBuf>,
    /// Capture an ETL trace when collecting a support bundle.
    pub etl: bool,
    /// ETL capture duration in seconds (default 60, max 600).
    pub duration_secs: Option<u32>,
    /// Include policy rule bodies in a support bundle.
    pub include_policy: bool,
    /// Disable PII pseudonymisation in a support bundle (secrets are still redacted).
    pub no_redact_pii: bool,
    /// Protected persistent signing key file (or `-` for stdin) for `--selftest-e8`.
    pub signing_key_file: Option<PathBuf>,
    /// Allow `--selftest-e8` during active or offline-unknown relaxation windows (marks report non-representative).
    pub force_non_representative: bool,
}

/// A command line that could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// No mode flag was given.
    NoMode,
    /// More than one mode flag was given.
    ConflictingModes,
    /// An option that needs a value was last on the line.
    MissingValue(&'static str),
    /// An option was given twice.
    Duplicate(&'static str),
    /// An argument that is not recognised.
    Unknown(String),
    /// An option that does not apply to the selected mode.
    WrongMode(&'static str),
    /// The enrolment token is not a valid token. The text is not kept.
    BadToken,
    /// Proxy credentials are malformed. The text is not kept.
    BadProxyAuth,
    /// The unlock token holds characters no token has. The text is not
    /// kept.
    BadUnlockToken,
    /// The user supplied to explain was not a valid SID.
    BadUserSid,
    /// A decimal subject is outside the supported Windows PID range.
    BadPid,
    /// An option value for `--enrol` was invalid (e.g. unknown profile or trust mode).
    InvalidValue(&'static str),
    /// `--duration` was not a valid positive integer in `1..=600`.
    BadDuration,
    /// Both `--encrypt-key` and `--password-file` were passed together.
    ConflictingEncryption,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadUserSid => f.write_str("--user requires a valid Windows SID"),
            Self::BadPid => f.write_str("--explain requires a positive 32-bit process ID"),
            Self::BadDuration => f.write_str("--duration requires seconds in 1..=600"),
            Self::ConflictingEncryption => {
                f.write_str("choose only one of --encrypt-key or --password-file")
            }
            Self::NoMode => {
                f.write_str("choose a mode: --console, --service, --enrol or --simulate")
            }
            Self::ConflictingModes => f.write_str("choose one mode only"),
            Self::MissingValue(opt) => write!(f, "{opt} needs a value"),
            Self::Duplicate(opt) => write!(f, "{opt} given more than once"),
            Self::Unknown(arg) => write!(f, "unrecognised argument `{arg}`"),
            Self::WrongMode(opt) => write!(f, "{opt} does not apply to this mode"),
            Self::BadToken => f.write_str(
                "--stash-enroll-token needs a token of ASCII letters, digits and -._~+/=:",
            ),
            Self::BadProxyAuth => f.write_str(
                "--stash-proxy-auth needs <username>:<password> with no control characters",
            ),
            Self::BadUnlockToken => {
                f.write_str("an unlock token has only letters, digits, hyphens and spaces")
            }
            Self::InvalidValue(opt) => write!(f, "invalid value for {opt}"),
        }
    }
}

impl std::error::Error for CliError {}

/// Parses the arguments after the program name.
///
/// `--help` and `--version` win over everything after them, so
/// `palisade-agent --help --bogus` still prints help.
///
/// `--stash-enroll-token=<token>` must be the only argument. No error
/// repeats an argument that starts with `--stash-enroll-token`, so the
/// token never reaches an error message.
pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Result<Args, CliError> {
    let mut mode = None;
    let mut config = None;
    let mut scenario = None;
    let mut bundle = None;
    let mut user = None;
    let mut json = false;
    let mut enrol = EnrolCliArgs::default();
    let mut relay = RelayCliArgs::default();
    let mut encrypt_key = None;
    let mut password_file = None;
    let mut etl = false;
    let mut duration_secs = None;
    let mut include_policy = false;
    let mut no_redact_pii = false;
    let mut signing_key_file = None;
    let mut force_non_representative = false;
    let mut args = args.into_iter().peekable();
    if let Some(first) = args.peek() {
        let first = first.to_string_lossy();
        if first.starts_with(STASH_FLAG) {
            return stash(&mut args);
        }
        if first.starts_with(STASH_PROXY_FLAG) {
            return stash_proxy(&mut args);
        }
        if let Some((flag, mode)) = unlock_flag(&first) {
            return unlock(&mut args, flag, mode);
        }
    }
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--console") => set_mode(&mut mode, Mode::Console)?,
            Some("--service") => set_mode(&mut mode, Mode::Service)?,
            Some("--relay") => set_mode(&mut mode, Mode::Relay)?,
            Some("--bind") => {
                if relay.bind.is_some() {
                    return Err(CliError::Duplicate("--bind"));
                }
                let raw = args.next().ok_or(CliError::MissingValue("--bind"))?;
                let addr = raw
                    .to_str()
                    .ok_or(CliError::InvalidValue("--bind"))?
                    .parse::<std::net::SocketAddr>()
                    .map_err(|_| CliError::InvalidValue("--bind"))?;
                relay.bind = Some(addr);
            }
            Some("--upstream") => {
                let raw = args.next().ok_or(CliError::MissingValue("--upstream"))?;
                let text = raw.to_str().ok_or(CliError::InvalidValue("--upstream"))?;
                let (authority, connect) = text
                    .split_once('=')
                    .ok_or(CliError::InvalidValue("--upstream"))?;
                let connect_addr = connect
                    .parse::<std::net::SocketAddr>()
                    .map_err(|_| CliError::InvalidValue("--upstream"))?;
                let (host, port_raw) = if let Some(v6) = authority.strip_prefix('[') {
                    let (h, rest) = v6
                        .split_once("]:")
                        .ok_or(CliError::InvalidValue("--upstream"))?;
                    (h, rest)
                } else {
                    authority
                        .rsplit_once(':')
                        .ok_or(CliError::InvalidValue("--upstream"))?
                };
                let port: u16 = port_raw
                    .parse()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or(CliError::InvalidValue("--upstream"))?;
                if host.is_empty()
                    || host.contains(['/', '@', '?', '#'])
                    || rustls::pki_types::ServerName::try_from(host.to_owned()).is_err()
                {
                    return Err(CliError::InvalidValue("--upstream"));
                }
                relay
                    .upstreams
                    .push(crate::comms::relay::UpstreamTarget::new(
                        host,
                        port,
                        connect_addr,
                    ));
            }
            Some("--enrol") => set_mode(&mut mode, Mode::Enrol)?,
            Some("--simulate") => set_mode(&mut mode, Mode::Simulate)?,
            Some("--seal-image") => set_mode(&mut mode, Mode::SealImage)?,
            Some("--deregister-uninstall") => set_mode(&mut mode, Mode::DeregisterUninstall)?,
            Some("--purge-data") => set_mode(&mut mode, Mode::PurgeData)?,
            Some("--remove-native-policy") => set_mode(&mut mode, Mode::RemoveNativePolicy)?,
            Some("--import-config") => {
                set_mode(&mut mode, Mode::ImportConfig)?;
                set_path(&mut bundle, "--import-config", args.next())?;
            }
            Some("--status") => set_mode(&mut mode, Mode::Status)?,
            Some("--inventory-stats") => set_mode(&mut mode, Mode::InventoryStats)?,
            Some("--show-config") => set_mode(&mut mode, Mode::ShowConfig)?,
            Some("--selftest") => set_mode(&mut mode, Mode::Selftest)?,
            Some("--selftest-e8") => set_mode(&mut mode, Mode::SelftestE8)?,
            Some("--diag-connectivity") => set_mode(&mut mode, Mode::DiagConnectivity)?,
            Some("--signing-key-file") => {
                set_path(&mut signing_key_file, "--signing-key-file", args.next())?;
            }
            Some("--force-non-representative") => {
                if force_non_representative {
                    return Err(CliError::Duplicate("--force-non-representative"));
                }
                force_non_representative = true;
            }
            Some("--explain") => {
                let value = args.next().ok_or(CliError::MissingValue("--explain"))?;
                if let Some(s) = value
                    .to_str()
                    .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                {
                    let pid: std::num::NonZeroU32 = s.parse().map_err(|_| CliError::BadPid)?;
                    set_mode(&mut mode, Mode::ExplainPid(pid.get()))?;
                } else {
                    set_mode(&mut mode, Mode::Explain)?;
                    set_path(&mut bundle, "--explain", Some(value))?;
                }
            }
            Some("--policy-import") => {
                set_mode(&mut mode, Mode::PolicyImport)?;
                set_path(&mut bundle, "--policy-import", args.next())?;
            }
            Some("--support-bundle") => {
                set_mode(&mut mode, Mode::SupportBundle)?;
                set_path(&mut bundle, "--support-bundle", args.next())?;
            }
            Some("--server") => set_string(&mut enrol.server, "--server", args.next())?,
            Some("--code-file") => set_path(&mut enrol.code_file, "--code-file", args.next())?,
            Some("--ca-pin") => set_string(&mut enrol.ca_pin, "--ca-pin", args.next())?,
            Some("--data-dir") => set_path(&mut enrol.data_dir, "--data-dir", args.next())?,
            Some("--crypto-profile") => {
                if enrol.crypto_profile.is_some() {
                    return Err(CliError::Duplicate("--crypto-profile"));
                }
                let raw = args
                    .next()
                    .ok_or(CliError::MissingValue("--crypto-profile"))?;
                let parsed = raw
                    .to_str()
                    .ok_or(CliError::InvalidValue("--crypto-profile"))?
                    .parse::<crate::comms::tls::CryptoProfile>()
                    .map_err(|_| CliError::InvalidValue("--crypto-profile"))?;
                enrol.crypto_profile = Some(parsed);
            }
            Some("--trust") => {
                if enrol.trust_mode.is_some() {
                    return Err(CliError::Duplicate("--trust"));
                }
                let raw = args.next().ok_or(CliError::MissingValue("--trust"))?;
                let parsed = raw
                    .to_str()
                    .ok_or(CliError::InvalidValue("--trust"))?
                    .parse::<crate::comms::tls::TrustMode>()
                    .map_err(|_| CliError::InvalidValue("--trust"))?;
                enrol.trust_mode = Some(parsed);
            }
            Some("--encrypt-key") => set_path(&mut encrypt_key, "--encrypt-key", args.next())?,
            Some("--password-file") => {
                set_path(&mut password_file, "--password-file", args.next())?;
            }
            Some("--etl") => {
                if etl {
                    return Err(CliError::Duplicate("--etl"));
                }
                etl = true;
            }
            Some("--duration") => {
                if duration_secs.is_some() {
                    return Err(CliError::Duplicate("--duration"));
                }
                let value = args.next().ok_or(CliError::MissingValue("--duration"))?;
                let secs: u32 = value
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .filter(|&v| (1..=600).contains(&v))
                    .ok_or(CliError::BadDuration)?;
                duration_secs = Some(secs);
            }
            Some("--include-policy") => {
                if include_policy {
                    return Err(CliError::Duplicate("--include-policy"));
                }
                include_policy = true;
            }
            Some("--no-redact-pii") => {
                if no_redact_pii {
                    return Err(CliError::Duplicate("--no-redact-pii"));
                }
                no_redact_pii = true;
            }
            Some("--json") => {
                if json {
                    return Err(CliError::Duplicate("--json"));
                }
                json = true;
            }
            Some("--user") => {
                if user.is_some() {
                    return Err(CliError::Duplicate("--user"));
                }
                let value = args.next().ok_or(CliError::MissingValue("--user"))?;
                let text = value.to_str().ok_or(CliError::BadUserSid)?;
                user = Some(Sid::normalise(text).map_err(|_| CliError::BadUserSid)?);
            }
            Some("-h" | "--help") => return Ok(only(Mode::Help)),
            Some("-V" | "--version") => return Ok(only(Mode::Version)),
            Some("--config") => set_path(&mut config, "--config", args.next())?,
            Some("--scenario") => set_path(&mut scenario, "--scenario", args.next())?,
            _ if arg.to_string_lossy().starts_with(STASH_FLAG) => {
                return Err(CliError::WrongMode(STASH_FLAG));
            }
            _ if arg.to_string_lossy().starts_with(STASH_PROXY_FLAG) => {
                return Err(CliError::WrongMode(STASH_PROXY_FLAG));
            }
            _ => {
                let text = arg.to_string_lossy();
                return Err(match unlock_flag(&text) {
                    Some((flag, _)) => CliError::WrongMode(flag),
                    None => CliError::Unknown(text.into_owned()),
                });
            }
        }
    }
    let mode = mode.ok_or(CliError::NoMode)?;
    if user.is_some() && !matches!(mode, Mode::Explain | Mode::ExplainPid(_)) {
        return Err(CliError::WrongMode("--user"));
    }
    if scenario.is_some() && mode != Mode::Simulate {
        return Err(CliError::WrongMode("--scenario"));
    }
    if encrypt_key.is_some() && password_file.is_some() {
        return Err(CliError::ConflictingEncryption);
    }
    if mode != Mode::SupportBundle {
        if encrypt_key.is_some() {
            return Err(CliError::WrongMode("--encrypt-key"));
        }
        if password_file.is_some() {
            return Err(CliError::WrongMode("--password-file"));
        }
        if etl {
            return Err(CliError::WrongMode("--etl"));
        }
        if duration_secs.is_some() {
            return Err(CliError::WrongMode("--duration"));
        }
        if include_policy {
            return Err(CliError::WrongMode("--include-policy"));
        }
        if no_redact_pii {
            return Err(CliError::WrongMode("--no-redact-pii"));
        }
    }
    if signing_key_file.is_some() && mode != Mode::SelftestE8 {
        return Err(CliError::WrongMode("--signing-key-file"));
    }
    if force_non_representative && mode != Mode::SelftestE8 {
        return Err(CliError::WrongMode("--force-non-representative"));
    }
    if json
        && !matches!(
            mode,
            Mode::Explain
                | Mode::ExplainPid(_)
                | Mode::Status
                | Mode::InventoryStats
                | Mode::Enrol
                | Mode::ShowConfig
                | Mode::Selftest
                | Mode::SelftestE8
                | Mode::DiagConnectivity
        )
    {
        return Err(CliError::WrongMode("--json"));
    }
    let has_enrol_opts = enrol.server.is_some()
        || enrol.code_file.is_some()
        || enrol.ca_pin.is_some()
        || enrol.crypto_profile.is_some()
        || enrol.trust_mode.is_some()
        || enrol.data_dir.is_some();
    if has_enrol_opts && mode != Mode::Enrol {
        return Err(CliError::WrongMode("--server"));
    }
    if mode == Mode::Enrol {
        if enrol.server.is_none() {
            return Err(CliError::MissingValue("--server"));
        }
        if enrol.code_file.is_none() {
            return Err(CliError::MissingValue("--code-file"));
        }
    }
    if (relay.bind.is_some() || !relay.upstreams.is_empty()) && mode != Mode::Relay {
        return Err(CliError::WrongMode("--bind"));
    }
    if mode == Mode::Relay {
        if relay.bind.is_none() {
            return Err(CliError::MissingValue("--bind"));
        }
        if relay.upstreams.is_empty() {
            return Err(CliError::MissingValue("--upstream"));
        }
    }
    // Modes that do not read an explicit agent configuration path.
    if config.is_some()
        && matches!(
            mode,
            Mode::Simulate
                | Mode::InventoryStats
                | Mode::SealImage
                | Mode::ImportConfig
                | Mode::DeregisterUninstall
                | Mode::PurgeData
                | Mode::RemoveNativePolicy
        )
    {
        return Err(CliError::WrongMode("--config"));
    }
    Ok(Args {
        mode,
        config,
        scenario,
        enroll_token: None,
        proxy_auth: None,
        unlock_token: None,
        bundle,
        user,
        json,
        enrol,
        relay,
        encrypt_key,
        password_file,
        etl,
        duration_secs,
        include_policy,
        no_redact_pii,
        signing_key_file,
        force_non_representative,
    })
}

const UNLOCK_STOP_FLAG: &str = "--unlock-stop";
const UNLOCK_UNINSTALL_FLAG: &str = "--unlock-uninstall";
const UNLOCK_DOWNGRADE_FLAG: &str = "--unlock-downgrade";

/// The unlock flag `arg` starts with, and its mode.
fn unlock_flag(arg: &str) -> Option<(&'static str, Mode)> {
    [
        (UNLOCK_STOP_FLAG, Mode::UnlockStop),
        (UNLOCK_UNINSTALL_FLAG, Mode::UnlockUninstall),
        (UNLOCK_DOWNGRADE_FLAG, Mode::UnlockDowngrade),
    ]
    .into_iter()
    .find(|(flag, _)| arg.starts_with(flag))
}

/// `--unlock-stop=<token>`, `--unlock-uninstall=<token>`, or
/// `--unlock-downgrade=<token>`, alone on the line. The token may be empty:
/// the installer passes its property whether or not it was set, and an empty
/// token is refused later if the device is protected (or always for downgrade).
fn unlock(
    args: &mut impl Iterator<Item = OsString>,
    flag: &'static str,
    mode: Mode,
) -> Result<Args, CliError> {
    let first = args.next().ok_or(CliError::NoMode)?;
    if args.next().is_some() {
        return Err(CliError::WrongMode(flag));
    }
    let text = first.into_string().map_err(|_| CliError::BadUnlockToken)?;
    let token = text
        .strip_prefix(flag)
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or(CliError::MissingValue(flag))?;
    let token = TokenText::new(token).ok_or(CliError::BadUnlockToken)?;
    Ok(Args {
        unlock_token: Some(token),
        ..only(mode)
    })
}

const STASH_FLAG: &str = "--stash-enroll-token";
const STASH_PROXY_FLAG: &str = "--stash-proxy-auth";

/// `--stash-enroll-token=<token>`, alone on the line.
fn stash(args: &mut impl Iterator<Item = OsString>) -> Result<Args, CliError> {
    let first = args.next().ok_or(CliError::NoMode)?;
    if args.next().is_some() {
        return Err(CliError::WrongMode(STASH_FLAG));
    }
    let text = first.into_string().map_err(|_| CliError::BadToken)?;
    let token = text
        .strip_prefix(STASH_FLAG)
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or(CliError::MissingValue(STASH_FLAG))?;
    let token = EnrollToken::parse(token).map_err(|_| CliError::BadToken)?;
    Ok(Args {
        enroll_token: Some(token),
        ..only(Mode::StashToken)
    })
}

/// `--stash-proxy-auth=<user>:<pass>`, alone on the line. Never repeats input
/// in any error.
fn stash_proxy(args: &mut impl Iterator<Item = OsString>) -> Result<Args, CliError> {
    let first = args.next().ok_or(CliError::NoMode)?;
    if args.next().is_some() {
        return Err(CliError::WrongMode(STASH_PROXY_FLAG));
    }
    let text = first.into_string().map_err(|_| CliError::BadProxyAuth)?;
    let raw = text
        .strip_prefix(STASH_PROXY_FLAG)
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or(CliError::MissingValue(STASH_PROXY_FLAG))?;
    let creds = ProxyCredentials::parse(raw).map_err(|_| CliError::BadProxyAuth)?;
    Ok(Args {
        proxy_auth: Some(creds),
        ..only(Mode::StashProxyAuth)
    })
}

fn set_path(
    slot: &mut Option<PathBuf>,
    option: &'static str,
    value: Option<OsString>,
) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::Duplicate(option));
    }
    let value = value.ok_or(CliError::MissingValue(option))?;
    *slot = Some(PathBuf::from(value));
    Ok(())
}

fn set_string(
    slot: &mut Option<String>,
    option: &'static str,
    value: Option<OsString>,
) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::Duplicate(option));
    }
    let value = value.ok_or(CliError::MissingValue(option))?;
    let text = value
        .into_string()
        .map_err(|_| CliError::InvalidValue(option))?;
    if text.is_empty() {
        return Err(CliError::InvalidValue(option));
    }
    *slot = Some(text);
    Ok(())
}

fn only(mode: Mode) -> Args {
    Args {
        mode,
        config: None,
        scenario: None,
        enroll_token: None,
        proxy_auth: None,
        unlock_token: None,
        bundle: None,
        user: None,
        json: false,
        enrol: EnrolCliArgs::default(),
        relay: RelayCliArgs::default(),
        encrypt_key: None,
        password_file: None,
        etl: false,
        duration_secs: None,
        include_policy: false,
        no_redact_pii: false,
        signing_key_file: None,
        force_non_representative: false,
    }
}

fn set_mode(slot: &mut Option<Mode>, mode: Mode) -> Result<(), CliError> {
    if slot.replace(mode).is_some() {
        return Err(CliError::ConflictingModes);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_strs(args: &[&str]) -> Result<Args, CliError> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn console_and_service_modes() {
        assert_eq!(parse_strs(&["--console"]).unwrap(), only(Mode::Console));
        assert_eq!(
            parse_strs(&["--service", "--config", "C:\\x\\agent.toml"]).unwrap(),
            Args {
                config: Some(PathBuf::from("C:\\x\\agent.toml")),
                ..only(Mode::Service)
            }
        );
        assert_eq!(
            parse_strs(&["--config", "a.toml", "--console"])
                .unwrap()
                .config,
            Some(PathBuf::from("a.toml"))
        );
    }

    #[test]
    fn help_and_version_short_circuit() {
        assert_eq!(parse_strs(&["--help", "--bogus"]).unwrap().mode, Mode::Help);
        assert_eq!(parse_strs(&["-V"]).unwrap().mode, Mode::Version);
    }

    #[test]
    fn errors() {
        assert_eq!(parse_strs(&[]), Err(CliError::NoMode));
        assert_eq!(
            parse_strs(&["--console", "--service"]),
            Err(CliError::ConflictingModes)
        );
        assert_eq!(
            parse_strs(&["--console", "--console"]),
            Err(CliError::ConflictingModes)
        );
        assert_eq!(
            parse_strs(&["--console", "--config"]),
            Err(CliError::MissingValue("--config"))
        );
        assert_eq!(
            parse_strs(&["--config", "a", "--config", "b", "--console"]),
            Err(CliError::Duplicate("--config"))
        );
        assert_eq!(
            parse_strs(&["--console", "--config=a"]),
            Err(CliError::Unknown("--config=a".into()))
        );
    }

    #[test]
    fn stash_enroll_token_alone_and_never_echoed() {
        let args = parse_strs(&["--stash-enroll-token=abc-DEF_123"]).unwrap();
        assert_eq!(args.mode, Mode::StashToken);
        assert_eq!(args.enroll_token.as_ref().unwrap().expose(), "abc-DEF_123");
        assert!(!format!("{args:?}").contains("abc-DEF_123"));
        let secret = "s3cret-value";
        for (line, want) in [
            (
                vec![format!("--stash-enroll-token={secret}"), "--console".into()],
                CliError::WrongMode(STASH_FLAG),
            ),
            (
                vec!["--console".into(), format!("--stash-enroll-token={secret}")],
                CliError::WrongMode(STASH_FLAG),
            ),
            (
                vec![format!("--stash-enroll-token{secret}")],
                CliError::MissingValue(STASH_FLAG),
            ),
            (
                vec!["--stash-enroll-token".into()],
                CliError::MissingValue(STASH_FLAG),
            ),
            (
                vec![format!("--stash-enroll-token={secret} \"x")],
                CliError::BadToken,
            ),
            (vec!["--stash-enroll-token=".into()], CliError::BadToken),
        ] {
            let e = parse(line.iter().map(OsString::from)).unwrap_err();
            assert_eq!(e, want, "{line:?}");
            assert!(!e.to_string().contains(secret));
            assert!(!format!("{e:?}").contains(secret));
        }
        assert!(USAGE.contains("--stash-enroll-token"));
    }

    #[test]
    fn unlock_modes_alone_and_never_echoed() {
        let args = parse_strs(&["--unlock-stop=ABCDE-12345"]).unwrap();
        assert_eq!(args.mode, Mode::UnlockStop);
        assert_eq!(args.unlock_token.as_ref().unwrap().expose(), "ABCDE-12345");
        assert!(!format!("{args:?}").contains("ABCDE"));
        let args = parse_strs(&["--unlock-uninstall="]).unwrap();
        assert_eq!(args.mode, Mode::UnlockUninstall);
        assert_eq!(args.unlock_token.as_ref().unwrap().expose(), "");
        let secret = "SECRET-TOKEN";
        for (line, want) in [
            (
                vec![format!("--unlock-stop={secret}"), "--console".into()],
                CliError::WrongMode(UNLOCK_STOP_FLAG),
            ),
            (
                vec!["--console".into(), format!("--unlock-uninstall={secret}")],
                CliError::WrongMode(UNLOCK_UNINSTALL_FLAG),
            ),
            (
                vec![format!("--unlock-stop{secret}")],
                CliError::MissingValue(UNLOCK_STOP_FLAG),
            ),
            (
                vec![format!("--unlock-stop={secret}\"")],
                CliError::BadUnlockToken,
            ),
        ] {
            let e = parse(line.iter().map(OsString::from)).unwrap_err();
            assert_eq!(e, want, "{line:?}");
            assert!(!e.to_string().contains(secret));
            assert!(!format!("{e:?}").contains(secret));
        }
        assert!(USAGE.contains("--unlock-stop") && USAGE.contains("--unlock-uninstall"));
    }

    #[test]
    fn explain_requires_a_valid_singular_user_sid() {
        let parsed = parse_strs(&["--explain", "fixture.exe", "--user", "s-1-5-18"]).unwrap();
        assert_eq!(parsed.user.unwrap().as_str(), "S-1-5-18");
        for (line, expected) in [
            (
                vec!["--explain", "file", "--user"],
                CliError::MissingValue("--user"),
            ),
            (
                vec!["--explain", "file", "--user", "malformed"],
                CliError::BadUserSid,
            ),
            (
                vec![
                    "--explain",
                    "file",
                    "--user",
                    "S-1-5-18",
                    "--user",
                    "S-1-5-18",
                ],
                CliError::Duplicate("--user"),
            ),
            (
                vec!["--status", "--user", "S-1-5-18"],
                CliError::WrongMode("--user"),
            ),
        ] {
            assert_eq!(parse_strs(&line), Err(expected));
        }
    }

    #[test]
    fn decimal_explain_subjects_select_a_running_pid() {
        let pid = parse_strs(&["--explain", "00123", "--user", "S-1-5-18", "--json"]).unwrap();
        assert_eq!(pid.mode, Mode::ExplainPid(123));
        assert!(pid.bundle.is_none() && pid.json && pid.user.is_some());
        let file = parse_strs(&["--explain", "./123"]).unwrap();
        assert_eq!(file.mode, Mode::Explain);
        assert_eq!(file.bundle.as_deref(), Some(std::path::Path::new("./123")));
        for bad in ["0", "4294967296"] {
            assert_eq!(parse_strs(&["--explain", bad]), Err(CliError::BadPid));
        }
    }

    #[test]
    fn admin_modes() {
        assert_eq!(parse_strs(&["--status"]).unwrap(), only(Mode::Status));
        assert_eq!(
            parse_strs(&["--inventory-stats", "--json"]).unwrap(),
            Args {
                json: true,
                ..only(Mode::InventoryStats)
            }
        );
        assert_eq!(
            parse_strs(&["--inventory-stats", "--config", "a.toml"]),
            Err(CliError::WrongMode("--config"))
        );
        assert_eq!(
            parse_strs(&["--show-config", "--config", "a.toml"]).unwrap(),
            Args {
                config: Some(PathBuf::from("a.toml")),
                ..only(Mode::ShowConfig)
            }
        );
        assert_eq!(
            parse_strs(&["--support-bundle", "out"]).unwrap(),
            Args {
                bundle: Some(PathBuf::from("out")),
                ..only(Mode::SupportBundle)
            }
        );
        assert_eq!(
            parse_strs(&["--support-bundle"]),
            Err(CliError::MissingValue("--support-bundle"))
        );
        assert_eq!(
            parse_strs(&["--explain", "C:\\app.exe", "--json"]).unwrap(),
            Args {
                bundle: Some(PathBuf::from("C:\\app.exe")),
                json: true,
                ..only(Mode::Explain)
            }
        );
        assert_eq!(
            parse_strs(&["--explain"]),
            Err(CliError::MissingValue("--explain"))
        );
        assert_eq!(
            parse_strs(&["--show-config", "--json"]).unwrap(),
            Args {
                json: true,
                ..only(Mode::ShowConfig)
            }
        );
        assert_eq!(
            parse_strs(&["--support-bundle", "out", "--json"]),
            Err(CliError::WrongMode("--json"))
        );
        assert_eq!(
            parse_strs(&["--explain", "a.exe", "--json", "--json"]),
            Err(CliError::Duplicate("--json"))
        );
        assert_eq!(
            parse_strs(&["--policy-import", "bundle.bin"]).unwrap(),
            Args {
                bundle: Some(PathBuf::from("bundle.bin")),
                ..only(Mode::PolicyImport)
            }
        );
        assert_eq!(
            parse_strs(&["--policy-import"]),
            Err(CliError::MissingValue("--policy-import"))
        );
        assert_eq!(
            parse_strs(&["--status", "--console"]),
            Err(CliError::ConflictingModes)
        );
        assert_eq!(
            parse_strs(&["--status", "--scenario", "s.toml"]),
            Err(CliError::WrongMode("--scenario"))
        );
        for flag in [
            "--status",
            "--show-config",
            "--explain",
            "--policy-import",
            "--support-bundle",
        ] {
            assert!(USAGE.contains(flag));
        }
        assert_eq!(
            CliError::ConflictingModes.to_string(),
            "choose one mode only"
        );
    }

    #[test]
    fn seal_image_mode() {
        assert_eq!(
            parse_strs(&["--seal-image"]).unwrap(),
            only(Mode::SealImage)
        );
        assert_eq!(
            parse_strs(&["--seal-image", "--service"]),
            Err(CliError::ConflictingModes)
        );
        assert_eq!(
            parse_strs(&["--seal-image", "--config", "a.toml"]),
            Err(CliError::WrongMode("--config"))
        );
        assert_eq!(
            parse_strs(&["--seal-image", "--scenario", "s.toml"]),
            Err(CliError::WrongMode("--scenario"))
        );
        assert!(USAGE.contains("--seal-image"));
    }

    #[test]
    fn simulate_mode_and_scenario() {
        assert_eq!(parse_strs(&["--simulate"]).unwrap(), only(Mode::Simulate));
        let args = parse_strs(&["--scenario", "s.toml", "--simulate"]).unwrap();
        assert_eq!(args.mode, Mode::Simulate);
        assert_eq!(args.scenario, Some(PathBuf::from("s.toml")));
        assert_eq!(
            parse_strs(&["--console", "--scenario", "s.toml"]),
            Err(CliError::WrongMode("--scenario"))
        );
        assert_eq!(
            parse_strs(&["--simulate", "--config", "a.toml"]),
            Err(CliError::WrongMode("--config"))
        );
        assert_eq!(
            parse_strs(&["--simulate", "--service"]),
            Err(CliError::ConflictingModes)
        );
        assert_eq!(
            parse_strs(&["--simulate", "--scenario"]),
            Err(CliError::MissingValue("--scenario"))
        );
        assert_eq!(
            parse_strs(&["--simulate", "--scenario", "a", "--scenario", "b"]),
            Err(CliError::Duplicate("--scenario"))
        );
        assert!(USAGE.contains("--simulate") && USAGE.contains("--scenario"));
    }

    #[test]
    fn stash_proxy_auth_downgrade_and_installer_modes() {
        let args = parse_strs(&["--stash-proxy-auth=svc:super-secret"]).unwrap();
        assert_eq!(args.mode, Mode::StashProxyAuth);
        assert_eq!(args.proxy_auth.as_ref().unwrap().username(), "svc");
        assert_eq!(args.proxy_auth.as_ref().unwrap().password(), "super-secret");
        assert!(!format!("{args:?}").contains("super-secret"));
        assert!(!format!("{args:?}").contains("svc"));

        for bad in [
            "--stash-proxy-auth=nocolon",
            "--stash-proxy-auth=:emptyuser",
            "--stash-proxy-auth=emptypass:",
        ] {
            let err = parse_strs(&[bad]).unwrap_err();
            assert_eq!(err, CliError::BadProxyAuth);
            assert!(!err.to_string().contains("emptyuser"));
            assert!(!err.to_string().contains("emptypass"));
        }
        assert_eq!(
            parse_strs(&["--stash-proxy-auth=a:b", "--console"]),
            Err(CliError::WrongMode(STASH_PROXY_FLAG))
        );

        let dg = parse_strs(&["--unlock-downgrade=ABCDE-12345"]).unwrap();
        assert_eq!(dg.mode, Mode::UnlockDowngrade);
        assert_eq!(dg.unlock_token.as_ref().unwrap().expose(), "ABCDE-12345");
        assert!(!format!("{dg:?}").contains("ABCDE"));

        let ic = parse_strs(&["--import-config", r"C:\deploy\agent.toml"]).unwrap();
        assert_eq!(ic.mode, Mode::ImportConfig);
        assert_eq!(ic.bundle, Some(PathBuf::from(r"C:\deploy\agent.toml")));
        assert_eq!(
            parse_strs(&["--import-config"]),
            Err(CliError::MissingValue("--import-config"))
        );

        assert_eq!(
            parse_strs(&["--deregister-uninstall"]).unwrap(),
            only(Mode::DeregisterUninstall)
        );
        assert_eq!(
            parse_strs(&["--purge-data"]).unwrap(),
            only(Mode::PurgeData)
        );
        assert_eq!(
            parse_strs(&["--remove-native-policy"]).unwrap(),
            only(Mode::RemoveNativePolicy)
        );
        for flag in [
            "--stash-proxy-auth",
            "--unlock-downgrade",
            "--import-config",
            "--deregister-uninstall",
            "--purge-data",
            "--remove-native-policy",
            "--relay",
        ] {
            assert!(USAGE.contains(flag), "USAGE missing {flag}");
        }
    }

    #[test]
    fn relay_mode_parses_bind_and_upstreams() {
        let parsed = parse_strs(&[
            "--relay",
            "--bind",
            "127.0.0.1:8443",
            "--upstream",
            "palisade.example:443=127.0.0.1:9443",
            "--upstream",
            "[2001:db8::1]:8443=[::1]:9443",
        ])
        .unwrap();
        assert_eq!(parsed.mode, Mode::Relay);
        assert_eq!(parsed.relay.bind, Some("127.0.0.1:8443".parse().unwrap()));
        assert_eq!(parsed.relay.upstreams.len(), 2);
        assert_eq!(parsed.relay.upstreams[0].authority, "palisade.example:443");
        assert_eq!(
            parsed.relay.upstreams[0].connect_addr,
            "127.0.0.1:9443".parse().unwrap()
        );
        assert_eq!(parsed.relay.upstreams[1].authority, "[2001:db8::1]:8443");
        assert_eq!(
            parsed.relay.upstreams[1].connect_addr,
            "[::1]:9443".parse().unwrap()
        );

        assert_eq!(
            parse_strs(&["--relay", "--bind", "127.0.0.1:8443"]),
            Err(CliError::MissingValue("--upstream"))
        );
        assert_eq!(
            parse_strs(&["--relay", "--upstream", "bad-spec"]),
            Err(CliError::InvalidValue("--upstream"))
        );
        assert_eq!(
            parse_strs(&["--relay", "--upstream", "bad host:443=127.0.0.1:9443"]),
            Err(CliError::InvalidValue("--upstream"))
        );
        assert_eq!(
            parse_strs(&["--console", "--bind", "127.0.0.1:8443"]),
            Err(CliError::WrongMode("--bind"))
        );
    }

    #[test]
    fn selftest_e8_mode_and_force_flag() {
        let parsed = parse_strs(&[
            "--selftest-e8",
            "--json",
            "--signing-key-file",
            "e8.key",
            "--force-non-representative",
        ])
        .unwrap();
        assert_eq!(parsed.mode, Mode::SelftestE8);
        assert!(parsed.json);
        assert_eq!(parsed.signing_key_file, Some(PathBuf::from("e8.key")));
        assert!(parsed.force_non_representative);

        assert_eq!(
            parse_strs(&["--selftest", "--force-non-representative"]),
            Err(CliError::WrongMode("--force-non-representative"))
        );
        assert_eq!(
            parse_strs(&["--selftest", "--signing-key-file", "e8.key"]),
            Err(CliError::WrongMode("--signing-key-file"))
        );
    }

    #[test]
    fn diag_connectivity_mode_accepts_json_and_config_only() {
        let parsed =
            parse_strs(&["--diag-connectivity", "--json", "--config", "agent.toml"]).unwrap();
        assert_eq!(parsed.mode, Mode::DiagConnectivity);
        assert!(parsed.json);
        assert_eq!(parsed.config, Some(PathBuf::from("agent.toml")));
        assert_eq!(
            parse_strs(&["--diag-connectivity", "--console"]),
            Err(CliError::ConflictingModes)
        );
        assert_eq!(
            parse_strs(&["--diag-connectivity", "--server", "https://x"]),
            Err(CliError::WrongMode("--server"))
        );
        assert!(USAGE.contains("--diag-connectivity"));
    }
}
