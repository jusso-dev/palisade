//! Server communication (#223 enrolment, #62 check-in).
//!
//! - [`tls`]: the TLS client. The server is authenticated by pinned root
//!   keys, never the OS store, and the device key signs the client side.
//! - [`transport`]: bounded, pinned gRPC and HTTPS calls over direct or CONNECT routes.
//! - [`enrol`]: from a registration code and CA pin to a device identity,
//!   checking every part of the reply against the pin and the device key.
//! - [`identity`]: the sealed identity file.
//! - [`checkin`]: the check-in loop, with jitter and backoff, which
//!   delivers signed trust sets and policy bundles into the policy cache.
//! - [`events`]: event upload over the same mTLS client, the transport the
//!   event pipeline (#63) delivers through.
//! - [`repo`]: file repository sync (#64): identities uploaded once per
//!   content hash, and files sent on request when policy allows.
//!
//! Check-in, policy retrieval, events, inventory and push use typed HTTP/2 RPCs.
//! Unary calls fall back to authenticated HTTPS after ADR 0015 failures.
//! Repository POSTs share the device bandwidth budget and zstd negotiation.
//!
//! [`run`] drives it all: load the identity (or enrol if a code is
//! configured), then check in until stopped. [`subsystem::CommsSubsystem`] is
//! the subsystem.

#![forbid(unsafe_code)]

pub mod checkin;
mod clone_policy;
pub mod deregister;
pub mod diag;
pub mod enrol;
pub mod events;
pub mod identity;
#[cfg(any(windows, test))]
mod integrated_proxy;
pub mod inventory;
pub mod key_provider;
pub mod network;
mod push;
pub mod relay;
pub mod repo;
mod rpc;
pub mod subsystem;
#[cfg(any(windows, test))]
mod system_proxy;
pub mod tls;
pub mod transport;

#[cfg(test)]
pub(crate) mod tests;

use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use palisade_proto::comms::DeviceFacts;
use palisade_proto::events::{Name, Text, Timestamp};
use palisade_proto::pki::{PublicKey, SignedTrustSet, SkewTolerance, TrustAnchor, TrustSet};

use crate::policy_cache::{PolicyCache, Protector, SharedTrust};

use checkin::{CheckInContext, Round};
use enrol::{EnrolConfig, EnrolError};
use identity::{Identity, IdentityStore};
use transport::{Client, Endpoint, Proxy};

/// Explicit bootstrap inputs (#223) for callers such as the simulator:
/// `PALISADE_SERVER`, `PALISADE_REGCODE`, `PALISADE_CA_PIN`, and optionally
/// `PALISADE_PROXY`, `NO_PROXY` and `PALISADE_DATA_DIR`.
///
/// Returns `Ok(None)` when `PALISADE_SERVER` is absent.
/// Without `PALISADE_DATA_DIR` the identity goes to
/// `%ProgramData%\Palisade\data` on Windows, and to a fresh directory under
/// the system temp directory elsewhere, where nothing outlives the process
/// (development builds enrol on every start).
///
/// # Errors
///
/// A message for a value that is set but invalid. Nothing falls back to a
/// default when a value is wrong.
pub fn config_from_env(
    var: impl Fn(&str) -> Option<String>,
) -> Result<Option<CommsConfig>, String> {
    resolve_config(
        &var,
        false,
        &|_| Ok(None),
        &crate::config::AgentConfig::default(),
    )
}

/// Resume only an existing identity when bootstrap is absent. An explicit
/// offline install bypasses service and registry transport settings entirely.
pub(crate) fn host_config(
    config: &crate::config::AgentConfig,
    var: &impl Fn(&str) -> Option<String>,
    installed: &impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<Option<CommsConfig>, String> {
    if config.offline {
        return Ok(None);
    }
    let resume = cfg!(windows)
        || var("PALISADE_DATA_DIR").is_some()
        || installed("PALISADE_DATA_DIR")?.is_some();
    resolve_config(var, resume, installed, config)
}

fn resolve_config(
    var: &impl Fn(&str) -> Option<String>,
    resume_enrolled: bool,
    installed: &impl Fn(&str) -> Result<Option<String>, String>,
    config: &crate::config::AgentConfig,
) -> Result<Option<CommsConfig>, String> {
    let setting = |name: &str| {
        let live = if name == "NO_PROXY" {
            var(name).or_else(|| var("no_proxy"))
        } else {
            var(name)
        };
        live.map_or_else(|| installed(name), |value| Ok(Some(value)))
    };
    let resolve_pin = || -> Result<Option<String>, String> {
        if let Some(pin) = var("PALISADE_CA_PIN") {
            return Ok(Some(pin));
        }
        if let Some(pin) = installed("PALISADE_CA_PIN")? {
            return Ok(Some(pin));
        }
        installed("CaPin")
    };
    let bootstrap = match var("PALISADE_SERVER") {
        Some(server) => {
            let endpoint = Endpoint::parse(&server).map_err(|e| format!("PALISADE_SERVER: {e}"))?;
            let pin = resolve_pin()?
                .ok_or_else(|| "PALISADE_CA_PIN is required with PALISADE_SERVER".to_owned())?;
            Some((endpoint, enrol::parse_pin(&pin)?))
        }
        None => {
            let installed_bootstrap = match installed("ServerUrl")? {
                Some(server) => match resolve_pin()? {
                    Some(pin) => Some((
                        Endpoint::parse(&server).map_err(|e| format!("ServerUrl: {e}"))?,
                        enrol::parse_pin(&pin)?,
                    )),
                    None => {
                        tracing::warn!(
                            event = "enrol.no_ca_pin",
                            "a server is set but no CA pin; unless this device is enrolled already, \
                             it cannot enrol (install with CA_PIN)"
                        );
                        None
                    }
                },
                None => None,
            };
            if installed_bootstrap.is_none() && !resume_enrolled {
                return Ok(None);
            }
            installed_bootstrap
        }
    };
    let data_dir = resolve_data_dir(setting("PALISADE_DATA_DIR")?, var)?;
    if bootstrap.is_none()
        && !data_dir
            .join(identity::IDENTITY_FILE)
            .try_exists()
            .map_err(|e| format!("cannot inspect the device identity: {e}"))?
    {
        return Ok(None);
    }
    let raw_proxy = match setting("PALISADE_PROXY")? {
        Some(p) => Some(p),
        None => installed("Proxy")?.filter(|p| p.starts_with("http://")),
    };
    let proxy = raw_proxy.map(|p| Proxy::parse(&p)).transpose()?;
    let no_proxy: Vec<String> = setting("NO_PROXY")?
        .map(|v| v.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    let crypto_profile = setting("PALISADE_CRYPTO_PROFILE")?
        .map(|v| v.parse::<tls::CryptoProfile>())
        .transpose()?
        .unwrap_or(config.crypto.profile);
    let trust_mode = setting("PALISADE_TRANSPORT_TRUST")?
        .map(|v| v.parse::<tls::TrustMode>())
        .transpose()?
        .unwrap_or(config.transport.trust);
    let require_hardware_key = match setting("PALISADE_REQUIRE_HARDWARE_KEY")?.as_deref() {
        None | Some("false" | "0") => false,
        Some("true" | "1") => true,
        Some(_) => {
            return Err("PALISADE_REQUIRE_HARDWARE_KEY: expected `true` or `false`".to_owned());
        }
    };
    let enrol = bootstrap.as_ref().and_then(|(server, ca_pin)| {
        let code = var("PALISADE_REGCODE")?;
        Some(EnrolConfig {
            proxy: proxy
                .clone()
                .filter(|_| !transport::bypasses(&no_proxy, &server.host)),
            server: server.clone(),
            code,
            ca_pin: *ca_pin,
            no_proxy: no_proxy.clone(),
            crypto_profile,
            trust_mode,
            require_hardware_key,
        })
    });
    Ok(Some(CommsConfig {
        data_dir,
        enrol,
        bootstrap,
        proxy,
        no_proxy,
        crypto_profile,
        trust_mode,
        require_hardware_key,
    }))
}

/// Where the device identity (and the break-glass state, #222) lives:
/// The explicit process setting wins. Windows then checks the live service's
/// store path and the migrated install setting before using ProgramData.
/// Other platforms default to a process-specific temporary directory.
///
/// # Errors
///
/// An unreadable or empty store location, or a relative path on Windows.
pub fn data_dir(var: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    let dir = match var("PALISADE_DATA_DIR") {
        Some(dir) => Some(dir),
        None => installed_transport("PALISADE_DATA_DIR")?,
    };
    resolve_data_dir(dir, &var)
}

fn resolve_data_dir(
    custom: Option<String>,
    var: &impl Fn(&str) -> Option<String>,
) -> Result<PathBuf, String> {
    Ok(match custom {
        Some(d) if !d.is_empty() && (!cfg!(windows) || std::path::Path::new(&d).is_absolute()) => {
            PathBuf::from(d)
        }
        Some(_) => return Err("PALISADE_DATA_DIR must be an absolute path".into()),
        None if cfg!(windows) => {
            crate::config::install_path(var("ProgramData").as_deref().map(std::ffi::OsStr::new))
                .map_err(|e| e.to_string())?
                .parent()
                .map(|p| p.join("data"))
                .ok_or_else(|| "no data directory".to_owned())?
        }
        None => std::env::temp_dir().join(format!("palisade-agent-{}", std::process::id())),
    })
}

// SCM passes the agent its own Environment. Watchdog, recovery and installer
// commands run separately, so they must look up the same store location.
#[cfg(windows)]
pub(crate) fn installed_transport(name: &str) -> Result<Option<String>, String> {
    read_installed_transport(&crate::platform::windows::WindowsRegistry, name)
}

#[cfg(any(windows, test))]
fn read_installed_transport(
    registry: &dyn palisade_core::platform::Registry,
    name: &str,
) -> Result<Option<String>, String> {
    use palisade_core::platform::{Hive, RegistryValue};

    if name == "PALISADE_DATA_DIR" {
        let block = registry
            .value(
                Hive::LocalMachine,
                r"SYSTEM\CurrentControlSet\Services\PalisadeAgent",
                "Environment",
            )
            .map_err(|e| e.to_string())?;
        match block {
            Some(RegistryValue::MultiString(entries)) => {
                let mut dirs = entries
                    .iter()
                    .filter_map(|entry| entry.split_once('='))
                    .filter(|(key, _)| key.eq_ignore_ascii_case(name));
                if let Some((_, dir)) = dirs.next() {
                    if dirs.next().is_some() {
                        return Err("duplicate PALISADE_DATA_DIR in service Environment".into());
                    }
                    return Ok(Some(dir.to_owned()));
                }
            }
            None => {}
            _ => return Err("invalid service Environment type".into()),
        }
    }
    match registry
        .value(Hive::LocalMachine, crate::bootstrap::SETTINGS_KEY, name)
        .map_err(|e| e.to_string())?
    {
        Some(RegistryValue::String(value)) => Ok((!value.is_empty()).then_some(value)),
        None => Ok(None),
        _ => Err(format!("invalid installed {name} type")),
    }
}

#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn installed_transport(_: &str) -> Result<Option<String>, String> {
    Ok(None)
}

/// What the comms subsystem is configured with.
#[derive(Debug, Clone, Default)]
pub struct CommsConfig {
    /// Where the identity file lives.
    pub data_dir: PathBuf,
    /// Enrolment settings, used only while the device is not enrolled.
    pub enrol: Option<EnrolConfig>,
    /// Install-time `(server, ca_pin)` used with a DPAPI-stashed enrolment
    /// token (`enroll.token.dpapi`) when `PALISADE_REGCODE` is unset (#57).
    pub bootstrap: Option<(Endpoint, palisade_proto::events::Sha256Hex)>,
    /// An explicit proxy for check-in, if any.
    pub proxy: Option<Proxy>,
    /// Hosts that bypass the proxy.
    pub no_proxy: Vec<String>,
    /// TLS cipher suite & key exchange profile (`default` | `asd-strict`, #223).
    pub crypto_profile: tls::CryptoProfile,
    /// Server certificate trust mode (`pinned` | `pinned+os`, #223).
    pub trust_mode: tls::TrustMode,
    /// Refuse to fall back to software keys when hardware TPM 2.0 protection is unavailable (#223).
    pub require_hardware_key: bool,
}

/// Why [`load_or_enrol`] or [`context`] could not produce a check-in context.
#[derive(Debug)]
pub enum StartError {
    /// Not enrolled, and no enrolment settings.
    NotEnrolled,
    /// Enrolment did not complete.
    Enrol(EnrolError),
    /// The identity file could not be read or written.
    Identity(std::io::Error),
    /// The stored identity is inconsistent.
    BadIdentity(String),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotEnrolled => {
                f.write_str("the device is not enrolled and no registration code is configured")
            }
            Self::Enrol(e) => e.fmt(f),
            Self::Identity(e) => write!(f, "the device identity file: {e}"),
            Self::BadIdentity(e) => write!(f, "the device identity is inconsistent: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Hardware and network identity facts reported at enrolment and check-in (#57, #223).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceHardwareFacts {
    /// Windows hardware-configuration UUID (`SYSTEM\HardwareConfig\LastConfig`
    /// or `HwProfileGuid`), reported in the wire `smbios_uuid` field without
    /// requiring unsafe WMI/SMBIOS kernel-table FFI.
    pub smbios_uuid: Option<Text<64>>,
    /// Hardware serial or motherboard product identifier.
    pub serial: Option<Text<128>>,
    /// Active (`IfOperStatusUp`) non-loopback hardware MAC addresses (`aa:bb:cc:dd:ee:ff`).
    pub macs:
        palisade_proto::events::BoundedVec<Text<17>, { palisade_proto::comms::MAX_ADDRESSES }>,
}

/// Collects the Windows hardware-configuration UUID, BIOS serial, and active
/// MAC addresses from the OS (using `registry` when provided so tests can
/// exercise it portably) (#57, #223).
#[must_use]
pub fn collect_hardware_facts(
    registry: Option<&dyn palisade_core::platform::Registry>,
) -> DeviceHardwareFacts {
    use palisade_core::platform::{Hive, RegistryValue};

    let read_reg = |subkey: &str, name: &str| -> Option<String> {
        let reg = registry?;
        match reg.value(Hive::LocalMachine, subkey, name).ok()? {
            Some(RegistryValue::String(s)) => {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            _ => None,
        }
    };
    let smbios_uuid = read_reg(r"SYSTEM\HardwareConfig", "LastConfig")
        .or_else(|| {
            read_reg(
                r"SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001",
                "HwProfileGuid",
            )
        })
        .map(|s| s.trim_matches(['{', '}']).to_ascii_lowercase())
        .and_then(|s| Text::new(s).ok());
    let serial = read_reg(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemSerialNumber")
        .or_else(|| read_reg(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardSerialNumber"))
        .or_else(|| read_reg(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName"))
        .and_then(|s| Text::new(s).ok());
    #[cfg(windows)]
    let raw_macs = crate::ffi::network::adapter_macs();
    #[cfg(not(windows))]
    let raw_macs: Vec<String> = Vec::new();
    let macs_vec: Vec<Text<17>> = raw_macs
        .into_iter()
        .filter_map(|m| Text::new(m).ok())
        .take(palisade_proto::comms::MAX_ADDRESSES)
        .collect();
    let macs = palisade_proto::events::BoundedVec::new(macs_vec).unwrap_or_default();
    DeviceHardwareFacts {
        smbios_uuid,
        serial,
        macs,
    }
}

/// Collects hardware facts from the running platform (#57, #223).
#[must_use]
pub fn platform_hardware_facts() -> DeviceHardwareFacts {
    #[cfg(windows)]
    {
        collect_hardware_facts(Some(&crate::platform::windows::WindowsRegistry))
    }
    #[cfg(not(windows))]
    {
        collect_hardware_facts(None)
    }
}

/// The facts the agent reports at enrolment, enriched with OS build, DNS
/// domain/FQDN, hardware UUID/serial, MAC addresses and Windows Server roles
/// (#57, #68, #223).
#[must_use]
pub fn device_facts_for_platform(
    hostname: &str,
    roles: &[palisade_proto::comms::ServerRole],
    env: &dyn palisade_core::platform::Environment,
    hw: &DeviceHardwareFacts,
) -> Option<DeviceFacts> {
    let mut facts = device_facts_with_roles(hostname, roles)?;
    if let Ok(os_ver) = env.os_version() {
        facts.os_build = Text::new(os_ver.to_string()).ok();
    }
    if let Ok(Some(domain)) = env.domain()
        && !domain.trim().is_empty()
    {
        let domain = domain.trim();
        facts.domain = Text::new(domain).ok();
        facts.fqdn = format!("{hostname}.{domain}")
            .parse::<palisade_proto::events::DnsName>()
            .ok();
    }
    facts.smbios_uuid = hw.smbios_uuid.clone();
    facts.serial = hw.serial.clone();
    facts.macs = hw.macs.clone();
    Some(facts)
}

/// The facts the agent reports at enrolment. Development builds report
/// what they can; the platform layer fills in the rest (#60, #68).
#[must_use]
pub fn device_facts(hostname: &str) -> Option<DeviceFacts> {
    device_facts_with_roles(hostname, &[])
}

/// The facts the agent reports at enrolment, including detected Windows Server
/// roles (#68).
#[must_use]
pub fn device_facts_with_roles(
    hostname: &str,
    roles: &[palisade_proto::comms::ServerRole],
) -> Option<DeviceFacts> {
    let server_roles = palisade_proto::events::BoundedVec::new(
        roles
            .iter()
            .copied()
            .take(palisade_proto::comms::MAX_SERVER_ROLES)
            .collect(),
    )
    .ok()?;
    Some(DeviceFacts {
        hostname: Text::new(hostname).ok()?,
        fqdn: None,
        os: Name::new(std::env::consts::OS).ok()?,
        os_build: None,
        arch: Text::new(std::env::consts::ARCH).ok(),
        smbios_uuid: None,
        serial: None,
        macs: palisade_proto::events::BoundedVec::default(),
        domain: None,
        agent_version: Text::new(env!("CARGO_PKG_VERSION")).ok()?,
        server_roles,
    })
}

/// Loads the identity, or enrols if there is none and enrolment is
/// configured. Returns the identity.
///
/// # Errors
///
/// [`StartError`].
pub async fn load_or_enrol(
    config: &CommsConfig,
    protector: Box<dyn Protector>,
    facts: DeviceFacts,
    now: Timestamp,
) -> Result<(Identity, IdentityStore), StartError> {
    let store = IdentityStore::new(&config.data_dir, protector);
    let provider = key_provider::PlatformKeyProvider {
        require_hardware: config.require_hardware_key
            || config
                .enrol
                .as_ref()
                .is_some_and(|enrol| enrol.require_hardware_key),
    };
    load_or_enrol_with_store(config, store, facts, now, &provider).await
}

/// Candidate directories where MSI / bootstrap custom actions stash
/// DPAPI-protected enrolment and proxy secrets: `data_dir` itself plus its
/// parent when `data_dir` is the default `...\Palisade\data` subdirectory (#57).
fn bootstrap_dirs(data_dir: &std::path::Path) -> Vec<PathBuf> {
    let mut dirs = vec![data_dir.to_path_buf()];
    if data_dir.file_name().is_some_and(|n| n == "data")
        && let Some(parent) = data_dir.parent()
    {
        dirs.push(parent.to_path_buf());
    }
    dirs
}

fn load_bootstrap_token(
    protector: &dyn Protector,
    data_dir: &std::path::Path,
) -> std::io::Result<Option<crate::bootstrap::EnrollToken>> {
    for dir in bootstrap_dirs(data_dir) {
        if let Some(tok) = crate::bootstrap::load_token(protector, &dir)? {
            return Ok(Some(tok));
        }
    }
    Ok(None)
}

fn consume_bootstrap_tokens(data_dir: &std::path::Path) {
    for dir in bootstrap_dirs(data_dir) {
        if let Err(error) = crate::bootstrap::consume_token(&dir) {
            tracing::warn!(%error, dir = %dir.display(), "could not delete consumed enrolment token file");
        }
    }
}

fn load_bootstrap_proxy_credentials(
    protector: &dyn Protector,
    data_dir: &std::path::Path,
) -> std::io::Result<Option<crate::bootstrap::ProxyCredentials>> {
    for dir in bootstrap_dirs(data_dir) {
        if let Some(creds) = crate::bootstrap::load_proxy_credentials(protector, &dir)? {
            return Ok(Some(creds));
        }
    }
    Ok(None)
}

async fn load_or_enrol_with_store(
    config: &CommsConfig,
    store: IdentityStore,
    facts: DeviceFacts,
    now: Timestamp,
    provider: &dyn key_provider::DeviceKeyProvider,
) -> Result<(Identity, IdentityStore), StartError> {
    let origin = store.image_origin();
    // Service startup and standalone --enrol can race on a clone's first boot.
    // Serialise the claim before either process can consume its registration code.
    let _claim = if matches!(
        &origin,
        Ok(Some(palisade_proto::comms::ImageOrigin::Template(_)))
    ) {
        let dir = config.data_dir.clone();
        Some(
            tokio::task::spawn_blocking(move || {
                std::fs::create_dir_all(&dir)?;
                crate::policy_cache::store::exclusive(&dir, "clone-enrol.lock")
            })
            .await
            .map_err(|e| StartError::Identity(std::io::Error::other(e)))?
            .map_err(StartError::Identity)?,
        )
    } else {
        None
    };
    if let Some(identity) = store
        .prepare_enrol_with_provider(provider)
        .map_err(StartError::Identity)?
    {
        store.finish_enrol().map_err(StartError::Identity)?;
        consume_bootstrap_tokens(&config.data_dir);
        return Ok((identity, store));
    }
    let mut enrol = match config.enrol.clone() {
        Some(e) => e,
        None => {
            let (server, ca_pin) = config.bootstrap.clone().ok_or(StartError::NotEnrolled)?;
            let token = load_bootstrap_token(store.protector.as_ref(), &config.data_dir)
                .map_err(StartError::Identity)?
                .ok_or(StartError::NotEnrolled)?;
            EnrolConfig {
                proxy: config
                    .proxy
                    .clone()
                    .filter(|_| !transport::bypasses(&config.no_proxy, &server.host)),
                server,
                code: token.expose().to_owned(),
                ca_pin,
                no_proxy: config.no_proxy.clone(),
                crypto_profile: config.crypto_profile,
                trust_mode: config.trust_mode,
                require_hardware_key: config.require_hardware_key,
            }
        }
    };
    if let Some(proxy) = enrol.proxy.as_mut()
        && proxy.authorization.is_none()
        && let Ok(Some(creds)) =
            load_bootstrap_proxy_credentials(store.protector.as_ref(), &config.data_dir)
    {
        proxy.with_basic_auth(&creds);
    }
    let origin = origin.map_err(StartError::Identity)?;
    let (mut identity, material, head) =
        enrol::enrol_with_policy_head(&enrol, facts, now, provider, origin)
            .await
            .map_err(StartError::Enrol)?;
    let template = match origin {
        Some(palisade_proto::comms::ImageOrigin::Template(id)) => Some(id),
        _ => None,
    };
    if template.is_some() {
        identity.clone_policy = Some(identity::ClonePolicy { head });
        if let Err(err) =
            clone_policy::reserve(&config.data_dir, identity.device, store.protector.as_ref())
        {
            if let Some(handle) = material.hardware_handle() {
                let _ = provider.delete(handle);
            }
            return Err(StartError::Identity(err));
        }
    }
    if let Err(err) = store.save_material(&identity, &material) {
        if let Some(handle) = material.hardware_handle() {
            let _ = provider.delete(handle);
        }
        return Err(StartError::Identity(err));
    }
    // Persist issuance before the optional fetch. A crash leaves the same
    // credential and an emergency cache that can recover at normal check-in.
    if let Some(template) = template
        && let Err(error) = clone_policy::seed(config, &identity, template, &store, now).await
    {
        tracing::warn!(%error, "policy seed unavailable; preserving the issued clone identity");
    }
    store.finish_enrol().map_err(StartError::Identity)?;
    consume_bootstrap_tokens(&config.data_dir);
    tracing::info!(
        event = "enrol.succeeded",
        device = %identity.device.0,
        tenant = %identity.tenant.0,
        key_protection = ?identity.key_protection,
        "the device enrolled"
    );
    Ok((identity, store))
}

/// The trust anchor and current trust set from a stored identity.
///
/// # Errors
///
/// [`StartError::BadIdentity`] if the stored root or trust set does not
/// verify, which only tampering or a bug can cause.
pub fn anchor_of(
    identity: &Identity,
    now: Timestamp,
) -> Result<(TrustAnchor, TrustSet), StartError> {
    let root = PublicKey::from_spki_der(&identity.root_key)
        .map_err(|e| StartError::BadIdentity(e.to_string()))?;
    // The machine-sealed predecessor was verified before it was superseded.
    // It authenticates a successor signed by a delegated key, even after the
    // signer expires. New network updates always use current trusted time.
    let (anchor, verified_at) = match &identity.previous_trust {
        Some(previous) => {
            let envelope = SignedTrustSet::decode(previous.envelope.as_bytes())
                .map_err(|e| StartError::BadIdentity(e.to_string()))?;
            let set = TrustSet::decode(envelope.payload())
                .map_err(|e| StartError::BadIdentity(e.to_string()))?;
            (
                TrustAnchor::with_current(root, set, SkewTolerance::DEFAULT),
                now.min(previous.replaced_at),
            )
        }
        None => (TrustAnchor::new(root, SkewTolerance::DEFAULT), now),
    };
    let mut anchor = anchor.map_err(|e| StartError::BadIdentity(e.to_string()))?;
    let set = anchor
        .accept(&identity.trust_set, verified_at)
        .map_err(|e| StartError::BadIdentity(format!("the stored trust set: {e}")))?
        .clone();
    Ok((anchor, set))
}

/// The check-in context for `identity`: an mTLS client pinned to the trust
/// set's server pins, the trust anchor, and the cache.
///
/// # Errors
///
/// [`StartError::BadIdentity`].
pub fn context(
    identity: &Identity,
    store: IdentityStore,
    config: &CommsConfig,
    trust: Option<SharedTrust>,
    cache: Option<Arc<PolicyCache>>,
    now: Timestamp,
) -> Result<CheckInContext, StartError> {
    context_with_environment(
        identity,
        store,
        config,
        trust,
        cache,
        now,
        Box::new(crate::platform::StdEnvironment::for_check_in()),
    )
}

fn enrolled_client(
    identity: &Identity,
    config: &CommsConfig,
    trust: SharedTrust,
) -> Result<(Client, tls::SharedClientIdentity), StartError> {
    let endpoint = Endpoint::parse(&identity.checkin_url).map_err(StartError::BadIdentity)?;
    let shared_cert =
        tls::SharedClientIdentity::new_device(identity.chain.clone(), identity.key.clone());
    let tls_opts = tls::TlsOptions {
        crypto_profile: config.crypto_profile,
        trust_mode: config.trust_mode,
        os_roots: None,
    };
    let tls = tls::enrolled_config_with_options(trust, shared_cert.clone(), &tls_opts)
        .map_err(StartError::BadIdentity)?;
    Ok((
        Client::new(endpoint, tls, config.proxy.clone()).with_bypass(config.no_proxy.clone()),
        shared_cert,
    ))
}

fn context_with_environment(
    identity: &Identity,
    store: IdentityStore,
    config: &CommsConfig,
    trust: Option<SharedTrust>,
    cache: Option<Arc<PolicyCache>>,
    now: Timestamp,
    environment: Box<dyn palisade_core::platform::Environment + Send + Sync>,
) -> Result<CheckInContext, StartError> {
    let (anchor, set) = anchor_of(identity, now)?;
    let trust = match trust {
        Some(t) => {
            t.store(Arc::new(set));
            t
        }
        None => Arc::new(ArcSwap::from_pointee(set)),
    };
    let mut effective_config = config.clone();
    if let Some(proxy) = effective_config.proxy.as_mut()
        && proxy.authorization.is_none()
        && let Ok(Some(creds)) =
            load_bootstrap_proxy_credentials(store.protector.as_ref(), &config.data_dir)
    {
        proxy.with_basic_auth(&creds);
    }
    let (client, shared_cert) = enrolled_client(identity, &effective_config, trust.clone())?;
    let store = Arc::new(store);
    let renew_store = Arc::clone(&store);
    let replay_store = Arc::clone(&store);
    let replay_path = config.data_dir.join("command-replay.bin");
    let mut command_replay = palisade_proto::comms::commands::CommandReplayCache::new();
    if let Ok(raw) = std::fs::read(&replay_path)
        && let Ok(plain) = replay_store
            .protector
            .unprotect(&raw, b"palisade-command-replay-v1")
        && let Ok(snap) = serde_json::from_slice(&plain)
    {
        command_replay.restore(snap, now);
    }
    let hardware_facts = platform_hardware_facts();
    let mut previous_trust = identity.trust_set.clone();
    let origin = store.image_origin().unwrap_or_else(|e| {
        tracing::warn!(error=%e,"cannot read clone provenance");
        None
    });
    let client =
        client
            .with_image_origin(origin)
            .with_event_owner(crate::pipeline::core::EventOwner {
                tenant: identity.tenant,
                device: identity.device,
            });
    Ok(CheckInContext {
        client,
        anchor,
        trust,
        cache,
        on_trust: Box::new(move |envelope, now| {
            store.update_trust_set(&previous_trust, envelope, now)?;
            previous_trust = envelope.to_vec();
            Ok(())
        }),
        environment,
        clock_skew: false,
        certificate_generation: 0,
        started: std::time::Instant::now(),
        mode: None,
        repo: repo::fileid_lib_version().map(|lib| {
            repo::RepoSync::new(
                repo::Outbox::new(lib),
                repo::policy::FileUploadPolicy::from_signed(None),
                Box::new(repo::NoFiles) as Box<dyn repo::FileAccess>,
            )
        }),
        pending_repo_commands: Vec::new(),
        inventory: None,
        pending_inventory_pull: None,
        inventory_worker: None,
        last_identity_sync: None,
        last_inventory_sync: None,
        last_hits_sync: None,
        metered: checkin::cellular,
        health: None,
        device_id: Some(identity.device),
        tenant_id: Some(identity.tenant),
        network_monitor: Some(Arc::new(network::PlatformNetworkMonitor::new(Arc::new(
            crate::platform::StdEnvironment::for_check_in(),
        )))),
        command_replay,
        on_replay_save: Some(Box::new(move |cache, now| {
            let bytes = serde_json::to_vec(&cache.snapshot(now))
                .map_err(|e| format!("serialize replay cache: {e}"))?;
            let sealed = replay_store
                .protector
                .protect(&bytes, b"palisade-command-replay-v1")
                .map_err(|e| format!("seal replay cache: {e}"))?;
            let tmp = replay_path.with_extension("tmp");
            std::fs::write(&tmp, sealed).map_err(|e| format!("write replay temp file: {e}"))?;
            std::fs::rename(&tmp, &replay_path).map_err(|e| format!("rename replay file: {e}"))?;
            Ok(())
        })),
        on_offline_change: None,
        on_command: None,
        on_push_state: None,
        on_endpoint_change: None,
        on_round_success: None,
        hardware_facts,
        last_successful_checkin: None,
        deferred_policy: None,
        pending_emergency_refresh: false,
        pending_rapid_duration_s: None,
        pending_force_checkin: false,
        force_renew: false,
        current_leaf_der: identity.chain.first().cloned(),
        client_cert: Some(shared_cert),
        pending_key: identity.pending_key.clone(),
        key_provider: Arc::new(key_provider::PlatformKeyProvider {
            require_hardware: config.require_hardware_key
                || identity.key_protection == palisade_proto::comms::KeyProtection::Hardware,
        }),
        current_hardware_handle: identity.hardware_handle.clone(),
        renewal_store: renew_store.clone(),
        on_renewed: Some(Box::new(move |chain, material| {
            renew_store.update_certificate(chain, material)
        })),
        guard: None,
        on_server_time: None,
        pending_revocation_acks: Vec::new(),
        pending_cli_lockout_reset_ack: None,
        pending_release_nonce_ack: None,
        last_health_sent: None,
        class_modes: false,
        force_full_health: false,
        role_detector: Arc::new(crate::profile::PlatformServerRoleDetector),
        update: None,
    })
}

async fn interface_nudges(
    mut changes: tokio::sync::watch::Receiver<()>,
    nudge: Arc<tokio::sync::Notify>,
    network_changed: impl Fn(),
) {
    let mut next = tokio::time::Instant::now();
    while changes.changed().await.is_ok() {
        tokio::time::sleep_until(next).await;
        changes.borrow_and_update();
        network_changed();
        nudge.notify_one();
        next = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    }
}

/// Checks in until `stop` resolves, sleeping between rounds. `now` gives
/// trusted time. A `nudge` cuts the wait after a successful round short for
/// a priority check-in (#67: health got worse), at most once per
/// [`checkin::MIN_NUDGE_GAP`]. It never shortens the backoff or
/// `Retry-After` wait after a failed round; a nudge that arrives then is
/// kept for the wait after the next successful round.
pub async fn run(
    mut ctx: CheckInContext,
    now: impl Fn() -> Timestamp,
    stop: impl std::future::Future<Output = ()>,
    nudge: Option<Arc<tokio::sync::Notify>>,
) -> Round {
    ctx.inventory_worker = Some(tokio::task::JoinSet::new());
    let nudge = nudge.unwrap_or_default();
    let mut interface_watch = tokio::task::JoinSet::new();
    if let Some(monitor) = ctx.network_monitor.clone() {
        match monitor.subscribe() {
            Ok(subscription) => {
                let nudge = nudge.clone();
                let client = ctx.client.clone();
                interface_watch.spawn(async move {
                    let network::NetworkSubscription { changes, .. } = subscription;
                    interface_nudges(changes, nudge, || {
                        let location = monitor.location();
                        tracing::info!(
                            event = "comms.network_changed",
                            network_location = location.as_str(),
                            "network interface changed; re-evaluating endpoints and checking in"
                        );
                        client.network_changed();
                    })
                    .await;
                });
            }
            Err(error) => tracing::warn!(%error, "interface-change notifications unavailable"),
        }
    }
    tokio::pin!(stop);
    let mut interval = checkin::DEFAULT_INTERVAL;
    let mut streams = tokio::task::JoinSet::new();
    let mut stream_trust = None;
    let rapid = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut rapid_until = None;
    let mut failures = 0u32;
    loop {
        let round = ctx.round(now()).await;
        if let Some(cb) = &ctx.on_endpoint_change {
            cb(ctx.client.active_endpoint());
        }
        let nudgeable = matches!(round, Round::Ok { .. });
        if nudgeable && let Some(cb) = &ctx.on_round_success {
            cb(now());
        }
        if nudgeable {
            let wanted = (ctx.client.supports_push()
                && ctx.settings().is_none_or(|s| s.push_enabled))
            .then(|| (ctx.anchor.trust_version(), ctx.certificate_generation));
            if wanted != stream_trust {
                streams.shutdown().await;
                if let Some(cb) = &ctx.on_push_state {
                    cb(false);
                }
                if wanted.is_some() {
                    streams.spawn(push::listen(
                        ctx.client.clone(),
                        ctx.cache.clone(),
                        nudge.clone(),
                        rapid.clone(),
                        ctx.on_push_state.clone(),
                    ));
                }
                stream_trust = wanted;
            }
        }
        if let Some(duration_s) = ctx.pending_rapid_duration_s.take() {
            rapid_until = Some(
                tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(duration_s)),
            );
        }
        if rapid.swap(false, std::sync::atomic::Ordering::AcqRel) {
            rapid_until = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(300));
        }
        if ctx.pending_force_checkin {
            ctx.pending_force_checkin = false;
            nudge.notify_one();
        }

        let wait = match &round {
            Round::Ok { interval: i, .. } => {
                if let Some(cb) = &ctx.on_offline_change {
                    cb(None);
                }
                failures = 0;
                interval = *i;
                if rapid_until.is_some_and(|until| until > tokio::time::Instant::now()) {
                    std::time::Duration::from_secs(5)
                } else {
                    checkin::jittered(
                        interval,
                        checkin::random_unit(),
                        ctx.settings().map_or(20, |s| s.jitter_pct),
                    )
                }
            }
            Round::Retry { reason, after } => {
                tracing::warn!(reason, failures, "check-in failed");
                if let Some(cb) = &ctx.on_offline_change {
                    cb(ctx.offline_exceeded());
                }
                let backoff = checkin::backoff(failures, interval, checkin::random_unit());
                failures = failures.saturating_add(1);
                after.map_or(backoff, |a| a.max(backoff))
            }
            Round::Rejected => return round,
        };
        let sleep = tokio::time::sleep(wait);
        tokio::pin!(sleep);
        tokio::select! {
            () = &mut sleep => {}
            () = async {
                nudge.notified().await;
                // Never more often than the gap, so a flapping subsystem
                // cannot turn check-ins into a flood.
                tokio::time::sleep(checkin::MIN_NUDGE_GAP).await;
            }, if nudgeable => {}
            () = &mut stop => return round,
        }
    }
}
