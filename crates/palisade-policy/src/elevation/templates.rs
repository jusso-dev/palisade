//! Developer rule templates and brokered developer tasks (#169), for the
//! #171 template pack.
//!
//! The catalogues name generic families only; a tenant maps each family to
//! signers (publisher + product) before the templates match anything.

use core::fmt;

use serde::{Deserialize, Serialize};

use super::builtin_profiles::DRIVER_DEV_GROUP;
use super::rules::{
    AppMatcher, BlocklistExceptionHook, Catalogue, Catalogues, ChildFallback, ChildPolicy,
    ChildRule, DevElevationRule, ElevationMode, RuleTarget,
};
use crate::model::ElevationAuth;

/// Catalogue of processes an IDE starts to host its debugger.
pub const DEBUGGER_HOSTS: &str = "debugger_hosts";
/// Catalogue of build engines an IDE starts.
pub const BUILD_ENGINE: &str = "build_engine";
/// Catalogue of stand-alone user-mode and kernel debuggers.
pub const STANDALONE_DEBUGGERS: &str = "standalone_debuggers";
/// Catalogue of the developer's own test services (#153).
pub const DEV_SERVICES: &str = "dev_services";

/// Eight hours, the elevated IDE session limit.
pub const ELEVATED_IDE_LIMIT_SECS: u64 = 8 * 3600;

/// The built-in catalogues, with no signer mappings yet.
#[must_use]
pub fn builtin_catalogues() -> Catalogues {
    let mut c = Catalogues::default();
    let mk = |name: &str, families: &[&str]| Catalogue {
        name: name.to_owned(),
        families: families.iter().map(|f| (*f).to_owned()).collect(),
        entries: Vec::new(),
    };
    c.insert(mk(
        DEBUGGER_HOSTS,
        &[
            "ide_debugger_host",
            "managed_debugger_host",
            "native_debugger_host",
        ],
    ));
    c.insert(mk(BUILD_ENGINE, &["build_engine", "compiler_driver"]));
    c.insert(mk(
        STANDALONE_DEBUGGERS,
        &["user_mode_debugger", "kernel_debugger", "process_inspector"],
    ));
    c.insert(mk(DEV_SERVICES, &["developer_test_service"]));
    c
}

fn base_rule(id: &str, name: &str, target: RuleTarget, profile: &str) -> DevElevationRule {
    DevElevationRule {
        id: id.to_owned(),
        name: name.to_owned(),
        target,
        mode: ElevationMode::Always,
        token_profile: profile.to_owned(),
        optional_groups: false,
        auth: ElevationAuth::None,
        justification_required: false,
        dev_mode_session_only: false,
        run_duration_limit_secs: None,
        device_groups: Vec::new(),
        shell_guard: false,
        children: ChildPolicy::reevaluate(),
        blocklist_exception: None,
    }
}

/// "IDE debugging": the IDE runs standard; its debugger-host children get
/// `dev_debugger`; every other child is re-evaluated. No prompt.
#[must_use]
pub fn ide_debugging(ide: AppMatcher) -> DevElevationRule {
    let mut rule = base_rule(
        "tpl.dev.ide_debugging",
        "IDE debugging",
        RuleTarget::App(ide),
        "standard",
    );
    rule.children = ChildPolicy {
        rules: vec![ChildRule {
            catalogue: DEBUGGER_HOSTS.to_owned(),
            profile: Some("dev_debugger".to_owned()),
        }],
        otherwise: ChildFallback::Reevaluate,
    };
    rule
}

/// "Elevated IDE session": the IDE on demand with `reduced_admin`, the
/// debugger hosts and build engine inherit it, shell guard on, 8 hours at
/// most, with a justification.
#[must_use]
pub fn elevated_ide_session(ide: AppMatcher) -> DevElevationRule {
    let mut rule = base_rule(
        "tpl.dev.elevated_ide_session",
        "Elevated IDE session",
        RuleTarget::App(ide),
        "reduced_admin",
    );
    rule.mode = ElevationMode::OnDemandElevate;
    rule.auth = ElevationAuth::Reauth;
    rule.justification_required = true;
    rule.run_duration_limit_secs = Some(ELEVATED_IDE_LIMIT_SECS);
    rule.shell_guard = true;
    rule.children = ChildPolicy::inherit_matching(&[DEBUGGER_HOSTS, BUILD_ENGINE]);
    rule
}

/// "Stand-alone debuggers": on demand with `dev_debugger_high` after MFA.
/// The catalogue overlaps recommended-blocklist entries, so the rule
/// carries a #172 exemption hook.
#[must_use]
pub fn standalone_debuggers() -> DevElevationRule {
    let mut rule = base_rule(
        "tpl.dev.standalone_debuggers",
        "Stand-alone debuggers",
        RuleTarget::Catalogue(STANDALONE_DEBUGGERS.to_owned()),
        "dev_debugger_high",
    );
    rule.mode = ElevationMode::OnDemandElevate;
    rule.auth = ElevationAuth::Mfa;
    rule.shell_guard = true;
    rule.blocklist_exception = Some(BlocklistExceptionHook {
        catalogue: STANDALONE_DEBUGGERS.to_owned(),
        reason: "stand-alone debuggers overlap recommended-blocklist entries; \
                 permitted for developers on demand after MFA (#172)"
            .to_owned(),
    });
    rule
}

/// "Kernel and driver tooling": `dev_kernel_tools` with every gate the
/// profile demands.
#[must_use]
pub fn kernel_tools(tool: AppMatcher, limit_secs: u64) -> DevElevationRule {
    let mut rule = base_rule(
        "tpl.dev.kernel_tools",
        "Kernel and driver tooling",
        RuleTarget::App(tool),
        "dev_kernel_tools",
    );
    rule.mode = ElevationMode::OnDemandElevate;
    rule.auth = ElevationAuth::Mfa;
    rule.justification_required = true;
    rule.dev_mode_session_only = true;
    rule.run_duration_limit_secs = Some(limit_secs);
    rule.device_groups = vec![DRIVER_DEV_GROUP.to_owned()];
    rule.shell_guard = true;
    rule
}

/// Every built-in elevation rule template, with placeholder IDE and tool
/// matchers for the pack listing.
#[must_use]
pub fn builtin_rule_templates(ide: &AppMatcher, kernel_tool: &AppMatcher) -> Vec<DevElevationRule> {
    vec![
        ide_debugging(ide.clone()),
        elevated_ide_session(ide.clone()),
        standalone_debuggers(),
        kernel_tools(kernel_tool.clone(), 4 * 3600),
    ]
}

// ---------------------------------------------------------------------------
// Brokered developer tasks (#152 catalogue, #153 service control)
// ---------------------------------------------------------------------------

/// Where a development certificate is imported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertStore {
    /// The user's own store. No administrator rights needed.
    User,
    /// The machine store. Brokered, with a justification.
    Machine,
}

/// A service operation a developer may perform on their own test service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceOp {
    /// Start the service.
    Start,
    /// Stop the service.
    Stop,
    /// Install or reinstall it from a binary the matcher accepts.
    Reinstall,
    /// Remove it.
    Delete,
}

/// A brokered developer task: the broker runs it with administrator rights
/// on the user's behalf, so the user and their tools stay standard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "task")]
pub enum DevTask {
    /// Reserve an HTTP URL prefix for the requesting user (the URL ACL),
    /// so a dev server can listen without running elevated.
    UrlAclReservation {
        /// The URL prefix, such as `http://localhost:80/app/` or
        /// `http://+:8080/app/`.
        url_prefix: String,
    },
    /// Import a localhost development TLS certificate.
    InstallDevCertificate {
        /// Which store.
        store: CertStore,
        /// The certificate's SHA-256 thumbprint, lowercase hex.
        thumbprint_sha256: String,
        /// The DNS names on the certificate.
        dns_names: Vec<String>,
    },
    /// Control one of the developer's own test services.
    ServiceControl {
        /// The service binary, by publisher and product.
        binary: AppMatcher,
        /// The service name.
        service_name: String,
        /// The operations allowed.
        ops: Vec<ServiceOp>,
    },
}

/// Why a brokered task is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevTaskError {
    /// The URL prefix is not `http(s)://<host>:<port>/<path>/`, with the
    /// port in canonical decimal (no sign, no leading zero, 1 to 65535).
    BadUrlPrefix(String),
    /// The host is not a local development host (`localhost`, `*.localhost`,
    /// `127.0.0.1` or `[::1]`), or is a wildcard (`+` or `*`) on a port
    /// outside the developer port range ([`DEV_WILDCARD_PORT_MIN`] and up).
    /// A wildcard matches every host name on its port, so on a privileged
    /// port it could take traffic meant for the device's own services.
    HostNotLocal(String),
    /// The certificate names a host other than localhost.
    CertificateNotLocal(String),
    /// The thumbprint is not 64 lowercase hex digits.
    BadThumbprint,
    /// Importing into the machine store needs a justification.
    JustificationRequired,
    /// The service name or operation list is empty, or the matcher is.
    BadServiceControl(&'static str),
}

impl fmt::Display for DevTaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadUrlPrefix(u) => write!(f, "`{u}` is not an http(s) URL prefix ending in `/`"),
            Self::HostNotLocal(h) => write!(f, "host `{h}` is not a local development host"),
            Self::CertificateNotLocal(n) => write!(f, "certificate name `{n}` is not local"),
            Self::BadThumbprint => f.write_str("thumbprint must be 64 lowercase hex digits"),
            Self::JustificationRequired => {
                f.write_str("machine-store import needs a justification")
            }
            Self::BadServiceControl(m) => write!(f, "invalid service control rule: {m}"),
        }
    }
}

impl std::error::Error for DevTaskError {}

/// The lowest port a URL ACL may reserve with a wildcard host (`+` or
/// `*`): the developer port range is the unprivileged ports.
pub const DEV_WILDCARD_PORT_MIN: u16 = 1024;

fn is_local_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "+" | "*"
    ) || host.to_ascii_lowercase().ends_with(".localhost")
}

fn is_wildcard_host(host: &str) -> bool {
    matches!(host, "+" | "*")
}

/// The port of a validated URL prefix.
fn parse_url_prefix(url: &str) -> Result<(String, u16), DevTaskError> {
    let bad = || DevTaskError::BadUrlPrefix(url.to_owned());
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(bad)?;
    if !rest.ends_with('/') {
        return Err(bad());
    }
    let (authority, _) = rest.split_once('/').ok_or_else(bad)?;
    let (host, port) = authority.rsplit_once(':').ok_or_else(bad)?;
    // Canonical decimal only: `u16::from_str` also takes `+80` and `080`.
    if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let port: u16 = port.parse().map_err(|_| bad())?;
    if host.is_empty() || port == 0 {
        return Err(bad());
    }
    Ok((host.to_owned(), port))
}

impl DevTask {
    /// Checks the task. `justification` is what the user gave, if anything.
    ///
    /// # Errors
    ///
    /// [`DevTaskError`] for the first problem.
    pub fn validate(&self, justification: Option<&str>) -> Result<(), DevTaskError> {
        match self {
            Self::UrlAclReservation { url_prefix } => {
                let (host, port) = parse_url_prefix(url_prefix)?;
                if !is_local_host(&host)
                    || (is_wildcard_host(&host) && port < DEV_WILDCARD_PORT_MIN)
                {
                    return Err(DevTaskError::HostNotLocal(host));
                }
                Ok(())
            }
            Self::InstallDevCertificate {
                store,
                thumbprint_sha256,
                dns_names,
            } => {
                if thumbprint_sha256.len() != 64
                    || !thumbprint_sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(DevTaskError::BadThumbprint);
                }
                if let Some(n) = dns_names
                    .iter()
                    .find(|n| !is_local_host(n) || n.as_str() == "+" || n.as_str() == "*")
                {
                    return Err(DevTaskError::CertificateNotLocal(n.clone()));
                }
                if dns_names.is_empty() {
                    return Err(DevTaskError::CertificateNotLocal(String::new()));
                }
                if *store == CertStore::Machine && justification.is_none_or(|j| j.trim().is_empty())
                {
                    return Err(DevTaskError::JustificationRequired);
                }
                Ok(())
            }
            Self::ServiceControl {
                binary,
                service_name,
                ops,
            } => {
                if service_name.trim().is_empty() {
                    return Err(DevTaskError::BadServiceControl("empty service name"));
                }
                if ops.is_empty() {
                    return Err(DevTaskError::BadServiceControl("no operations"));
                }
                if binary.publisher.trim().is_empty() || binary.product.trim().is_empty() {
                    return Err(DevTaskError::BadServiceControl(
                        "the binary needs a publisher and a product",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Whether the broker needs administrator rights to run the task.
    #[must_use]
    pub fn needs_broker(&self) -> bool {
        !matches!(
            self,
            Self::InstallDevCertificate {
                store: CertStore::User,
                ..
            }
        )
    }

    /// Whether the URL ACL reserves a privileged port (below 1024).
    #[must_use]
    pub fn is_privileged_port(&self) -> bool {
        match self {
            Self::UrlAclReservation { url_prefix } => {
                parse_url_prefix(url_prefix).is_ok_and(|(_, port)| port < 1024)
            }
            _ => false,
        }
    }
}

/// A named brokered-task template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevTaskTemplate {
    /// Stable identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// The task with placeholder values.
    pub task: DevTask,
    /// The user must give a justification.
    pub justification_required: bool,
}

/// The built-in brokered developer task templates.
#[must_use]
pub fn builtin_task_templates() -> Vec<DevTaskTemplate> {
    vec![
        DevTaskTemplate {
            id: "tpl.dev.url_acl".to_owned(),
            name: "Local web server on privileged ports / URL ACL reservation".to_owned(),
            task: DevTask::UrlAclReservation {
                url_prefix: "http://localhost:80/".to_owned(),
            },
            justification_required: false,
        },
        DevTaskTemplate {
            id: "tpl.dev.install_dev_certificate".to_owned(),
            name: "Install dev certificates".to_owned(),
            task: DevTask::InstallDevCertificate {
                store: CertStore::User,
                thumbprint_sha256: "0".repeat(64),
                dns_names: vec!["localhost".to_owned()],
            },
            justification_required: false,
        },
        DevTaskTemplate {
            id: "tpl.dev.service_development".to_owned(),
            name: "Service development".to_owned(),
            task: DevTask::ServiceControl {
                binary: AppMatcher::new("Example Developer", "Example Test Service"),
                service_name: "ExampleTestSvc".to_owned(),
                ops: vec![
                    ServiceOp::Start,
                    ServiceOp::Stop,
                    ServiceOp::Reinstall,
                    ServiceOp::Delete,
                ],
            },
            justification_required: false,
        },
    ]
}
