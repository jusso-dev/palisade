//! Windows Server role detection (#68).
//!
//! Detects installed Windows Server roles (IIS, SQL Server, Hyper-V, File
//! Server, RDS, DNS, DHCP, and Domain Controller) through a testable
//! [`ServerRoleDetector`] trait backed by [`palisade_core::platform::Registry`].
//! Detected roles are reported as device facts during enrolment and check-in so
//! the server can suggest role-specific baselines (E05).
//!
//! Unreadable registry keys never fail closed into disabling enforcement; they
//! simply omit the unreadable role and keep the agent running.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use palisade_core::platform::{Hive, Registry, RegistryValue};
pub use palisade_proto::comms::ServerRole;

use super::os_ids as os_keys;
use super::{ProductType, Profile};

/// Windows service start value for `SERVICE_DISABLED`.
const SERVICE_DISABLED: u32 = 4;

/// Detects installed Windows Server roles on the host (#68).
///
/// The production implementation is [`PlatformServerRoleDetector`]; tests can
/// inject [`RegistryServerRoleDetector`] over a mock registry or
/// [`StaticServerRoleDetector`].
pub trait ServerRoleDetector: Send + Sync {
    /// Returns the sorted, deduplicated list of detected Windows Server roles.
    fn detect_roles(&self) -> Vec<ServerRole>;
}

/// Detects Windows Server roles from a [`Registry`] implementation.
pub struct RegistryServerRoleDetector<'a> {
    registry: &'a (dyn Registry + Sync),
}

impl<'a> RegistryServerRoleDetector<'a> {
    /// Creates a detector reading from `registry`.
    #[must_use]
    pub const fn new(registry: &'a (dyn Registry + Sync)) -> Self {
        Self { registry }
    }
}

impl ServerRoleDetector for RegistryServerRoleDetector<'_> {
    fn detect_roles(&self) -> Vec<ServerRole> {
        detect_roles_from_registry(self.registry)
    }
}

/// Platform [`ServerRoleDetector`]: reads the Windows registry on Windows, and
/// returns an empty list on non-Windows platforms.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformServerRoleDetector;

impl ServerRoleDetector for PlatformServerRoleDetector {
    fn detect_roles(&self) -> Vec<ServerRole> {
        #[cfg(windows)]
        {
            detect_roles_from_registry(&crate::platform::windows::WindowsRegistry)
        }
        #[cfg(not(windows))]
        {
            Vec::new()
        }
    }
}

/// A fixed role set, for unit and integration tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StaticServerRoleDetector {
    roles: Vec<ServerRole>,
}

impl StaticServerRoleDetector {
    /// Creates a detector that always reports `roles` (sorted and deduplicated).
    #[must_use]
    pub fn new(roles: impl IntoIterator<Item = ServerRole>) -> Self {
        let unique: BTreeSet<ServerRole> = roles.into_iter().collect();
        Self {
            roles: unique.into_iter().collect(),
        }
    }
}

impl ServerRoleDetector for StaticServerRoleDetector {
    fn detect_roles(&self) -> Vec<ServerRole> {
        self.roles.clone()
    }
}

/// Detects Windows Server roles by inspecting service and feature keys in
/// `registry`.
#[must_use]
pub fn detect_roles_from_registry(registry: &dyn Registry) -> Vec<ServerRole> {
    let profile = Profile::read(registry);
    let mut roles = BTreeSet::new();

    if service_enabled(registry, os_keys::SVC_W3SVC)
        || dword_present(registry, os_keys::INET_STP, "MajorVersion")
    {
        roles.insert(ServerRole::Iis);
    }

    if service_enabled(registry, os_keys::SVC_MSSQLSERVER)
        || non_empty_instances(registry, os_keys::SQL_INSTANCES, "InstalledInstances")
    {
        roles.insert(ServerRole::SqlServer);
    }

    if service_enabled(registry, os_keys::SVC_VMMS) {
        roles.insert(ServerRole::HyperV);
    }

    if dword_equals(
        registry,
        os_keys::SERVER_COMPONENT_FILE_SERVER,
        "InstallState",
        1,
    ) || service_enabled(registry, os_keys::SVC_DFSR)
        || service_enabled(registry, os_keys::SVC_SRMSVC)
    {
        roles.insert(ServerRole::FileServer);
    }

    if (profile.session_host && !profile.server_core)
        || service_enabled(registry, os_keys::SVC_TSSDIS)
        || service_enabled(registry, os_keys::SVC_TSGATEWAY)
    {
        roles.insert(ServerRole::Rds);
    }

    if service_enabled(registry, os_keys::SVC_DNS) {
        roles.insert(ServerRole::Dns);
    }

    if service_enabled(registry, os_keys::SVC_DHCP) {
        roles.insert(ServerRole::Dhcp);
    }

    if profile.product_type == Some(ProductType::DomainController)
        || service_enabled(registry, os_keys::SVC_NTDS)
    {
        roles.insert(ServerRole::DomainController);
    }

    roles.into_iter().collect()
}

fn service_enabled(registry: &dyn Registry, service_key: &str) -> bool {
    matches!(
        registry.value(Hive::LocalMachine, service_key, "Start"),
        Ok(Some(RegistryValue::Dword(start))) if start != SERVICE_DISABLED
    )
}

fn dword_present(registry: &dyn Registry, path: &str, name: &str) -> bool {
    matches!(
        registry.value(Hive::LocalMachine, path, name),
        Ok(Some(RegistryValue::Dword(_)))
    )
}

fn dword_equals(registry: &dyn Registry, path: &str, name: &str, expected: u32) -> bool {
    matches!(
        registry.value(Hive::LocalMachine, path, name),
        Ok(Some(RegistryValue::Dword(v))) if v == expected
    )
}

fn non_empty_instances(registry: &dyn Registry, path: &str, name: &str) -> bool {
    match registry.value(Hive::LocalMachine, path, name) {
        Ok(Some(RegistryValue::MultiString(items))) => items.iter().any(|s| !s.trim().is_empty()),
        Ok(Some(RegistryValue::String(s))) => !s.trim().is_empty(),
        _ => false,
    }
}
