//! Portable network-change monitoring and network-location classification (#62).
//!
//! On Windows, [`PlatformNetworkMonitor::subscribe`] wraps the allowlisted
//! `NotifyIpInterfaceChange` FFI subscription (`crate::ffi::network`). On
//! other platforms it provides a portable channel that keeps the same API
//! testable across operating systems.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use palisade_core::platform::{ConnectionType, Environment, InterfaceAddress};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Classification of the device's current network location (#62).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkLocation {
    /// Domain-authenticated / corporate network (joined DNS domain with an active local/VPN route).
    Domain,
    /// Private RFC 1918 or IPv6 ULA network without an active domain association.
    Private,
    /// Public / unverified network (globally routable address, no domain).
    Public,
    /// Metered link such as cellular broadband.
    Metered,
    /// No active network route.
    Offline,
    /// The operating system could not determine the location (fail-conservative).
    #[default]
    Unknown,
}

impl NetworkLocation {
    /// Canonical lowercase name for logs and policy fields.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Private => "private",
            Self::Public => "public",
            Self::Metered => "metered",
            Self::Offline => "offline",
            Self::Unknown => "unknown",
        }
    }

    /// Whether bulk uploads should treat this location as metered.
    #[must_use]
    pub const fn is_metered(self) -> bool {
        matches!(self, Self::Metered)
    }
}

impl fmt::Display for NetworkLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure, portable network-location classifier from OS environment facts.
///
/// Fail-conservative: unknown connection types with no addresses return
/// [`NetworkLocation::Unknown`].
#[must_use]
pub fn classify_network_location(
    connection: ConnectionType,
    domain: Option<&str>,
    addresses: &[InterfaceAddress],
) -> NetworkLocation {
    if connection == ConnectionType::Offline {
        return NetworkLocation::Offline;
    }
    if connection == ConnectionType::Cellular {
        return NetworkLocation::Metered;
    }
    let has_domain = domain.is_some_and(|d| !d.trim().is_empty());
    let has_private = addresses.iter().any(|a| is_private_ip(a.addr));
    let has_global = addresses.iter().any(|a| is_global_ip(a.addr));

    if has_domain && (connection == ConnectionType::Vpn || has_private || has_global) {
        return NetworkLocation::Domain;
    }
    if has_private || connection == ConnectionType::Vpn {
        return NetworkLocation::Private;
    }
    if has_global {
        return NetworkLocation::Public;
    }
    NetworkLocation::Unknown
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            // Unique local addresses (fc00::/7) or link-local (fe80::/10).
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_private_ip(IpAddr::V6(v6))
        }
    }
}

/// Active network-change subscription returned by [`NetworkMonitor::subscribe`].
///
/// Dropping this struct cancels any underlying OS notification registration.
pub struct NetworkSubscription {
    /// Fires whenever network interfaces or routes change.
    pub changes: watch::Receiver<()>,
    _guard: Box<dyn Send + Sync>,
}

impl fmt::Debug for NetworkSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkSubscription")
            .finish_non_exhaustive()
    }
}

impl NetworkSubscription {
    /// Creates a subscription backed by `changes` and an opaque lifetime `guard`.
    #[must_use]
    pub fn new(changes: watch::Receiver<()>, guard: Box<dyn Send + Sync>) -> Self {
        Self {
            changes,
            _guard: guard,
        }
    }
}

/// Portable interface for observing network changes and classifying the
/// current [`NetworkLocation`].
pub trait NetworkMonitor: Send + Sync {
    /// Classifies the device's current network location.
    fn location(&self) -> NetworkLocation;

    /// Subscribes to OS network interface / route change notifications.
    ///
    /// # Errors
    ///
    /// [`io::Error`] if the OS notification hook could not be registered.
    fn subscribe(&self) -> io::Result<NetworkSubscription>;
}

/// Production [`NetworkMonitor`] backed by an [`Environment`] and (on Windows)
/// `NotifyIpInterfaceChange`.
pub struct PlatformNetworkMonitor {
    environment: Arc<dyn Environment + Send + Sync>,
}

impl fmt::Debug for PlatformNetworkMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformNetworkMonitor")
            .finish_non_exhaustive()
    }
}

impl PlatformNetworkMonitor {
    /// Creates a platform monitor backed by `environment`.
    #[must_use]
    pub fn new(environment: Arc<dyn Environment + Send + Sync>) -> Self {
        Self { environment }
    }
}

impl NetworkMonitor for PlatformNetworkMonitor {
    fn location(&self) -> NetworkLocation {
        let connection = self
            .environment
            .connection_type()
            .unwrap_or(ConnectionType::Unknown);
        let domain = self.environment.domain().ok().flatten();
        let addresses = self.environment.addresses().unwrap_or_default();
        classify_network_location(connection, domain.as_deref(), &addresses)
    }

    fn subscribe(&self) -> io::Result<NetworkSubscription> {
        #[cfg(windows)]
        {
            let (registration, changes) = crate::ffi::network::Subscription::open()?;
            Ok(NetworkSubscription::new(changes, Box::new(registration)))
        }
        #[cfg(not(windows))]
        {
            let (tx, rx) = watch::channel(());
            Ok(NetworkSubscription::new(rx, Box::new(tx)))
        }
    }
}

/// Injectable [`NetworkMonitor`] for deterministic cross-platform tests.
#[derive(Debug)]
pub struct MockNetworkMonitor {
    location: Mutex<NetworkLocation>,
    changes: watch::Sender<()>,
}

impl MockNetworkMonitor {
    /// Creates a mock monitor starting at `initial` location.
    #[must_use]
    pub fn new(initial: NetworkLocation) -> Self {
        let (changes, _) = watch::channel(());
        Self {
            location: Mutex::new(initial),
            changes,
        }
    }

    /// Updates the reported location and triggers a change notification.
    pub fn set_location(&self, location: NetworkLocation) {
        *self
            .location
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = location;
        self.notify_change();
    }

    /// Triggers an interface-change notification without changing the location.
    pub fn notify_change(&self) {
        self.changes.send_replace(());
    }
}

impl NetworkMonitor for MockNetworkMonitor {
    fn location(&self) -> NetworkLocation {
        *self
            .location
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn subscribe(&self) -> io::Result<NetworkSubscription> {
        Ok(NetworkSubscription::new(
            self.changes.subscribe(),
            Box::new(()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn addr(ip: IpAddr) -> InterfaceAddress {
        InterfaceAddress {
            addr: ip,
            prefix_len: 24,
        }
    }

    #[test]
    fn classifies_domain_private_public_metered_offline_and_unknown() {
        let private_v4 = [addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)))];
        let public_v4 = [addr(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))];
        let ula_v6 = [addr(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)))];

        assert_eq!(
            classify_network_location(ConnectionType::Offline, Some("corp.local"), &private_v4),
            NetworkLocation::Offline
        );
        assert_eq!(
            classify_network_location(ConnectionType::Cellular, Some("corp.local"), &public_v4),
            NetworkLocation::Metered
        );
        assert!(NetworkLocation::Metered.is_metered());
        assert_eq!(
            classify_network_location(ConnectionType::Wired, Some("corp.example"), &private_v4),
            NetworkLocation::Domain
        );
        assert_eq!(
            classify_network_location(ConnectionType::Wireless, None, &private_v4),
            NetworkLocation::Private
        );
        assert_eq!(
            classify_network_location(ConnectionType::Wired, None, &ula_v6),
            NetworkLocation::Private
        );
        assert_eq!(
            classify_network_location(ConnectionType::Wireless, None, &public_v4),
            NetworkLocation::Public
        );
        assert_eq!(
            classify_network_location(ConnectionType::Unknown, None, &[]),
            NetworkLocation::Unknown
        );
    }

    #[tokio::test]
    async fn mock_network_monitor_notifies_subscribers_on_location_change() {
        let monitor = MockNetworkMonitor::new(NetworkLocation::Domain);
        let mut sub = monitor.subscribe().unwrap();
        assert_eq!(monitor.location(), NetworkLocation::Domain);
        monitor.set_location(NetworkLocation::Metered);
        sub.changes.changed().await.unwrap();
        assert_eq!(monitor.location(), NetworkLocation::Metered);
        assert!(monitor.location().is_metered());
    }
}
