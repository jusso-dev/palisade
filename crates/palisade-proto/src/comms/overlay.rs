//! Private overlay network address ranges (#239).
//!
//! Overlay networks (WireGuard-based mesh VPNs, site-to-site VPNs and cloud
//! private networks) usually hand out addresses from the RFC 6598 shared
//! address space `100.64.0.0/10` or from IPv6 unique local addresses
//! (`fc00::/7`, in practice `fd00::/8`). The overlay is transport only: an
//! address in these ranges is never a credential. mTLS device identity and
//! console authentication stay mandatory over it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Allowlist preset for the RFC 6598 shared address space, `100.64.0.0/10`.
pub const PRESET_CGNAT: &str = "overlay-cgnat";

/// Allowlist preset for IPv6 unique local addresses, `fc00::/7`.
pub const PRESET_ULA: &str = "overlay-ula";

/// The CIDR networks a named allowlist preset stands for, or `None` when
/// `name` is not a preset. Names are compared case-insensitively.
#[must_use]
pub fn preset(name: &str) -> Option<&'static [&'static str]> {
    let name = name.trim();
    if name.eq_ignore_ascii_case(PRESET_CGNAT) {
        Some(&["100.64.0.0/10"])
    } else if name.eq_ignore_ascii_case(PRESET_ULA) {
        Some(&["fc00::/7"])
    } else {
        None
    }
}

/// Whether `ip` is in the RFC 6598 shared address space `100.64.0.0/10`.
#[must_use]
pub fn is_cgnat(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (b & 0xC0) == 64
}

/// Whether `ip` is an IPv6 unique local address (`fc00::/7`).
#[must_use]
pub fn is_ula(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xFE00) == 0xFC00
}

/// Whether `ip` is in a range that overlay networks commonly use: the RFC
/// 6598 shared space or an IPv6 unique local address. An IPv4-mapped IPv6
/// address is classified as its IPv4 address.
#[must_use]
pub fn is_overlay(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_cgnat(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| is_ula(v6), is_cgnat),
    }
}

/// How a device reached the server, as far as the network path shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// A direct connection from an address outside the overlay ranges.
    Direct,
    /// Through an HTTP `CONNECT` relay (#62).
    Relay,
    /// From an overlay address ([`is_overlay`]).
    Overlay,
}

impl Via {
    /// The route a connection from `source` arrived on. A relayed
    /// connection arrives from the relay's address, so the server sees it
    /// as `direct` or `overlay`; only the agent knows it used a relay.
    #[must_use]
    pub fn of_source(source: IpAddr) -> Self {
        if is_overlay(source) {
            Self::Overlay
        } else {
            Self::Direct
        }
    }

    /// The lowercase name used in JSON and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::Overlay => "overlay",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn overlay_ranges_are_classified() {
        for overlay in [
            "100.64.0.1",
            "100.100.100.100",
            "100.127.255.254",
            "fd7a:115c:a1e0::7",
            "fc00::1",
            "fdff:ffff::1",
            "::ffff:100.64.0.9",
        ] {
            assert!(is_overlay(ip(overlay)), "{overlay} is an overlay address");
            assert_eq!(Via::of_source(ip(overlay)), Via::Overlay);
        }
        for other in [
            "100.63.255.255",
            "100.128.0.0",
            "10.0.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "fe80::1",
            "2001:db8::1",
            "::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_overlay(ip(other)), "{other} is not an overlay address");
            assert_eq!(Via::of_source(ip(other)), Via::Direct);
        }
    }

    #[test]
    fn presets_expand_case_insensitively() {
        assert_eq!(preset("overlay-cgnat"), Some(&["100.64.0.0/10"][..]));
        assert_eq!(preset(" Overlay-ULA "), Some(&["fc00::/7"][..]));
        assert_eq!(preset("100.64.0.0/10"), None);
        assert_eq!(preset("overlay"), None);
    }

    #[test]
    fn via_serialises_in_snake_case() {
        assert_eq!(serde_json::to_string(&Via::Overlay).unwrap(), "\"overlay\"");
        assert_eq!(Via::Relay.as_str(), "relay");
        assert_eq!(Via::Direct.as_str(), "direct");
    }
}
