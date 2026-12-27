//! SSRF protection for webhook destinations (#188).
//!
//! A destination is checked twice: when the subscription is saved
//! ([`SsrfPolicy::validate_url`], syntax and IP literals) and before every
//! attempt ([`SsrfPolicy::check`], which resolves the host and checks every
//! address, so a DNS answer that changes after save, DNS rebinding, is
//! caught). The transport then connects to the checked addresses only.
//!
//! Refused unless explicitly allowlisted:
//!
//! - schemes other than `https` (and `http` when the tenant's lab flag
//!   allows it), userinfo, fragments, and alternative IPv4 spellings
//!   ([`crate::notify::egress::parse_url`]);
//! - loopback, RFC 1918 private, carrier-grade NAT, link-local and cloud
//!   metadata (`169.254.0.0/16`, `fd00:ec2::254`), `fe80::/10`, unique
//!   local `fc00::/7`, multicast, documentation and reserved ranges
//!   ([`crate::net::is_public`]);
//! - IPv6 addresses that embed a blocked IPv4 address: IPv4-mapped
//!   (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`), NAT64
//!   (`64:ff9b::/96`) and 6to4 (`2002::/16`);
//! - `localhost` and `*.localhost`, `*.local`, `*.internal` names.
//!
//! Redirects are followed by the dispatcher only through
//! [`SsrfPolicy::check_redirect`]: at most [`MAX_REDIRECTS`] hops, the same
//! scheme only (never `https` to `http`), and the new target is checked like
//! the first.
//!
//! The allowlist (`allow_cidrs`, `allow_hosts`) is for on-premises
//! receivers and tests; it is set by the server administrator, never by a
//! tenant.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub use crate::notify::egress::is_always_blocked_ip;
use crate::notify::egress::{CheckedTarget, ParsedUrl, Resolver, parse_url, validate_host_name};

/// The most redirects followed for one attempt.
pub const MAX_REDIRECTS: usize = 3;

/// Why a destination was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsrfError {
    /// What was wrong. Never echoes the URL, which may carry a token.
    pub message: String,
    /// Whether a later attempt may succeed (DNS failures).
    pub retryable: bool,
}

impl SsrfError {
    fn blocked(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }
}

impl std::fmt::Display for SsrfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "destination refused: {}", self.message)
    }
}

impl std::error::Error for SsrfError {}

/// The IPv4 address an IPv6 address carries, for the translation and
/// compatibility forms that reach an IPv4 host.
#[must_use]
pub fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = ip.segments();
    let o = ip.octets();
    let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    // IPv4-compatible `::a.b.c.d` (deprecated, but some stacks honour it).
    // `::` and `::1` are left to the IPv6 checks.
    if s[..6].iter().all(|x| *x == 0) && (s[6] != 0 || s[7] > 1) {
        return Some(tail);
    }
    // IPv4-translated `::ffff:0:a.b.c.d/96` (RFC 2765 SIIT).
    if s[..4].iter().all(|x| *x == 0) && s[4] == 0xffff && s[5] == 0 {
        return Some(tail);
    }
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48.
    if s[0] == 0x0064 && s[1] == 0xff9b && (s[2..6].iter().all(|x| *x == 0) || s[2] == 1) {
        return Some(tail);
    }
    // 6to4 2002:aabb:ccdd::/48.
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    None
}

/// Whether `ip` is a destination webhooks must not reach (before any
/// allowlist): anything that is not publicly routable, or that embeds an
/// address that is not.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    if !crate::net::is_public(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => {
            embedded_ipv4(v6).is_some_and(|v4| !crate::net::is_public(IpAddr::V4(v4)))
        }
    }
}

/// The destination policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SsrfPolicy {
    /// CIDRs (or single addresses) that may be reached although they are
    /// private, for on-premises receivers and tests.
    pub allow_cidrs: Vec<String>,
    /// Host names that may resolve to private addresses. Compared without
    /// case.
    pub allow_hosts: Vec<String>,
}

impl SsrfPolicy {
    fn host_allowlisted(&self, host: &str) -> bool {
        self.allow_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
    }

    fn ip_allowlisted(&self, ip: IpAddr) -> bool {
        self.allow_cidrs
            .iter()
            .any(|c| crate::mgmt::tenants::ip_in_cidr(ip, c))
    }

    /// Whether `ip` may be reached for `host`. Link-local and cloud metadata
    /// addresses are refused unconditionally, regardless of allowlists.
    #[must_use]
    pub fn ip_allowed(&self, host: &str, ip: IpAddr) -> bool {
        if is_always_blocked_ip(ip) {
            return false;
        }
        !is_blocked_ip(ip) || self.host_allowlisted(host) || self.ip_allowlisted(ip)
    }

    /// Save-time check: the URL's syntax, scheme and, for IP literals and
    /// internal names, the destination. Names are resolved at send time.
    ///
    /// # Errors
    ///
    /// [`SsrfError`] for anything [`parse_url`] refuses and for blocked
    /// literals and internal names.
    pub fn validate_url(&self, raw: &str, allow_http: bool) -> Result<ParsedUrl, SsrfError> {
        let url = parse_url(raw, allow_http).map_err(|e| SsrfError::blocked(egress_reason(&e)))?;
        self.check_host_name(&url.host)?;
        if let Ok(ip) = url.host.parse::<IpAddr>()
            && !self.ip_allowed(&url.host, ip)
        {
            return Err(SsrfError::blocked(format!(
                "address {ip} is not publicly routable"
            )));
        }
        Ok(url)
    }

    fn check_host_name(&self, host: &str) -> Result<(), SsrfError> {
        if self.host_allowlisted(host) {
            return Ok(());
        }
        if host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal")
        {
            return Err(SsrfError::blocked(format!(
                "host `{host}` is internal and not allowlisted"
            )));
        }
        Ok(())
    }

    /// Send-time check: parses `raw`, resolves the host and refuses it if
    /// **any** address is blocked and not allowlisted.
    ///
    /// # Errors
    ///
    /// [`SsrfError`]; resolution failures are retryable.
    pub async fn check(
        &self,
        raw: &str,
        allow_http: bool,
        resolver: &dyn Resolver,
    ) -> Result<(ParsedUrl, CheckedTarget), SsrfError> {
        let url = self.validate_url(raw, allow_http)?;
        let target = self.resolve(&url, resolver).await?;
        Ok((url, target))
    }

    /// Resolves and checks an already parsed URL.
    ///
    /// # Errors
    ///
    /// As [`SsrfPolicy::check`].
    pub async fn resolve(
        &self,
        url: &ParsedUrl,
        resolver: &dyn Resolver,
    ) -> Result<CheckedTarget, SsrfError> {
        let host = match url.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => url.host.to_ascii_lowercase(),
            _ => {
                validate_host_name(&url.host).map_err(|e| SsrfError::blocked(egress_reason(&e)))?
            }
        };
        self.check_host_name(&host)?;
        let ips = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => resolver
                .lookup(&host, url.port)
                .await
                .map_err(|e| SsrfError {
                    message: format!("cannot resolve `{host}`: {e}"),
                    retryable: true,
                })?,
        };
        if ips.is_empty() {
            return Err(SsrfError {
                message: format!("`{host}` resolved to no addresses"),
                retryable: true,
            });
        }
        if let Some(bad) = ips.iter().find(|ip| !self.ip_allowed(&host, **ip)) {
            return Err(SsrfError::blocked(format!(
                "`{host}` resolves to non-public address {bad}"
            )));
        }
        Ok(CheckedTarget {
            host,
            addrs: ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, url.port))
                .collect(),
        })
    }

    /// Validates a redirect from `from` to `location` (absolute, or an
    /// absolute path on the same origin) as hop number `hop` (1-based).
    /// The caller must still [`SsrfPolicy::resolve`] the result.
    ///
    /// # Errors
    ///
    /// [`SsrfError`] past [`MAX_REDIRECTS`], for a scheme change, and for
    /// anything [`SsrfPolicy::validate_url`] refuses.
    pub fn check_redirect(
        &self,
        from: &ParsedUrl,
        location: &str,
        hop: usize,
    ) -> Result<ParsedUrl, SsrfError> {
        if hop > MAX_REDIRECTS {
            return Err(SsrfError::blocked(format!(
                "more than {MAX_REDIRECTS} redirects"
            )));
        }
        let location = location.trim();
        let next = if location.starts_with('/') && !location.starts_with("//") {
            let scheme = if from.https { "https" } else { "http" };
            let raw = format!("{scheme}://{}{location}", from.authority());
            self.validate_url(&raw, !from.https)?
        } else {
            let lower = location
                .get(..8)
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            let https = lower.starts_with("https://");
            if https != from.https {
                return Err(SsrfError::blocked(
                    "redirect changes the URL scheme".to_owned(),
                ));
            }
            self.validate_url(location, !from.https)?
        };
        Ok(next)
    }
}

fn egress_reason(e: &crate::notify::NotifyError) -> String {
    match e {
        crate::notify::NotifyError::Egress(m) => m.clone(),
        other => other.to_string(),
    }
}
