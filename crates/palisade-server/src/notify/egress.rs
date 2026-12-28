//! Egress checks for notification destinations (#205).
//!
//! Every webhook URL, OAuth2 token endpoint and SMTP relay passes through
//! [`EgressPolicy`] before a connection is made:
//!
//! 1. [`parse_url`] accepts only absolute `https://` (or, when the policy
//!    allows it, `http://`) URLs with a plain host name or IP literal, no
//!    userinfo, no fragment, no whitespace or control characters, and none
//!    of the alternative IPv4 spellings (`0x7f.1`, `2130706433`, `127.1`)
//!    that resolve to an address the textual check did not see.
//! 2. [`EgressPolicy::check`] resolves the host and refuses the destination
//!    if **any** resolved address is not publicly routable
//!    ([`crate::net::is_public`]), unless the host is on the explicit
//!    allowlist.
//! 3. The adapters connect to the returned [`CheckedTarget`]'s addresses, not
//!    to the host name again, so a second DNS answer cannot move the
//!    connection to an internal address after the check.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{BoxFuture, NotifyError};

/// The largest URL accepted, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// A parsed absolute URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    /// Whether the scheme is `https`.
    pub https: bool,
    /// The host, lower case, without brackets or a trailing dot.
    pub host: String,
    /// The explicit or default port.
    pub port: u16,
    /// The path and query, starting with `/`.
    pub path_and_query: String,
}

impl ParsedUrl {
    /// The `Host` header value.
    #[must_use]
    pub fn authority(&self) -> String {
        let default = if self.https { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Parses and syntactically validates an outbound URL.
///
/// # Errors
///
/// [`NotifyError::Egress`] for anything but a plain absolute HTTP(S) URL.
/// The message never echoes the URL, which may itself be a secret.
pub fn parse_url(raw: &str, allow_http: bool) -> Result<ParsedUrl, NotifyError> {
    let refuse = |why: &str| Err(NotifyError::Egress(why.to_owned()));
    if raw.len() > MAX_URL_LEN {
        return refuse("URL is too long");
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b >= 0x80)
    {
        return refuse("URL contains whitespace, control or non-ASCII characters");
    }
    let lower_scheme = raw
        .get(..8)
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let (https, rest) = if lower_scheme.starts_with("https://") {
        (true, &raw[8..])
    } else if lower_scheme.starts_with("http://") {
        if !allow_http {
            return refuse("URL must use https");
        }
        (false, &raw[7..])
    } else {
        return refuse("URL must be an absolute https URL");
    };
    if rest.contains('#') {
        return refuse("URL must not contain a fragment");
    }
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.contains('@') {
        return refuse("URL must not contain credentials");
    }
    if authority.contains('\\') || authority.contains('%') {
        return refuse("URL host contains invalid characters");
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inside, after)) = bracketed.split_once(']') else {
            return refuse("URL has a malformed IPv6 literal");
        };
        let Ok(IpAddr::V6(_)) = inside.parse::<IpAddr>() else {
            return refuse("URL has a malformed IPv6 literal");
        };
        (inside.to_ascii_lowercase(), parse_port(after)?)
    } else {
        let (h, p) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, parse_port(&format!(":{p}"))?),
            None => (authority, None),
        };
        (validate_host_name(h)?, p)
    };
    let port = port.unwrap_or(if https { 443 } else { 80 });
    let path_and_query = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    Ok(ParsedUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn parse_port(after_host: &str) -> Result<Option<u16>, NotifyError> {
    if after_host.is_empty() {
        return Ok(None);
    }
    let digits = after_host
        .strip_prefix(':')
        .filter(|d| !d.is_empty() && d.len() <= 5 && d.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| NotifyError::Egress("URL has an invalid port".to_owned()))?;
    match digits.parse::<u16>() {
        Ok(0) | Err(_) => Err(NotifyError::Egress("URL has an invalid port".to_owned())),
        Ok(p) => Ok(Some(p)),
    }
}

/// Validates a DNS host name or dotted-quad IPv4 literal and returns it in
/// lower case without a trailing dot.
///
/// # Errors
///
/// [`NotifyError::Egress`] for empty or over-long names, bad labels, and the
/// numeric spellings that some resolvers read as IPv4 addresses.
pub fn validate_host_name(raw: &str) -> Result<String, NotifyError> {
    let refuse = |why: &str| Err(NotifyError::Egress(why.to_owned()));
    let host = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return refuse("host name is empty or too long");
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(host);
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        let ok = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return refuse("host name has an invalid label");
        }
    }
    // A name whose last label is numeric (or hex) is an alternative IPv4
    // spelling to some resolvers (`127.1`, `0x7f.0.0.1`, `2130706433`).
    if labels.last().is_some_and(|last| {
        last.bytes().all(|b| b.is_ascii_digit())
            || (last.starts_with("0x") && last[2..].bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return refuse("host name looks like a non-canonical IP address");
    }
    Ok(host)
}

/// Resolves host names. A trait so tests never touch DNS.
pub trait Resolver: Send + Sync {
    /// The addresses of `host`.
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>>;
}

/// The system resolver, through Tokio.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port)).await?;
            Ok(addrs.map(|a| a.ip()).collect())
        })
    }
}

/// A destination that passed the egress check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedTarget {
    /// The host name, for TLS server name indication and the `Host` header.
    pub host: String,
    /// The addresses to connect to, in resolver order.
    pub addrs: Vec<SocketAddr>,
}

fn is_always_blocked_v4(v4: Ipv4Addr) -> bool {
    // Link-local 169.254.0.0/16 (includes metadata endpoints 169.254.169.254
    // and 169.254.170.2) plus metadata endpoint 100.100.100.200.
    v4.is_link_local() || v4 == Ipv4Addr::new(100, 100, 100, 200)
}

/// Whether `ip` is a link-local or cloud metadata address that is
/// unconditionally blocked before any host or CIDR allowlist:
///
/// - IPv4 link-local (`169.254.0.0/16`, including `169.254.169.254` and
///   `169.254.170.2`) and cloud metadata (`100.100.100.200`);
/// - IPv6 link-local (`fe80::/10`) and IPv6 cloud metadata (`fd00:ec2::254`);
/// - IPv6 addresses embedding an always-blocked IPv4 address via IPv4-mapped
///   (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`), IPv4-translated
///   (`::ffff:0:a.b.c.d/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), or
///   6to4 (`2002::/16`).
#[must_use]
pub fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_always_blocked_v4(v4),
        IpAddr::V6(v6) => {
            let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
            if (s0 & 0xffc0) == 0xfe80 {
                return true;
            }
            if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_always_blocked_v4(v4);
            }
            let o = v6.octets();
            let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
            // Deprecated IPv4-compatible `::a.b.c.d`.
            if [s0, s1, s2, s3, s4, s5] == [0; 6] && (s6 != 0 || s7 > 1) {
                return is_always_blocked_v4(tail);
            }
            // IPv4-translated `::ffff:0:a.b.c.d/96` (RFC 2765 SIIT).
            if [s0, s1, s2, s3] == [0; 4] && s4 == 0xffff && s5 == 0 {
                return is_always_blocked_v4(tail);
            }
            // NAT64 well-known `64:ff9b::/96` and local-use `64:ff9b:1::/48`.
            if s0 == 0x0064 && s1 == 0xff9b && ([s2, s3, s4, s5] == [0; 4] || s2 == 0x0001) {
                return is_always_blocked_v4(tail);
            }
            // 6to4 `2002:aabb:ccdd::/48`.
            if s0 == 0x2002 {
                return is_always_blocked_v4(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
            }
            false
        }
    }
}

/// The outbound connection policy for notifications.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    /// Hosts that may resolve to private or loopback addresses (for
    /// example an internal mail relay). Compared without case.
    pub allow_hosts: Vec<String>,
    /// Allow plain `http://` URLs. Off by default; for lab use only.
    pub allow_http: bool,
}

impl EgressPolicy {
    /// Whether `host` is on the explicit allowlist.
    #[must_use]
    pub fn is_allowlisted(&self, host: &str) -> bool {
        self.allow_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
    }

    /// Parses `raw` and checks it against this policy.
    ///
    /// # Errors
    ///
    /// As [`parse_url`] and [`EgressPolicy::check`].
    pub async fn check_url(
        &self,
        raw: &str,
        resolver: &dyn Resolver,
    ) -> Result<(ParsedUrl, CheckedTarget), NotifyError> {
        let url = parse_url(raw, self.allow_http)?;
        let target = self.check(&url.host, url.port, resolver).await?;
        Ok((url, target))
    }

    /// Resolves `host` and refuses it unless every address is public or the
    /// host is allowlisted.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Egress`] for blocked names and addresses, and a
    /// retryable delivery error when resolution fails.
    pub async fn check(
        &self,
        host: &str,
        port: u16,
        resolver: &dyn Resolver,
    ) -> Result<CheckedTarget, NotifyError> {
        let host = match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => host.to_ascii_lowercase(),
            _ => validate_host_name(host)?,
        };
        let allowlisted = self.is_allowlisted(&host);
        if !allowlisted
            && (host == "localhost"
                || host.ends_with(".localhost")
                || host.ends_with(".local")
                || host.ends_with(".internal"))
        {
            return Err(NotifyError::Egress(format!(
                "host `{host}` is internal and not allowlisted"
            )));
        }
        let ips = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => resolver
                .lookup(&host, port)
                .await
                .map_err(|e| NotifyError::retryable(format!("cannot resolve `{host}`: {e}")))?,
        };
        if ips.is_empty() {
            return Err(NotifyError::retryable(format!(
                "`{host}` resolved to no addresses"
            )));
        }
        // Link-local and cloud metadata addresses are never allowed, even when
        // the host is explicitly allowlisted.
        if let Some(bad) = ips.iter().find(|ip| is_always_blocked_ip(**ip)) {
            return Err(NotifyError::Egress(format!(
                "`{host}` resolves to link-local or metadata address {bad}"
            )));
        }
        if !allowlisted && let Some(bad) = ips.iter().find(|ip| !crate::net::is_public(**ip)) {
            return Err(NotifyError::Egress(format!(
                "`{host}` resolves to non-public address {bad}"
            )));
        }
        Ok(CheckedTarget {
            host,
            addrs: ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A resolver backed by a fixed map.
    #[derive(Default)]
    pub struct StaticResolver(pub BTreeMap<String, Vec<IpAddr>>);

    impl StaticResolver {
        pub fn with(entries: &[(&str, &str)]) -> Self {
            let mut map: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
            for (h, ip) in entries {
                map.entry((*h).to_owned())
                    .or_default()
                    .push(ip.parse().unwrap());
            }
            Self(map)
        }
    }

    impl Resolver for StaticResolver {
        fn lookup<'a>(
            &'a self,
            host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
            let r =
                self.0.get(host).cloned().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no such host")
                });
            Box::pin(async move { r })
        }
    }

    #[test]
    fn plain_https_urls_parse() {
        let u = parse_url("https://Hooks.Example.com/services/T1?x=1", false).unwrap();
        assert!(u.https);
        assert_eq!(u.host, "hooks.example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path_and_query, "/services/T1?x=1");
        assert_eq!(u.authority(), "hooks.example.com");
        let u = parse_url("https://[2001:4860::1]:8443", false).unwrap();
        assert_eq!(u.host, "2001:4860::1");
        assert_eq!(u.authority(), "[2001:4860::1]:8443");
        assert_eq!(u.path_and_query, "/");
        let u = parse_url("https://example.com?q", false).unwrap();
        assert_eq!(u.path_and_query, "/?q");
    }

    #[test]
    fn hostile_urls_are_refused() {
        for bad in [
            "http://example.com/",
            "ftp://example.com/",
            "file:///etc/passwd",
            "//example.com",
            "https://user:pw@example.com/",
            "https://example.com@evil.test/",
            "https://example.com/#frag",
            "https://exa mple.com/",
            "https://example.com/\r\nHost: x",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://example.com:/",
            "https://0x7f.0.0.1/",
            "https://2130706433/",
            "https://127.1/",
            "https://[::1/",
            "https://[not-ip]/",
            "https://-bad-.example/",
            "https://ex%61mple.com/",
            "https://exämple.com/",
            "https://a\\b.example/",
            "https:///path",
        ] {
            assert!(parse_url(bad, false).is_err(), "{bad}");
        }
        assert!(parse_url(&format!("https://e.com/{}", "a".repeat(MAX_URL_LEN)), false).is_err());
    }

    #[test]
    fn http_is_allowed_only_when_the_policy_says_so() {
        assert!(parse_url("http://example.com/", true).is_ok());
    }

    #[test]
    fn error_messages_never_echo_the_url() {
        let secret = "https://user:supersecret@example.com/";
        let e = parse_url(secret, false).unwrap_err();
        assert!(!e.to_string().contains("supersecret"));
    }

    #[tokio::test]
    async fn private_and_loopback_destinations_are_refused() {
        let policy = EgressPolicy::default();
        let r = StaticResolver::with(&[
            ("internal.example.com", "10.0.0.5"),
            ("mixed.example.com", "93.184.216.34"),
            ("mixed.example.com", "127.0.0.1"),
            ("meta.example.com", "169.254.169.254"),
            ("v6.example.com", "fd00::1"),
            ("mapped.example.com", "::ffff:127.0.0.1"),
            ("public.example.com", "93.184.216.34"),
        ]);
        for url in [
            "https://internal.example.com/",
            "https://mixed.example.com/",
            "https://meta.example.com/",
            "https://v6.example.com/",
            "https://mapped.example.com/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://mail.corp.internal/",
            "https://printer.local/",
        ] {
            let e = policy.check_url(url, &r).await.unwrap_err();
            assert!(matches!(e, NotifyError::Egress(_)), "{url}: {e:?}");
        }
        let (_, t) = policy
            .check_url("https://public.example.com/x", &r)
            .await
            .unwrap();
        assert_eq!(t.addrs, vec!["93.184.216.34:443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn allowlisted_hosts_may_be_internal() {
        let policy = EgressPolicy {
            allow_hosts: vec!["relay.corp.internal".into()],
            allow_http: false,
        };
        let r = StaticResolver::with(&[("relay.corp.internal", "10.1.2.3")]);
        let t = policy.check("relay.corp.internal", 587, &r).await.unwrap();
        assert_eq!(t.addrs, vec!["10.1.2.3:587".parse().unwrap()]);
    }

    #[tokio::test]
    async fn allowlisted_hosts_cannot_reach_link_local_or_cloud_metadata() {
        let cases = [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.1.5",
            "100.100.100.200",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "::169.254.169.254",
            "::ffff:0:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b::6464:64c8",
            "2002:a9fe:a9fe::1",
            "2002:6464:64c8::1",
        ];
        for ip in cases {
            assert!(is_always_blocked_ip(ip.parse().unwrap()), "{ip}");
            let policy = EgressPolicy {
                allow_hosts: vec!["relay.corp.internal".into(), ip.to_owned()],
                allow_http: false,
            };
            let r = StaticResolver::with(&[("relay.corp.internal", ip)]);
            let err = policy
                .check("relay.corp.internal", 443, &r)
                .await
                .unwrap_err();
            assert!(
                matches!(err, NotifyError::Egress(_)),
                "allowlisted host resolving to {ip} must be refused: {err:?}"
            );
            let lit_err = policy.check(ip, 443, &r).await.unwrap_err();
            assert!(
                matches!(lit_err, NotifyError::Egress(_)),
                "allowlisted literal {ip} must be refused: {lit_err:?}"
            );
        }
        // Regular RFC 1918 and loopback addresses are NOT always-blocked so
        // explicit allowlists still work for on-premises relays.
        for ip in [
            "10.1.2.3",
            "192.168.1.10",
            "127.0.0.1",
            "100.64.0.1",
            "fd00::1",
        ] {
            assert!(!is_always_blocked_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn resolution_failure_is_retryable() {
        let e = EgressPolicy::default()
            .check("missing.example.com", 443, &StaticResolver::default())
            .await
            .unwrap_err();
        assert!(e.is_retryable());
    }
}
