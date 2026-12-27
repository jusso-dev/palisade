//! Outbound HTTPS for identity providers (#204): OIDC discovery, JWKS,
//! token exchange and SAML metadata URLs.
//!
//! SSRF defences:
//! - `https://` only, no userinfo, no redirects followed;
//! - the host is resolved once, every address is checked against the
//!   private/loopback/link-local/metadata block list (#229), and the TCP
//!   connection is made to that checked address (so DNS rebinding between
//!   check and use is not possible); hosts on the connection's explicit
//!   network allowlist may resolve to private addresses (on-premises IdPs);
//! - TLS is verified against the OS root store with the URL host as the
//!   server name;
//! - connect and total timeouts, and a response size cap.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;
use rustls::pki_types::ServerName;

use super::super::api::is_blocked_ssrf_ip;

/// Largest response body accepted (1 MiB).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);

/// An outbound fetch failure. Messages name the problem, never response
/// bodies or credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchError(pub String);

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn fail(msg: impl Into<String>) -> FetchError {
    FetchError(msg.into())
}

/// A boxed future returned by [`HttpsFetch`].
pub type FetchFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, FetchError>> + Send + 'a>>;

/// An outbound HTTPS request.
#[derive(Debug, Clone)]
pub struct FetchRequest {
    /// Absolute `https://` URL.
    pub url: String,
    /// `application/x-www-form-urlencoded` body; `None` for GET.
    pub form_body: Option<String>,
    /// Optional `Authorization` header value.
    pub authorization: Option<String>,
    /// Hosts permitted to resolve to private addresses.
    pub network_allowlist: Vec<String>,
}

/// Performs outbound HTTPS requests; injectable for tests.
pub trait HttpsFetch: Send + Sync + std::fmt::Debug {
    /// Executes `req` and returns the body of a 2xx response.
    fn fetch(&self, req: FetchRequest) -> FetchFuture<'_>;
}

struct ParsedUrl {
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_https(url: &str) -> Result<ParsedUrl, FetchError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| fail("identity provider URLs must use https://"))?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(fail("URL must have a host and no embedded credentials"));
    }
    let path = path.split('#').next().unwrap_or("/");
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    let (host, port) = if let Some(b) = authority.strip_prefix('[') {
        let (h, tail) = b
            .split_once(']')
            .ok_or_else(|| fail("malformed IPv6 host"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| fail("invalid port"))?,
            None if tail.is_empty() => 443,
            None => return Err(fail("malformed authority")),
        };
        (h.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), p.parse().map_err(|_| fail("invalid port"))?)
    } else {
        (authority.to_owned(), 443)
    };
    if host.is_empty() || port == 0 {
        return Err(fail("invalid host or port"));
    }
    Ok(ParsedUrl {
        host: host.to_ascii_lowercase(),
        port,
        path_and_query: path,
    })
}

/// Returns `true` for link-local and cloud metadata addresses that are
/// unconditionally blocked even when a host appears on `network_allowlist`:
/// IPv4 link-local (`169.254.0.0/16`), IPv6 link-local (`fe80::/10`), IPv6
/// cloud metadata (`fd00:ec2::254`), and IPv6 encodings carrying an IPv4
/// link-local address (`::ffff:169.254.0.0/112`, `::169.254.0.0/112`, NAT64
/// `64:ff9b::169.254.0.0/112` / `64:ff9b:1::/48`, and 6to4 `2002:a9fe::/32`).
#[must_use]
pub(crate) fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
            if (s0 & 0xffc0) == 0xfe80 {
                return true;
            }
            if v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_link_local();
            }
            if [s0, s1, s2, s3, s4, s5] == [0, 0, 0, 0, 0, 0] {
                let v4 = std::net::Ipv4Addr::from((u32::from(s6) << 16) | u32::from(s7));
                if v4.is_link_local() {
                    return true;
                }
            }
            if (s0 == 0x0064 && s1 == 0xff9b && [s2, s3, s4, s5] == [0, 0, 0, 0])
                || (s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001)
            {
                let v4 = std::net::Ipv4Addr::from((u32::from(s6) << 16) | u32::from(s7));
                if v4.is_link_local() {
                    return true;
                }
            }
            if s0 == 0x2002 {
                let v4 = std::net::Ipv4Addr::from((u32::from(s1) << 16) | u32::from(s2));
                if v4.is_link_local() {
                    return true;
                }
            }
            false
        }
    }
}

/// Resolves `host` and returns the first address allowed by SSRF policy.
async fn resolve_checked(
    host: &str,
    port: u16,
    allowlist: &[String],
) -> Result<SocketAddr, FetchError> {
    let allow_private = allowlist
        .iter()
        .any(|a| a.trim().eq_ignore_ascii_case(host));
    if !allow_private
        && (host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal"))
    {
        return Err(fail(format!("host '{host}' is blocked by SSRF policy")));
    }
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| fail("DNS resolution timed out"))?
            .map_err(|_| fail(format!("could not resolve '{host}'")))?
            .collect();
    if addrs.is_empty() {
        return Err(fail(format!("'{host}' has no addresses")));
    }
    // Link-local and cloud metadata addresses are never allowed, even when
    // allowlisted.
    if addrs.iter().any(|a| is_always_blocked_ip(a.ip())) {
        return Err(fail(format!(
            "'{host}' resolves to a link-local or metadata address unconditionally blocked by SSRF policy"
        )));
    }
    // Every address must pass, so a resolver cannot mix a public and a
    // private answer and have the private one picked.
    if !allow_private && addrs.iter().any(|a| is_blocked_ssrf_ip(a.ip())) {
        return Err(fail(format!(
            "'{host}' resolves to a private, loopback or link-local address blocked by SSRF policy"
        )));
    }
    Ok(addrs[0])
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, FetchError> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for c in native.certs {
                let _ = roots.add(c);
            }
            if roots.is_empty() {
                return Err("no trusted root certificates are available".to_owned());
            }
            let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map(|b| Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(fail)
}

/// The production fetcher.
#[derive(Debug, Default)]
pub struct HyperFetch;

impl HttpsFetch for HyperFetch {
    fn fetch(&self, req: FetchRequest) -> FetchFuture<'_> {
        Box::pin(async move {
            tokio::time::timeout(TOTAL_TIMEOUT, fetch_inner(req))
                .await
                .map_err(|_| fail("identity provider request timed out"))?
        })
    }
}

/// The HTTP `Host` value for `host` (unbracketed) and `port`: IPv6
/// literals are bracketed again (RFC 9110 §7.2), and the default port is
/// omitted.
fn host_header(host: &str, port: u16) -> String {
    let h = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 443 {
        h
    } else {
        format!("{h}:{port}")
    }
}

async fn fetch_inner(req: FetchRequest) -> Result<Vec<u8>, FetchError> {
    let url = parse_https(&req.url)?;
    let addr = resolve_checked(&url.host, url.port, &req.network_allowlist).await?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| fail("connection timed out"))?
        .map_err(|_| fail("could not connect to the identity provider"))?;
    let server_name = match url.host.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => {
            ServerName::try_from(url.host.clone()).map_err(|_| fail("invalid TLS server name"))?
        }
    };
    let tls = tokio_rustls::TlsConnector::from(tls_config()?)
        .connect(server_name, tcp)
        .await
        .map_err(|_| fail("TLS handshake with the identity provider failed"))?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .map_err(|_| fail("HTTP handshake failed"))?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let host_header = host_header(&url.host, url.port);
    let mut builder = hyper::Request::builder()
        .uri(&url.path_and_query)
        .header(hyper::header::HOST, host_header)
        .header(
            hyper::header::ACCEPT,
            "application/json, application/xml;q=0.9",
        )
        .header(hyper::header::USER_AGENT, "palisade-server");
    if let Some(a) = &req.authorization {
        builder = builder.header(hyper::header::AUTHORIZATION, a);
    }
    let request = if let Some(body) = req.form_body {
        builder
            .method(hyper::Method::POST)
            .header(
                hyper::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(Full::new(Bytes::from(body)))
    } else {
        builder
            .method(hyper::Method::GET)
            .body(Full::new(Bytes::new()))
    }
    .map_err(|_| fail("could not build the request"))?;
    let resp = sender
        .send_request(request)
        .await
        .map_err(|_| fail("identity provider request failed"))?;
    let status = resp.status();
    if status.is_redirection() {
        driver.abort();
        return Err(fail(
            "identity provider redirected; redirects are not followed",
        ));
    }
    if !status.is_success() {
        driver.abort();
        return Err(fail(format!(
            "identity provider returned HTTP {}",
            status.as_u16()
        )));
    }
    let body = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(|_| fail("identity provider response is too large or was cut off"))?
        .to_bytes();
    driver.abort();
    Ok(body.to_vec())
}

#[cfg(test)]
pub(crate) mod fake {
    //! A canned-response fetcher for tests.

    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::{FetchError, FetchFuture, FetchRequest, HttpsFetch};

    /// Returns canned bodies by URL and records requests.
    #[derive(Debug, Default)]
    pub struct FakeFetch {
        pub responses: Mutex<BTreeMap<String, Vec<u8>>>,
        pub requests: Mutex<Vec<FetchRequest>>,
    }

    impl FakeFetch {
        pub fn set(&self, url: &str, body: impl Into<Vec<u8>>) {
            self.responses
                .lock()
                .unwrap()
                .insert(url.to_owned(), body.into());
        }
    }

    impl HttpsFetch for FakeFetch {
        fn fetch(&self, req: FetchRequest) -> FetchFuture<'_> {
            let body = self.responses.lock().unwrap().get(&req.url).cloned();
            self.requests.lock().unwrap().push(req);
            Box::pin(async move { body.ok_or_else(|| FetchError("no canned response".to_owned())) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_brackets_ipv6_and_keeps_default_port_implicit() {
        assert_eq!(host_header("idp.example.test", 443), "idp.example.test");
        assert_eq!(
            host_header("idp.example.test", 8443),
            "idp.example.test:8443"
        );
        assert_eq!(host_header("2001:db8::1", 443), "[2001:db8::1]");
        assert_eq!(host_header("2001:db8::1", 8443), "[2001:db8::1]:8443");
        assert_eq!(host_header("192.0.2.1", 8443), "192.0.2.1:8443");
    }

    #[test]
    fn url_parsing_requires_https_and_rejects_userinfo() {
        assert!(parse_https("http://idp.example.test/").is_err());
        assert!(parse_https("https://user:pw@idp.example.test/").is_err());
        assert!(parse_https("https:///path").is_err());
        let u = parse_https("https://IdP.Example.test:8443/a/b?c=d#frag").unwrap();
        assert_eq!(u.host, "idp.example.test");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path_and_query, "/a/b?c=d");
        let u = parse_https("https://[2001:db8::1]/x").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, 443);
        assert_eq!(
            parse_https("https://h.test?x=1").unwrap().path_and_query,
            "/?x=1"
        );
    }

    #[tokio::test]
    async fn private_and_metadata_addresses_are_blocked_unless_allowlisted() {
        for host in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.5",
            "::1",
            "localhost",
            "idp.internal",
        ] {
            assert!(resolve_checked(host, 443, &[]).await.is_err(), "{host}");
        }
        assert!(
            resolve_checked("127.0.0.1", 443, &["127.0.0.1".to_owned()])
                .await
                .is_ok()
        );
        let e = HyperFetch
            .fetch(FetchRequest {
                url: "https://169.254.169.254/latest/meta-data".to_owned(),
                form_body: None,
                authorization: None,
                network_allowlist: Vec::new(),
            })
            .await
            .unwrap_err();
        assert!(e.0.contains("SSRF"), "{e}");
    }

    #[tokio::test]
    async fn ipv6_forms_of_internal_ipv4_addresses_are_refused() {
        for host in [
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "::7f00:1",
            "::ffff:10.0.0.1",
            "0.0.0.1",
            "192.0.0.8",
            "198.18.0.1",
        ] {
            let e = resolve_checked(host, 443, &[]).await.unwrap_err();
            assert!(e.0.contains("SSRF"), "{host}: {}", e.0);
        }
        assert!(resolve_checked("8.8.8.8", 443, &[]).await.is_ok());
    }

    #[tokio::test]
    async fn link_local_and_metadata_addresses_stay_blocked_even_when_allowlisted() {
        for host in [
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "febf::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::",
        ] {
            let allow = vec![host.to_owned()];
            let e = resolve_checked(host, 443, &allow).await.unwrap_err();
            assert!(
                e.0.contains("SSRF"),
                "{host} must stay blocked even when allowlisted: {}",
                e.0
            );
        }
    }
}
