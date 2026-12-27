//! Web address parsing and normalisation for web control (#184).
//!
//! Rules and requests are compared on a normalised form, so two spellings
//! of one address match the same rules:
//!
//! - The scheme and host are lower-cased, and a trailing `.` on the host
//!   is removed.
//! - User information (`user:pass@`) is dropped; it never names the site.
//! - The default port of the scheme is dropped.
//! - Hosts that read as IPv4 addresses in any form a browser accepts
//!   (`2130706433`, `0x7f.1`, `0177.0.0.1`) become dotted-quad addresses,
//!   so a numeric spelling cannot escape an address rule or reach a site
//!   a domain rule would have caught by its name.
//! - In the path, percent-escapes of unreserved characters are decoded
//!   (`/%62locked` is `/blocked`), other escapes are upper-cased, and `.`
//!   and `..` segments are resolved. The fragment is dropped.
//! - Repeated slashes are kept, as browsers keep them: `/a//b` can be a
//!   different resource from `/a/b`. Many servers merge them, so a rule that
//!   restricts also matches the merged spellings
//!   ([`ParsedUrl::merged_paths`]); an allow does not.
//!
//! Hosts must be ASCII: browsers send internationalised names in their
//! `xn--` form, and any other byte is refused rather than guessed at.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The longest web address accepted, in bytes.
pub const MAX_URL_BYTES: usize = 8192;

/// The host of a web address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Host {
    /// A DNS name, lower-case, without a trailing dot.
    Domain(String),
    /// An IP address.
    Ip(IpAddr),
}

impl Host {
    /// Parses and normalises a host: a DNS name, an IPv4 address in any
    /// form a browser accepts, or a bracketed or bare IPv6 address.
    ///
    /// # Errors
    ///
    /// Returns why the text is not a host.
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        if let Some(inner) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            return inner
                .parse::<Ipv6Addr>()
                .map(|ip| Self::Ip(crate::ops::net::canonical(IpAddr::V6(ip))))
                .map_err(|_| UrlError::BadHost);
        }
        if raw.contains(':') {
            return raw
                .parse::<Ipv6Addr>()
                .map(|ip| Self::Ip(crate::ops::net::canonical(IpAddr::V6(ip))))
                .map_err(|_| UrlError::BadHost);
        }
        let lower = raw.to_ascii_lowercase();
        let name = lower.strip_suffix('.').unwrap_or(&lower);
        if name.is_empty() || name.len() > 253 {
            return Err(UrlError::BadHost);
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return Err(UrlError::BadHost);
        }
        if name
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
        {
            return Err(UrlError::BadHost);
        }
        if ends_in_number(name) {
            return parse_ipv4(name)
                .map(|ip| Self::Ip(IpAddr::V4(ip)))
                .ok_or(UrlError::BadHost);
        }
        Ok(Self::Domain(name.to_owned()))
    }

    /// The DNS name, if the host is one.
    #[must_use]
    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Domain(d) => Some(d),
            Self::Ip(_) => None,
        }
    }

    /// The address, if the host is one.
    #[must_use]
    pub const fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(d) => f.write_str(d),
            Self::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
        }
    }
}

/// Why a web address could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlError {
    /// Longer than [`MAX_URL_BYTES`].
    TooLong,
    /// No `scheme://`.
    NoScheme,
    /// The scheme has characters a scheme cannot.
    BadScheme,
    /// The host is empty or not a DNS name or IP address.
    BadHost,
    /// The port is not a number from 0 to 65535.
    BadPort,
    /// Control characters, spaces or a bad percent-escape.
    BadCharacter,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the address is too long",
            Self::NoScheme => "the address has no `scheme://`",
            Self::BadScheme => "the scheme is not valid",
            Self::BadHost => "the host is not a DNS name or an IP address",
            Self::BadPort => "the port is not valid",
            Self::BadCharacter => "the address has a character or escape that is not allowed",
        })
    }
}

impl std::error::Error for UrlError {}

/// A parsed, normalised web address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParsedUrl {
    scheme: String,
    host: Host,
    port: Option<u16>,
    path: String,
    /// The path with repeated slashes merged before `..` is resolved, if it
    /// had any.
    merged_first: Option<String>,
    query: Option<String>,
}

impl ParsedUrl {
    /// Parses and normalises an absolute web address.
    ///
    /// # Errors
    ///
    /// Returns why the text is not an absolute address with a host.
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        if raw.len() > MAX_URL_BYTES {
            return Err(UrlError::TooLong);
        }
        let raw = raw.trim();
        if raw.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(UrlError::BadCharacter);
        }
        let (scheme, rest) = raw.split_once("://").ok_or(UrlError::NoScheme)?;
        if scheme.is_empty()
            || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(UrlError::BadScheme);
        }
        let scheme = scheme.to_ascii_lowercase();
        // Browsers treat `\` as `/` in special schemes.
        let rest = rest.replace('\\', "/");
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
        let (host_raw, port_raw) = split_port(host_port)?;
        let host = Host::parse(&percent_decode_host(host_raw)?)?;
        let port = match port_raw {
            None | Some("") => None,
            Some(p) => Some(p.parse::<u16>().map_err(|_| UrlError::BadPort)?),
        };
        let port = port.filter(|p| Some(*p) != default_port(&scheme));
        let tail = tail.split_once('#').map_or(tail, |(before, _)| before);
        let (path_raw, query) = match tail.split_once('?') {
            Some((p, q)) => (p, Some(q.to_owned())),
            None => (tail, None),
        };
        let (path, merged_first) = normalise_path(path_raw)?;
        Ok(Self {
            scheme,
            host,
            port,
            path,
            merged_first,
            query,
        })
    }

    /// The scheme, lower-case.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The host.
    #[must_use]
    pub const fn host(&self) -> &Host {
        &self.host
    }

    /// The port, unless it is the scheme's default.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// The port the address reaches: its own, or the scheme's default.
    #[must_use]
    pub fn effective_port(&self) -> Option<u16> {
        self.port.or_else(|| default_port(&self.scheme))
    }

    /// The normalised path. Always starts with `/`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The paths a server that merges repeated slashes may resolve this
    /// address to. Only rules that restrict may match on these: the browser
    /// asks for [`Self::path`].
    pub(super) fn merged_paths(&self) -> impl Iterator<Item = String> + '_ {
        std::iter::once(merge_slashes(&self.path)).chain(self.merged_first.clone())
    }

    /// The query, without the `?`.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Whether the scheme is one web control decides (`http`, `https`,
    /// `ws`, `wss`).
    #[must_use]
    pub fn is_web(&self) -> bool {
        matches!(self.scheme.as_str(), "http" | "https" | "ws" | "wss")
    }

    /// The path followed by `?` and the query, if there is one.
    #[must_use]
    pub fn path_and_query(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }
}

impl fmt::Display for ParsedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme, self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        f.write_str(&self.path)?;
        if let Some(q) = &self.query {
            write!(f, "?{q}")?;
        }
        Ok(())
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// Whether the authority of `rest`, an address without its scheme, names a
/// port, even the scheme's default.
pub(super) fn names_port(rest: &str) -> bool {
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    matches!(split_port(host_port), Ok((_, Some(port))) if !port.is_empty())
}

fn split_port(host_port: &str) -> Result<(&str, Option<&str>), UrlError> {
    if host_port.starts_with('[') {
        let close = host_port.find(']').ok_or(UrlError::BadHost)?;
        let (host, rest) = host_port.split_at(close.saturating_add(1));
        return match rest.strip_prefix(':') {
            Some(port) => Ok((host, Some(port))),
            None if rest.is_empty() => Ok((host, None)),
            None => Err(UrlError::BadHost),
        };
    }
    Ok(match host_port.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (host_port, None),
    })
}

/// Decodes percent-escapes in a host, as browsers do before parsing it.
fn percent_decode_host(raw: &str) -> Result<String, UrlError> {
    if !raw.contains('%') {
        return Ok(raw.to_owned());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let value = hex_pair(bytes, i).ok_or(UrlError::BadCharacter)?;
            out.push(value);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8(out).map_err(|_| UrlError::BadHost)
}

fn hex_pair(bytes: &[u8], at: usize) -> Option<u8> {
    let hi = hex_value(*bytes.get(at.checked_add(1)?)?)?;
    let lo = hex_value(*bytes.get(at.checked_add(2)?)?)?;
    Some(hi.wrapping_mul(16).wrapping_add(lo))
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Replaces each run of `/` in `path` with one.
pub(super) fn merge_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        if ch != '/' || !out.ends_with('/') {
            out.push(ch);
        }
    }
    out
}

/// Normalises a path: unreserved escapes decoded, other escapes upper-case,
/// dot segments resolved, and an empty path as `/`. If the path repeats a
/// slash, the second value is the path a server that merges slashes before it
/// resolves dot segments would see.
fn normalise_path(raw: &str) -> Result<(String, Option<String>), UrlError> {
    let bytes = raw.as_bytes();
    let mut decoded = String::with_capacity(raw.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let value = hex_pair(bytes, i).ok_or(UrlError::BadCharacter)?;
            if is_unreserved(value) {
                decoded.push(char::from(value));
            } else {
                decoded.push('%');
                decoded.push_str(&format!("{value:02X}"));
            }
            i = i.saturating_add(3);
        } else {
            // Non-ASCII bytes stay as they are: they are part of a valid
            // UTF-8 sequence, because `raw` is a `str`.
            let ch = raw
                .get(i..)
                .and_then(|s| s.chars().next())
                .unwrap_or('\u{fffd}');
            decoded.push(ch);
            i = i.saturating_add(ch.len_utf8());
        }
    }
    let merged = merge_slashes(&decoded);
    let path = resolve_dot_segments(&decoded);
    let merged_first = (merged != decoded).then(|| resolve_dot_segments(&merged));
    Ok((path, merged_first))
}

/// Resolves the `.` and `..` segments of a path. Leading slashes become one.
fn resolve_dot_segments(decoded: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    let trailing = decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/..");
    for segment in decoded.split('/').skip_while(|s| s.is_empty()) {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    let mut path = String::with_capacity(decoded.len().saturating_add(1));
    for segment in &segments {
        path.push('/');
        path.push_str(segment);
    }
    if path.is_empty() || (trailing && !path.ends_with('/')) {
        path.push('/');
    }
    path
}

fn ends_in_number(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or("");
    !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || (last.len() > 1
                && last.starts_with("0x")
                && last.bytes().skip(2).all(|b| b.is_ascii_hexdigit())))
}

/// Parses an IPv4 host the way browsers do: one to four parts, each
/// decimal, octal (leading `0`) or hexadecimal (`0x`), the last filling the
/// remaining bytes.
fn parse_ipv4(name: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for part in &parts {
        numbers.push(parse_ipv4_number(part)?);
    }
    let (last, init) = numbers.split_last()?;
    if init.iter().any(|n| *n > 255) {
        return None;
    }
    let remaining = 4usize.saturating_sub(init.len());
    let limit = 1u64.checked_shl(u32::try_from(remaining.saturating_mul(8)).ok()?)?;
    if *last >= limit {
        return None;
    }
    let mut value = *last;
    for (i, n) in init.iter().enumerate() {
        let shift = u32::try_from(24usize.saturating_sub(i.saturating_mul(8))).ok()?;
        value = value.checked_add(n.checked_shl(shift)?)?;
    }
    u32::try_from(value).ok().map(Ipv4Addr::from)
}

fn parse_ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(hex) = part.strip_prefix("0x") {
        (hex, 16)
    } else if part.len() > 1 && part.starts_with('0') {
        (&part[1..], 8)
    } else {
        (part, 10)
    };
    if digits.is_empty() {
        return Some(0);
    }
    if digits.len() > 12 {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// Whether `host` is `domain` or, with `include_subdomains`, a name under
/// it. Both must be normalised.
#[must_use]
pub fn domain_matches(host: &str, domain: &str, include_subdomains: bool) -> bool {
    host == domain
        || (include_subdomains
            && host.len() > domain.len()
            && host.ends_with(domain)
            && host
                .as_bytes()
                .get(host.len().saturating_sub(domain.len()).saturating_sub(1))
                == Some(&b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_scheme_host_port_and_path() {
        let u =
            ParsedUrl::parse("HTTPS://User:pw@Example.COM.:443/a/./b/../%64ocs/?q=1#frag").unwrap();
        assert_eq!(u.scheme(), "https");
        assert_eq!(u.host(), &Host::Domain("example.com".into()));
        assert_eq!(u.port(), None);
        assert_eq!(u.path(), "/a/docs/");
        assert_eq!(u.query(), Some("q=1"));
        assert_eq!(u.to_string(), "https://example.com/a/docs/?q=1");
    }

    #[test]
    fn keeps_reserved_escapes_upper_case() {
        let u = ParsedUrl::parse("http://h/a%2fb%3f").unwrap();
        assert_eq!(u.path(), "/a%2Fb%3F");
    }

    #[test]
    fn numeric_hosts_are_ipv4() {
        for raw in [
            "http://2130706433/",
            "http://0x7f.1/",
            "http://0177.0.0.1/",
            "http://127.0.0.1/",
            "http://127.1/",
        ] {
            let u = ParsedUrl::parse(raw).unwrap();
            assert_eq!(
                u.host().ip(),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                "{raw}"
            );
        }
        assert!(ParsedUrl::parse("http://256.0.0.1/").is_err());
        assert!(ParsedUrl::parse("http://1.2.3.4.5/").is_err());
    }

    #[test]
    fn ipv6_hosts() {
        let u = ParsedUrl::parse("http://[::1]:8080/x").unwrap();
        assert_eq!(u.host().ip(), Some("::1".parse().unwrap()));
        assert_eq!(u.port(), Some(8080));
        assert_eq!(u.to_string(), "http://[::1]:8080/x");
    }

    #[test]
    fn refuses_bad_input() {
        assert_eq!(ParsedUrl::parse("example.com"), Err(UrlError::NoScheme));
        assert_eq!(
            ParsedUrl::parse("http://exa mple.com/"),
            Err(UrlError::BadCharacter)
        );
        assert_eq!(
            ParsedUrl::parse("http://ex\u{e4}mple.com/"),
            Err(UrlError::BadHost)
        );
        assert_eq!(ParsedUrl::parse("http://h:99999/"), Err(UrlError::BadPort));
        assert_eq!(ParsedUrl::parse("http:///x"), Err(UrlError::BadHost));
        assert_eq!(
            ParsedUrl::parse("http://h/%zz"),
            Err(UrlError::BadCharacter)
        );
        let long = format!("http://h/{}", "a".repeat(MAX_URL_BYTES));
        assert_eq!(ParsedUrl::parse(&long), Err(UrlError::TooLong));
    }

    #[test]
    fn backslashes_and_encoded_hosts() {
        let u = ParsedUrl::parse("https://example.com\\blocked\\x").unwrap();
        assert_eq!(u.path(), "/blocked/x");
        let u = ParsedUrl::parse("https://ex%61mple.com/").unwrap();
        assert_eq!(u.host().domain(), Some("example.com"));
    }

    #[test]
    fn domain_matching() {
        assert!(domain_matches("example.com", "example.com", false));
        assert!(domain_matches("a.example.com", "example.com", true));
        assert!(!domain_matches("a.example.com", "example.com", false));
        assert!(!domain_matches("badexample.com", "example.com", true));
    }

    #[test]
    fn host_forms_and_accessors() {
        assert_eq!(
            Host::parse("::1"),
            Ok(Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );
        assert_eq!(Host::parse("::zz"), Err(UrlError::BadHost));
        assert_eq!(Host::parse("[::zz]"), Err(UrlError::BadHost));
        assert_eq!(Host::parse("a..b"), Err(UrlError::BadHost));
        assert_eq!(Host::parse(&"a".repeat(64)), Err(UrlError::BadHost));
        // A bare `0x` is the number 0, as browsers read it.
        assert_eq!(
            Host::parse("0x"),
            Ok(Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
        );
        // The last part may not overflow the bytes left for it, and no part
        // may have more than 12 digits.
        assert_eq!(Host::parse("1.16777216"), Err(UrlError::BadHost));
        assert_eq!(Host::parse("1.99999999999999"), Err(UrlError::BadHost));
        assert_eq!(parse_ipv4_number(""), None);
        assert_eq!(Host::Domain("x.test".into()).ip(), None);
        assert_eq!(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).domain(), None);
        assert_eq!(Host::Domain("x.test".into()).to_string(), "x.test");
    }

    #[test]
    fn every_error_displays() {
        for e in [
            UrlError::TooLong,
            UrlError::NoScheme,
            UrlError::BadScheme,
            UrlError::BadHost,
            UrlError::BadPort,
            UrlError::BadCharacter,
        ] {
            assert!(!e.to_string().is_empty(), "{e:?}");
        }
        assert_eq!(ParsedUrl::parse("1http://h/"), Err(UrlError::BadScheme));
        assert_eq!(ParsedUrl::parse("ht_tp://h/"), Err(UrlError::BadScheme));
    }

    #[test]
    fn ports_queries_and_ipv6_authorities() {
        let u = ParsedUrl::parse("ftp://h:21/x?a=1").unwrap();
        assert_eq!(u.port(), Some(21));
        assert_eq!(u.path_and_query(), "/x?a=1");
        assert!(!u.is_web());
        let u = ParsedUrl::parse("http://h:/").unwrap();
        assert_eq!(u.port(), None);
        assert_eq!(u.path_and_query(), "/");
        assert_eq!(ParsedUrl::parse("http://[::1/"), Err(UrlError::BadHost));
        assert_eq!(ParsedUrl::parse("http://[::1]x/"), Err(UrlError::BadHost));
        assert_eq!(ParsedUrl::parse("http://[::1]/").unwrap().port(), None);
        assert_eq!(
            ParsedUrl::parse("http://h%zz/"),
            Err(UrlError::BadCharacter)
        );
        assert_eq!(ParsedUrl::parse("http://h%ff/"), Err(UrlError::BadHost));
    }

    #[test]
    fn path_dot_segments_and_non_ascii() {
        assert_eq!(ParsedUrl::parse("http://h/a/b/..").unwrap().path(), "/a/");
        assert_eq!(ParsedUrl::parse("http://h/a/.").unwrap().path(), "/a/");
        assert_eq!(ParsedUrl::parse("http://h/../..").unwrap().path(), "/");
        assert_eq!(
            ParsedUrl::parse("http://h/%C3%A9").unwrap().path(),
            "/%C3%A9"
        );
        assert_eq!(
            ParsedUrl::parse("http://h/caf\u{e9}").unwrap().path(),
            "/caf\u{e9}"
        );
        assert_eq!(
            ParsedUrl::parse("https://example.com//admin")
                .unwrap()
                .path(),
            "/admin"
        );
        // Repeated slashes stay in the address, and `..` removes the empty
        // segment, as in a browser. The merged spellings are separate.
        let spellings = |raw: &str| {
            let u = ParsedUrl::parse(raw).unwrap();
            (u.to_string(), u.merged_paths().collect::<Vec<_>>())
        };
        assert_eq!(
            spellings("https://h/support//../request"),
            (
                "https://h/support/request".to_owned(),
                vec!["/support/request".to_owned(), "/request".to_owned()]
            )
        );
        assert_eq!(
            spellings("https://h/a///b//?q"),
            (
                "https://h/a///b//?q".to_owned(),
                vec!["/a/b/".to_owned(), "/a/b/".to_owned()]
            )
        );
        assert_eq!(
            spellings("https://h/a/b"),
            ("https://h/a/b".to_owned(), vec!["/a/b".to_owned()])
        );
        // IPv4-mapped IPv6 hosts canonicalise to IPv4 so IP prefix rules match.
        assert_eq!(
            Host::parse("[::ffff:10.0.0.1]"),
            Ok(Host::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
        );
        assert_eq!(
            ParsedUrl::parse("http://[::ffff:10.0.0.1]/admin")
                .unwrap()
                .host(),
            &Host::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }
}
