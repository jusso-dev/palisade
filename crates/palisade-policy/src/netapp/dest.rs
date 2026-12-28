//! Destination matchers: addresses, host names, share paths and the
//! `intranet` / `internet` classification (#176).
//!
//! Host names are compared in folded ASCII form without a trailing dot.
//! Share paths are compared folded, with `/` read as `\` and no trailing
//! separator.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::native::simulate::wildcard_match_ci;
use crate::ops::net::{IpRange, canonical, parse_ip};

use super::model::IntranetDefinition;

/// Where an address or name lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetScope {
    /// Everything that is not one of the others.
    Internet,
    /// The tenant's ranges and domain suffixes.
    Intranet,
    /// `127.0.0.0/8` and `::1`.
    Loopback,
    /// `169.254.0.0/16` and `fe80::/10`.
    LinkLocal,
}

impl NetScope {
    /// Parses `internet`, `intranet`, `loopback` or `link_local`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "internet" => Some(Self::Internet),
            "intranet" => Some(Self::Intranet),
            "loopback" => Some(Self::Loopback),
            "link_local" => Some(Self::LinkLocal),
            _ => None,
        }
    }

    /// The name as written in a policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Intranet => "intranet",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link_local",
        }
    }
}

/// Folds a host name for comparison: ASCII lowercase, no trailing dot.
#[must_use]
pub fn fold_host(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Whether `name` is `suffix` or below it. Both must be folded.
#[must_use]
pub fn under_suffix(name: &str, suffix: &str) -> bool {
    name == suffix
        || (name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
}

/// The tenant's `intranet`, ready to test.
#[derive(Clone, Debug, Default)]
pub struct CompiledIntranet {
    ranges: Vec<IpRange>,
    suffixes: Vec<String>,
}

impl CompiledIntranet {
    /// The private ranges: RFC 1918 and unique local IPv6 addresses.
    #[must_use]
    pub fn private_ranges() -> Vec<IpRange> {
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
            .iter()
            .filter_map(|c| IpRange::parse_cidr(c).ok())
            .collect()
    }

    /// Compiles a definition.
    ///
    /// # Errors
    ///
    /// Returns why a range or suffix is invalid.
    pub fn compile(def: &IntranetDefinition) -> Result<Self, String> {
        let mut ranges = if def.private_ranges {
            Self::private_ranges()
        } else {
            Vec::new()
        };
        for r in &def.ranges {
            ranges.push(parse_block(r)?);
        }
        let mut suffixes = Vec::with_capacity(def.domain_suffixes.len());
        for s in &def.domain_suffixes {
            let trimmed = s.trim();
            let stripped = trimmed
                .strip_prefix("*.")
                .or_else(|| trimmed.strip_prefix('.'))
                .unwrap_or(trimmed);
            let folded = fold_host(stripped);
            if !valid_host(&folded) || folded.contains(['*', '?']) {
                return Err(format!("`{s}` is not a domain suffix"));
            }
            suffixes.push(folded);
        }
        Ok(Self { ranges, suffixes })
    }

    /// Where `ip` lies, given the names it is known by.
    #[must_use]
    pub fn classify(&self, ip: Option<IpAddr>, names: &[String]) -> NetScope {
        if let Some(ip) = ip.map(canonical) {
            if ip.is_loopback() {
                return NetScope::Loopback;
            }
            if is_link_local(ip) {
                return NetScope::LinkLocal;
            }
            if self.ranges.iter().any(|r| r.contains(ip)) {
                return NetScope::Intranet;
            }
        }
        if names.iter().any(|n| self.name_is_intranet(n)) {
            NetScope::Intranet
        } else {
            NetScope::Internet
        }
    }

    /// Whether a folded name is under one of the intranet suffixes.
    #[must_use]
    pub fn name_is_intranet(&self, name: &str) -> bool {
        self.suffixes.iter().any(|s| under_suffix(name, s))
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Parses a CIDR block or an `a-b` range of either family.
///
/// # Errors
///
/// Returns why the text is neither.
pub fn parse_block(s: &str) -> Result<IpRange, String> {
    let s = s.trim();
    if s.contains('/') {
        IpRange::parse_cidr(s)
    } else if s.contains('-') {
        IpRange::parse_range(s)
    } else {
        let ip = parse_ip(s).ok_or_else(|| format!("`{s}` is not an address, block or range"))?;
        IpRange::new(ip, ip).ok_or_else(|| format!("`{s}` is not an address"))
    }
}

/// Whether a folded name (wildcards allowed) is made of valid characters.
#[must_use]
pub fn valid_host(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.contains("..")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*' | b'?'))
}

/// A host name pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostPattern {
    /// `*`: every destination, named or not.
    Any,
    /// One name.
    Exact(String),
    /// The name and every name below it.
    ExactAndBelow(String),
    /// `*.suffix`: names below `suffix`, not `suffix` itself.
    Below(String),
    /// Another wildcard pattern (`*` and `?`).
    Glob(String),
}

impl HostPattern {
    /// Compiles a host name value.
    ///
    /// # Errors
    ///
    /// Returns why the value is not a host name pattern.
    pub fn compile(value: &str, include_subdomains: bool) -> Result<Self, String> {
        let trimmed = value.trim();
        if trimmed == "*" {
            return Ok(Self::Any);
        }
        if trimmed.starts_with("*.") && trimmed.trim_end_matches('.').eq("*") {
            return Err(format!("`{value}` is not a host name"));
        }
        let v = fold_host(trimmed);
        if !valid_host(&v) || v == "*" {
            return Err(format!("`{value}` is not a host name"));
        }
        if let Some(rest) = v.strip_prefix("*.")
            && !rest.contains(['*', '?'])
        {
            return Ok(Self::Below(rest.to_owned()));
        }
        if v.contains(['*', '?']) {
            return Ok(Self::Glob(v));
        }
        Ok(if include_subdomains {
            Self::ExactAndBelow(v)
        } else {
            Self::Exact(v)
        })
    }

    /// Whether a folded name matches.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(v) => name == v,
            Self::ExactAndBelow(v) => under_suffix(name, v),
            Self::Below(v) => name != v && under_suffix(name, v),
            Self::Glob(p) => wildcard_match_ci(p, name),
        }
    }
}

/// Folds a share path: lowercase, `\` separators, no doubled or trailing
/// separators after the leading `\\`.
#[must_use]
pub fn fold_unc(path: &str) -> Option<String> {
    if path.chars().any(char::is_control) {
        return None;
    }
    let p = path.trim().replace('/', "\\");
    let rest = p.strip_prefix("\\\\")?;
    let parts: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|s| *s == "." || *s == "..") {
        return None;
    }
    Some(format!("\\\\{}", parts.join("\\")).to_lowercase())
}

/// The server of a folded share path.
#[must_use]
pub fn unc_server(folded: &str) -> &str {
    folded
        .trim_start_matches('\\')
        .split('\\')
        .next()
        .unwrap_or_default()
}

/// The server, share and folder path of a folded share path.
fn unc_parts(folded: &str) -> (&str, Option<&str>, Option<&str>) {
    let mut it = folded.trim_start_matches('\\').splitn(3, '\\');
    let server = it.next().unwrap_or_default();
    (server, it.next(), it.next())
}

/// A share path pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncPattern {
    base: String,
    subdirs: bool,
    glob: bool,
}

impl UncPattern {
    /// Compiles a share path. A trailing `\*` means the folder and
    /// everything below it, as `include_subdirs` does.
    ///
    /// # Errors
    ///
    /// Returns why the value is not a share path.
    pub fn compile(value: &str, include_subdirs: bool) -> Result<Self, String> {
        let raw = value.trim().replace('/', "\\");
        let (raw, star) = match raw.strip_suffix("\\*") {
            Some(base) => (base.to_owned(), true),
            None => (raw, false),
        };
        let base = fold_unc(&raw).ok_or_else(|| format!("`{value}` is not a share path"))?;
        let glob = base.contains(['*', '?']);
        if unc_server(&base).contains(['*', '?']) && unc_server(&base) != "*" {
            return Err(format!("`{value}`: the server may only be `*` or a name"));
        }
        Ok(Self {
            base,
            subdirs: include_subdirs || star,
            glob,
        })
    }

    /// Whether a folded path matches.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        let base = self.base.as_str();
        if !self.glob {
            return path == base
                || (self.subdirs
                    && path.len() > base.len()
                    && path.starts_with(base)
                    && path.as_bytes()[base.len()] == b'\\');
        }
        // Server and share are matched as whole components, so a wildcard
        // cannot reach across them into the folder path.
        let (b_server, b_share, b_rest) = unc_parts(base);
        let (p_server, p_share, p_rest) = unc_parts(path);
        if b_server != "*" && !b_server.eq_ignore_ascii_case(p_server) {
            return false;
        }
        let Some(b_share) = b_share else {
            return p_share.is_none() || self.subdirs;
        };
        if !p_share.is_some_and(|s| wildcard_match_ci(b_share, s)) {
            return false;
        }
        match (b_rest, p_rest) {
            (None, None) => true,
            (None, Some(_)) => self.subdirs,
            (Some(_), None) => false,
            (Some(b), Some(p)) => {
                wildcard_match_ci(b, p)
                    || (self.subdirs && wildcard_match_ci(&format!("{b}\\*"), p))
            }
        }
    }

    /// The server the pattern names (`*` for any).
    #[must_use]
    pub fn server(&self) -> &str {
        unc_server(&self.base)
    }
}

/// Well-known public encrypted-DNS resolver addresses (DoH and DoT).
pub const ENCRYPTED_DNS_ADDRS: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
    IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112)),
    IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222)),
    IpAddr::V4(Ipv4Addr::new(208, 67, 220, 220)),
    IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)),
    IpAddr::V4(Ipv4Addr::new(94, 140, 15, 15)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x9)),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_scopes() {
        let intranet = CompiledIntranet::compile(&IntranetDefinition {
            private_ranges: true,
            ranges: vec!["203.0.113.0/24".into()],
            domain_suffixes: vec!["corp.example".into()],
        })
        .unwrap();
        let none: &[String] = &[];
        assert_eq!(
            intranet.classify(Some(ip("127.0.0.1")), none),
            NetScope::Loopback
        );
        assert_eq!(intranet.classify(Some(ip("::1")), none), NetScope::Loopback);
        assert_eq!(
            intranet.classify(Some(ip("169.254.1.1")), none),
            NetScope::LinkLocal
        );
        assert_eq!(
            intranet.classify(Some(ip("fe80::1")), none),
            NetScope::LinkLocal
        );
        for a in [
            "10.1.2.3",
            "172.31.0.1",
            "192.168.9.9",
            "fd12::1",
            "203.0.113.5",
        ] {
            assert_eq!(
                intranet.classify(Some(ip(a)), none),
                NetScope::Intranet,
                "{a}"
            );
        }
        assert_eq!(
            intranet.classify(Some(ip("::ffff:10.0.0.1")), none),
            NetScope::Intranet
        );
        assert_eq!(
            intranet.classify(Some(ip("198.51.100.1")), none),
            NetScope::Internet
        );
        assert_eq!(
            intranet.classify(Some(ip("2001:db8::1")), &["git.corp.example".into()]),
            NetScope::Intranet
        );
        assert_eq!(
            intranet.classify(Some(ip("2001:db8::1")), &["notcorp.example".into()]),
            NetScope::Internet
        );
        let bare = CompiledIntranet::compile(&IntranetDefinition {
            private_ranges: false,
            ..IntranetDefinition::default()
        })
        .unwrap();
        assert_eq!(
            bare.classify(Some(ip("10.0.0.1")), none),
            NetScope::Internet
        );
    }

    #[test]
    fn scope_names_round_trip() {
        for scope in [
            NetScope::Internet,
            NetScope::Intranet,
            NetScope::Loopback,
            NetScope::LinkLocal,
        ] {
            assert_eq!(NetScope::parse(scope.as_str()), Some(scope));
        }
        assert_eq!(NetScope::parse(" Link_Local "), Some(NetScope::LinkLocal));
        assert_eq!(NetScope::parse("dmz"), None);
        for bad in [
            "not a suffix",
            "*",
            "*.corp.*",
            "a?b.example",
            "..corp.example",
        ] {
            assert!(
                CompiledIntranet::compile(&IntranetDefinition {
                    domain_suffixes: vec![bad.into()],
                    ..IntranetDefinition::default()
                })
                .is_err(),
                "{bad}"
            );
        }
        let spaced = CompiledIntranet::compile(&IntranetDefinition {
            domain_suffixes: vec!["  *.Corp.Example.  ".into()],
            ..IntranetDefinition::default()
        })
        .unwrap();
        assert!(spaced.name_is_intranet("git.corp.example"));
    }

    #[test]
    fn host_patterns() {
        let below = HostPattern::compile("*.Corp.Example.", false).unwrap();
        assert!(below.matches("a.corp.example") && below.matches("a.b.corp.example"));
        assert!(!below.matches("corp.example") && !below.matches("xcorp.example"));
        let sub = HostPattern::compile("example.org", true).unwrap();
        assert!(sub.matches("example.org") && sub.matches("www.example.org"));
        assert!(!sub.matches("badexample.org"));
        let exact = HostPattern::compile("example.org", false).unwrap();
        assert!(exact.matches("example.org") && !exact.matches("www.example.org"));
        let glob = HostPattern::compile("cdn-??.example.net", false).unwrap();
        assert!(glob.matches("cdn-01.example.net") && !glob.matches("cdn-1.example.net"));
        assert_eq!(HostPattern::compile("*", false).unwrap(), HostPattern::Any);
        assert!(HostPattern::Any.matches("anything.example"));
        for bad in ["", "*.", "*..", "exa mple.org", ".x", "a..b", "x/y"] {
            assert!(HostPattern::compile(bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn unc_patterns() {
        let p = UncPattern::compile("\\\\FileServer\\Finance\\*", false).unwrap();
        assert_eq!(p.server(), "fileserver");
        for hit in [
            "\\\\fileserver\\finance",
            "\\\\fileserver\\finance\\q4\\report.xlsx",
        ] {
            assert!(p.matches(&fold_unc(hit).unwrap()), "{hit}");
        }
        for miss in ["\\\\fileserver\\financeold\\x", "\\\\fileserver\\hr\\x"] {
            assert!(!p.matches(&fold_unc(miss).unwrap()), "{miss}");
        }
        let exact = UncPattern::compile("//fs/pub/readme.txt", false).unwrap();
        assert!(exact.matches(&fold_unc("\\\\FS\\pub\\README.TXT").unwrap()));
        assert!(!exact.matches(&fold_unc("\\\\fs\\pub\\readme.txt\\x").unwrap()));
        let glob = UncPattern::compile("\\\\*\\admin$", true).unwrap();
        assert!(glob.matches(&fold_unc("\\\\host1\\admin$\\system32").unwrap()));
        assert_eq!(fold_unc("\\\\fs\\..\\x"), None);
        assert_eq!(fold_unc("\\\\fs\\share\0evil"), None);
        assert!(UncPattern::compile("c:\\x", false).is_err());
        assert!(UncPattern::compile("\\\\f*s\\x", false).is_err());
    }

    #[test]
    fn blocks() {
        assert!(parse_block("10.0.0.0/8").unwrap().contains(ip("10.9.9.9")));
        assert!(
            parse_block("10.0.0.1-10.0.0.9")
                .unwrap()
                .contains(ip("10.0.0.5"))
        );
        assert!(
            parse_block("2001:db8::1")
                .unwrap()
                .contains(ip("2001:db8::1"))
        );
        assert!(parse_block("nope").is_err());
    }
}
