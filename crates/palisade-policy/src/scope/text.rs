//! Parsing and matching of scope text forms: IP blocks/ranges, MACs, DNS suffixes, wildcards, and DNs.

use std::net::IpAddr;

use crate::ops::fold;

use super::model::limits::MAX_SCOPE_VALUE_BYTES;

/// An inclusive range of addresses of one family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpRange {
    first: u128,
    last: u128,
    v6: bool,
}

impl IpRange {
    /// Parses a CIDR address block (`10.0.0.0/8` or `2001:db8::/32`) with no host bits set.
    pub fn cidr(s: &str) -> Result<Self, String> {
        let (addr, len) = s
            .split_once('/')
            .ok_or_else(|| format!("`{s}` is not an address block such as `10.0.0.0/8`"))?;
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("`{addr}` is not an IP address"))?;
        let (value, bits, v6) = split(addr);
        let len: u32 = (!len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()))
            .then(|| len.parse().ok())
            .flatten()
            .filter(|l| *l <= bits)
            .ok_or_else(|| format!("`/{len}` is not a prefix length from 0 to {bits}"))?;
        let host_bits = bits - len;
        let mask: u128 = if host_bits == 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        if value & mask != 0 {
            return Err(format!(
                "`{s}` has host bits set; the block starts at its first address"
            ));
        }
        Ok(Self {
            first: value,
            last: value | mask,
            v6,
        })
    }

    /// Parses an inclusive same-family range (`10.0.0.10-10.0.0.99`).
    pub fn range(s: &str) -> Result<Self, String> {
        let (a, b) = s
            .split_once('-')
            .ok_or_else(|| format!("`{s}` is not a range such as `10.0.0.1-10.0.0.9`"))?;
        let parse = |t: &str| {
            t.parse::<IpAddr>()
                .map_err(|_| format!("`{t}` is not an IP address"))
        };
        let (a, b) = (split(parse(a)?), split(parse(b)?));
        if a.2 != b.2 {
            return Err(format!("`{s}` mixes IPv4 and IPv6"));
        }
        if a.0 > b.0 {
            return Err(format!("`{s}` ends before it starts"));
        }
        Ok(Self {
            first: a.0,
            last: b.0,
            v6: a.2,
        })
    }

    /// Parses either a CIDR block or an inclusive range.
    pub fn block_or_range(s: &str) -> Result<Self, String> {
        if s.contains('/') {
            Self::cidr(s)
        } else {
            Self::range(s)
        }
    }

    /// Whether `addr` is in the range, equating IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        let v4 = match addr {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(a) => a.to_ipv4_mapped(),
        };
        let within = |a: IpAddr| {
            let (value, _, v6) = split(a);
            v6 == self.v6 && self.first <= value && value <= self.last
        };
        match v4 {
            Some(a) => within(IpAddr::V4(a)) || within(IpAddr::V6(a.to_ipv6_mapped())),
            None => within(addr),
        }
    }
}

fn split(addr: IpAddr) -> (u128, u32, bool) {
    match addr {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32, false),
        IpAddr::V6(a) => (u128::from(a), 128, true),
    }
}

/// Parses six `-` or `:`-separated hex octets into a hardware address.
pub fn mac(s: &str) -> Result<[u8; 6], String> {
    let err = || format!("`{s}` is not a hardware address such as `00-1a-2b-3c-4d-5e`");
    let sep = if s.contains(':') { ':' } else { '-' };
    let mut out = [0u8; 6];
    let mut parts = s.split(sep);
    for byte in &mut out {
        let part = parts.next().ok_or_else(err)?;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(err());
        }
        *byte = u8::from_str_radix(part, 16).map_err(|_| err())?;
    }
    if parts.next().is_some() {
        return Err(err());
    }
    Ok(out)
}

/// Canonicalises a DNS suffix: lowercase ASCII without leading/trailing dot, <= 253 bytes.
pub fn dns_suffix(s: &str) -> Result<String, String> {
    let t = s.strip_prefix('.').unwrap_or(s);
    let t = t.strip_suffix('.').unwrap_or(t);
    let ok = !t.is_empty()
        && t.len() <= 253
        && t.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(t.to_ascii_lowercase())
    } else {
        Err(format!(
            "`{s}` is not a DNS name such as `corp.example.org`"
        ))
    }
}

/// Whether `name` equals canonical `suffix` or is a subdomain of it.
#[must_use]
pub fn dns_within(name: &str, suffix: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.'))
}

/// Validates a free-text scope value: non-empty, <= [`MAX_SCOPE_VALUE_BYTES`], no control/bidi chars, trimmed.
pub fn plain(s: &str) -> Result<(), String> {
    if s.is_empty() {
        Err("must not be empty".to_owned())
    } else if s.len() > MAX_SCOPE_VALUE_BYTES {
        Err(format!(
            "{} bytes; at most {MAX_SCOPE_VALUE_BYTES} are allowed",
            s.len()
        ))
    } else if s.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        Err("must not contain control or bidirectional formatting characters".to_owned())
    } else if s.trim() != s {
        Err("must not start or end with whitespace".to_owned())
    } else {
        Ok(())
    }
}

const fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// A `*`/`?` wildcard matcher (case-insensitive after NFC unless `case_sensitive`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wildcard {
    pattern: Vec<char>,
    case_sensitive: bool,
}

impl Wildcard {
    /// Compiles a wildcard pattern after validating it with [`plain`].
    pub fn new(pattern: &str, case_sensitive: bool) -> Result<Self, String> {
        plain(pattern)?;
        Ok(Self {
            pattern: fold(pattern, case_sensitive).chars().collect(),
            case_sensitive,
        })
    }

    /// Whether `text` matches the entire pattern.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        let text: Vec<char> = fold(text, self.case_sensitive).chars().collect();
        let p = &self.pattern;
        let (mut ti, mut pi) = (0usize, 0usize);
        let mut star: Option<(usize, usize)> = None;
        while ti < text.len() {
            match p.get(pi) {
                Some('*') => {
                    star = Some((pi, ti));
                    pi += 1;
                }
                Some(&c) if c == '?' || c == text[ti] => {
                    pi += 1;
                    ti += 1;
                }
                _ => match star {
                    Some((sp, st)) => {
                        pi = sp + 1;
                        ti = st + 1;
                        star = Some((sp, st + 1));
                    }
                    None => return false,
                },
            }
        }
        p[pi..].iter().all(|&c| c == '*')
    }
}

/// Parses a distinguished name into trimmed, lowercase relative names, preserving `\`-escaped commas.
#[must_use]
pub fn dn(s: &str) -> Option<Vec<String>> {
    if s.is_empty() || s.len() > MAX_DN_BYTES || s.chars().any(char::is_control) {
        return None;
    }
    let mut rdns = Vec::new();
    let mut current = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                current.push(c);
                current.push(chars.next()?);
            }
            ',' => rdns.push(core::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    rdns.push(current);
    rdns.into_iter()
        .map(|rdn| {
            let (attr, value) = rdn.split_once('=')?;
            let (attr, value) = (attr.trim(), value.trim());
            let attr_ok = !attr.is_empty()
                && attr
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
            (attr_ok && !value.is_empty())
                .then(|| format!("{}={}", attr.to_ascii_lowercase(), fold_lower(value)))
        })
        .collect()
}

/// The longest distinguished name read, in bytes.
pub const MAX_DN_BYTES: usize = 16 * 1024;

fn fold_lower(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    s.nfc().flat_map(char::to_lowercase).collect()
}

/// Whether `object` is directly in `ou`, or anywhere below it when `sub` is `true`.
#[must_use]
pub fn in_ou(object: &[String], ou: &[String], sub: bool) -> bool {
    let Some((_, parent)) = object.split_first() else {
        return false;
    };
    if sub {
        parent.ends_with(ou)
    } else {
        parent == ou
    }
}

/// A local group name, folded for comparison.
#[must_use]
pub fn group_name(s: &str) -> String {
    fold(s, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_and_ranges() {
        for (spec, addr, want) in [
            ("10.20.0.0/16", "10.20.255.1", true),
            ("10.20.0.0/16", "10.21.0.0", false),
            ("10.20.0.0/16", "::ffff:10.20.1.1", true),
            ("10.20.0.0/16", "2001:db8::1", false),
            ("0.0.0.0/0", "1.2.3.4", true),
            ("::/0", "2001:db8::1", true),
            ("::/0", "::ffff:10.20.1.1", true),
            ("::/0", "10.20.1.1", true),
            ("2001:db8::/32", "2001:db8:ffff::1", true),
            ("::ffff:10.20.0.0/112", "10.20.3.4", true),
            ("::ffff:10.20.0.0/112", "::ffff:10.20.3.4", true),
            ("::ffff:10.20.0.0/112", "10.21.0.0", false),
            ("10.0.0.10-10.0.0.99", "10.0.0.10", true),
            ("10.0.0.10-10.0.0.99", "10.0.0.99", true),
            ("10.0.0.10-10.0.0.99", "10.0.0.100", false),
            ("::ffff:10.0.0.1-::ffff:10.0.0.9", "10.0.0.1", true),
            ("::ffff:10.0.0.1-::ffff:10.0.0.9", "::ffff:10.0.0.9", true),
        ] {
            assert_eq!(
                IpRange::block_or_range(spec).unwrap().contains(ip(addr)),
                want,
                "{spec} {addr}"
            );
        }
        for bad in [
            "10.20.0.1/16",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.9-10.0.0.1",
            "10.0.0.1-::1",
        ] {
            assert!(IpRange::block_or_range(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn macs_and_suffixes() {
        let want = [0, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
        for s in ["00-1A-2b-3c-4d-5e", "00:1a:2b:3c:4d:5e"] {
            assert_eq!(mac(s).unwrap(), want, "{s}");
        }
        for bad in [
            "00-1a-2b-3c-4d",
            "00-1a-2b-3c-4d-5e-6f",
            "0-1a-2b-3c-4d-5e",
            "+0-1a-2b-3c-4d-5e",
            "00-+a-2b-3c-4d-5e",
        ] {
            assert!(mac(bad).is_err(), "{bad}");
        }
        assert_eq!(
            dns_suffix(".Corp.Example.org.").unwrap(),
            "corp.example.org"
        );
        for bad in ["corp..example", "-corp.example"] {
            assert!(dns_suffix(bad).is_err(), "{bad}");
        }
        for (name, want) in [
            ("WS1.corp.example.org.", true),
            ("corp.example.org", true),
            ("evilcorp.example.org", false),
        ] {
            assert_eq!(dns_within(name, "corp.example.org"), want, "{name}");
        }
    }

    #[test]
    fn wildcards() {
        for (pat, cs, text, want) in [
            ("*\\svc_*", false, "CORP\\SVC_backup", true),
            ("*\\svc_*", false, "CORP\\alice", false),
            ("FIN-??", false, "fin-01", true),
            ("FIN-??", false, "fin-001", false),
            ("a*b*c", false, "aXXbYYc", true),
            ("a*b*c", false, "aXXbYY", false),
            ("*", false, "", true),
            ("A", true, "a", false),
        ] {
            assert_eq!(
                Wildcard::new(pat, cs).unwrap().matches(text),
                want,
                "{pat} {text}"
            );
        }
        assert!(
            Wildcard::new("", false).is_err() && Wildcard::new("FIN-\u{202e}*", false).is_err()
        );
    }

    #[test]
    fn distinguished_names() {
        let ou = dn("OU=Finance, DC=corp,DC=Example").unwrap();
        let direct = dn("CN=WS1,ou=finance,dc=corp,dc=example").unwrap();
        let below = dn("CN=WS2,OU=Laptops,OU=Finance,DC=corp,DC=example").unwrap();
        let escaped = dn(r"CN=Smith\, J,OU=Finance,DC=corp,DC=example").unwrap();
        assert!(
            in_ou(&direct, &ou, false)
                && !in_ou(&below, &ou, false)
                && in_ou(&below, &ou, true)
                && in_ou(&escaped, &ou, false)
        );
        assert!(dn("Finance").is_none() && dn("OU=,DC=x").is_none());
    }
}
