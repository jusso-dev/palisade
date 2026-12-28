//! Splitting a pasted URL or share path into entry fields (#176).
//!
//! The console calls [`split_url`] when an administrator pastes
//! `https://downloads.example.com:8443/tools/*` into a new entry. The result
//! fills `dest_kind`, `value`, `ports` and `url_path`.

use std::net::{IpAddr, Ipv6Addr};

use super::dest::{UncPattern, fold_host, valid_host};
use super::model::{DestKind, limits::MAX_URL_CHARS};

/// The entry fields a pasted URL becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitUrl {
    /// How `value` is read.
    pub dest_kind: DestKind,
    /// The host, address or share path.
    pub value: String,
    /// The port, explicit or the scheme's default.
    pub ports: Option<String>,
    /// The path, for `http` and `https` only, when it is not just `/`.
    pub url_path: Option<String>,
    /// Whether the scheme was `https`, so a path rule needs browser
    /// integration (#184).
    pub https: bool,
}

/// Splits a URL (`scheme://host[:port][/path]`, a bare host, or a share path
/// `\\server\share\path`) into entry fields.
///
/// # Errors
///
/// Returns why the text cannot be split.
pub fn split_url(input: &str) -> Result<SplitUrl, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("the URL is empty".to_owned());
    }
    if s.chars().count() > MAX_URL_CHARS {
        return Err(format!("longer than {MAX_URL_CHARS} characters"));
    }
    if s.chars().any(char::is_control) {
        return Err("the URL has control characters".to_owned());
    }
    if s.starts_with("\\\\") {
        UncPattern::compile(s, false)?;
        return Ok(SplitUrl {
            dest_kind: DestKind::Unc,
            value: s.to_owned(),
            ports: None,
            url_path: None,
            https: false,
        });
    }
    let (scheme, rest) = match s.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, s),
    };
    if scheme.as_deref() == Some("file") {
        if rest.is_empty() || rest.starts_with(['/', '\\']) || rest.contains(['?', '#']) {
            return Err("`file://` URL must name a network share".to_owned());
        }
        let unc = format!("\\\\{}", rest.replace('/', "\\"));
        let trimmed = unc.trim_end_matches('\\');
        UncPattern::compile(trimmed, false)?;
        return Ok(SplitUrl {
            dest_kind: DestKind::Unc,
            value: trimmed.to_owned(),
            ports: None,
            url_path: None,
            https: false,
        });
    }
    let default_port = match scheme.as_deref() {
        None => None,
        Some("http" | "ws") => Some(80),
        Some("https" | "wss") => Some(443),
        Some("ftp") => Some(21),
        Some("ssh" | "sftp") => Some(22),
        Some("rdp") => Some(3389),
        Some(other) => return Err(format!("unsupported scheme `{other}`")),
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if authority.contains('\\') {
        return Err("the URL authority contains a backslash".to_owned());
    }
    // Credentials never become part of a rule.
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port, bracketed) = split_host_port(authority)?;
    if host.is_empty() {
        return Err("the URL has no host".to_owned());
    }
    let port = port.or(default_port);
    let (dest_kind, value) = if bracketed {
        host.parse::<Ipv6Addr>()
            .map_err(|_| format!("`[{host}]` is not an IPv6 address"))?;
        (DestKind::Ipv6, host.to_ascii_lowercase())
    } else {
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => (DestKind::Ipv4, host.to_ascii_lowercase()),
            Ok(IpAddr::V6(_)) => (DestKind::Ipv6, host.to_ascii_lowercase()),
            Err(_) => {
                let folded = fold_host(host);
                if !valid_host(&folded) || folded.contains('?') {
                    return Err(format!("`{host}` is not a host name"));
                }
                (DestKind::Hostname, folded)
            }
        }
    };
    let web = matches!(scheme.as_deref(), Some("http" | "https" | "ws" | "wss"));
    // The query and fragment never reach a path rule.
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let url_path = (web && !path.is_empty() && path != "/").then(|| path.to_owned());
    Ok(SplitUrl {
        dest_kind,
        value,
        ports: port.map(|p| p.to_string()),
        url_path,
        https: matches!(scheme.as_deref(), Some("https" | "wss")),
    })
}

fn split_host_port(authority: &str) -> Result<(&str, Option<u16>, bool), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "unclosed `[` in the host".to_owned())?;
        let port = match after {
            "" => None,
            p => Some(port(p.strip_prefix(':').ok_or("junk after `]`")?)?),
        };
        return Ok((host, port, true));
    }
    match authority.rsplit_once(':') {
        // An IPv6 address written without brackets has no port.
        Some((host, _)) if host.contains(':') => Ok((authority, None, false)),
        Some((host, p)) => Ok((host, Some(port(p)?), false)),
        None => Ok((authority, None, false)),
    }
}

fn port(s: &str) -> Result<u16, String> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("`{s}` is not a port"));
    }
    s.parse().map_err(|_| format!("`{s}` is not a port"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_web_urls() {
        let u = split_url("https://Downloads.Example.com:8443/tools/*?x=1#f").unwrap();
        assert_eq!(u.dest_kind, DestKind::Hostname);
        assert_eq!(u.value, "downloads.example.com");
        assert_eq!(u.ports.as_deref(), Some("8443"));
        assert_eq!(u.url_path.as_deref(), Some("/tools/*"));
        assert!(u.https);

        let u = split_url("http://user:pw@intranet.corp.example/").unwrap();
        assert_eq!(u.value, "intranet.corp.example");
        assert_eq!(u.ports.as_deref(), Some("80"));
        assert_eq!(u.url_path, None);
        assert!(!u.https);
    }

    #[test]
    fn splits_addresses_and_shares() {
        let u = split_url("http://[2001:db8::1]:8080/a").unwrap();
        assert_eq!(
            (u.dest_kind, u.value.as_str()),
            (DestKind::Ipv6, "2001:db8::1")
        );
        assert_eq!(u.ports.as_deref(), Some("8080"));
        let u = split_url("ftp://192.0.2.7").unwrap();
        assert_eq!(
            (u.dest_kind, u.ports.as_deref()),
            (DestKind::Ipv4, Some("21"))
        );
        assert_eq!(u.url_path, None);
        let u = split_url("2001:db8::5").unwrap();
        assert_eq!((u.dest_kind, u.ports), (DestKind::Ipv6, None));
        let u = split_url("\\\\fileserver\\finance\\*").unwrap();
        assert_eq!(u.dest_kind, DestKind::Unc);
        let u = split_url("file://fileserver/finance/q4/").unwrap();
        assert_eq!(u.value, "\\\\fileserver\\finance\\q4");
        let u = split_url("example.org").unwrap();
        assert_eq!((u.dest_kind, u.ports), (DestKind::Hostname, None));
        for (url, port) in [
            ("ssh://git.example.org", "22"),
            ("sftp://files.example.org", "22"),
            ("rdp://[2001:db8::9]", "3389"),
            ("ws://[2001:db8::9]:8081", "8081"),
        ] {
            assert_eq!(
                split_url(url).unwrap().ports.as_deref(),
                Some(port),
                "{url}"
            );
        }
    }

    #[test]
    fn rejects_bad_input() {
        let long = format!("http://example.org/{}", "a".repeat(400));
        for bad in [
            "",
            "gopher://x",
            "http://",
            "http://exa mple.org",
            "http://x:99999",
            "http://[::1",
            "http://[::1]x",
            "http://[example.org]",
            "http://x:",
            "https://evil.example\\@trusted.example/tools",
            "https://..",
            "https://.example.org",
            "https://a..b.example.org",
            "\\\\",
            "\\\\fs\\..\\secret",
            "file://",
            "file:///C:/Windows/System32",
            "file://fs/finance/../hr",
            "file://fs/finance?x=1",
            long.as_str(),
            "http://x\u{7}",
        ] {
            assert!(split_url(bad).is_err(), "{bad}");
        }
        assert_eq!(
            split_url("https://Example.ORG./tools").unwrap().value,
            "example.org"
        );
    }
}
