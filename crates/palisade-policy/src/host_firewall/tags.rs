//! Tags: named, versioned lists of addresses, blocks and domains (#177).
//!
//! The server keeps tags and edits them through the API. A tag can also be
//! fed from a URL on a schedule; a feed body is only accepted when its
//! SHA-256 matches the pinned digest, or a caller-supplied verifier accepts
//! its signature. A feed body is one member per line, with `#` comments.

use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::FwDiagnostic;
use crate::netapp::dest::{fold_host, parse_block, under_suffix, valid_host};
use crate::ops::net::IpRange;

/// Most members in one tag.
pub const MAX_MEMBERS: usize = 65_536;
/// Longest tag name, in characters.
pub const MAX_NAME_CHARS: usize = 128;
/// Shortest feed refresh interval, in seconds.
pub const MIN_REFRESH_SECS: u32 = 60;

/// How a fed tag's body is authenticated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum FeedPin {
    /// The body's SHA-256, as 64 lowercase hex digits.
    Sha256 {
        /// The expected digest.
        digest: String,
    },
    /// A detached signature, checked with the named key.
    Signed {
        /// The key the signature must verify with.
        key_id: String,
    },
}

/// Where a tag's members are refreshed from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TagFeed {
    /// An `https://` URL.
    pub url: String,
    /// Seconds between refreshes, at least [`MIN_REFRESH_SECS`].
    pub refresh_secs: u32,
    /// How the body is authenticated.
    pub pin: FeedPin,
}

/// A named list of addresses, blocks and domains.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Tag {
    /// The name rules refer to.
    pub name: String,
    /// Increases by one on every change to the members.
    pub version: u64,
    /// Addresses, blocks, ranges and domains.
    #[serde(default)]
    pub members: Vec<String>,
    /// Where the members are refreshed from, if anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed: Option<TagFeed>,
}

impl Tag {
    /// The tag with `members` in place of its own, at the next version if
    /// they differ, and unchanged otherwise.
    #[must_use]
    pub fn with_members(&self, members: Vec<String>) -> Self {
        if members == self.members {
            return self.clone();
        }
        Self {
            members,
            version: self.version.saturating_add(1),
            ..self.clone()
        }
    }
}

/// A host name pattern: exact, or `*.example.com` for the names below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainPattern {
    /// This name only.
    Exact(String),
    /// Names below this suffix, not the suffix itself.
    Below(String),
}

impl DomainPattern {
    /// Parses and folds a pattern.
    ///
    /// # Errors
    ///
    /// Returns why the text is not a host name or `*.` pattern.
    pub fn parse(s: &str) -> Result<Self, String> {
        let folded = fold_host(s);
        let (pattern, rest) = match folded.strip_prefix("*.") {
            Some(rest) => (Self::Below(rest.to_owned()), rest),
            None => (Self::Exact(folded.clone()), folded.as_str()),
        };
        if valid_host(rest) && !rest.contains(['*', '?']) {
            Ok(pattern)
        } else {
            Err(format!("`{s}` is not a host name or `*.` pattern"))
        }
    }

    /// Whether a folded name matches.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        match self {
            Self::Exact(n) => n == name,
            Self::Below(s) => name != s && under_suffix(name, s),
        }
    }
}

/// One member of a tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagMember {
    /// An address, block or range.
    Block(IpRange),
    /// A host name pattern.
    Domain(DomainPattern),
}

impl TagMember {
    /// Parses a member: an address, block or range if it looks like one,
    /// and otherwise a host name pattern.
    ///
    /// # Errors
    ///
    /// Returns why the text is neither.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let addressy =
            s.contains(':') || s.bytes().all(|b| b.is_ascii_digit() || b"./-".contains(&b));
        if addressy {
            parse_block(s).map(Self::Block)
        } else {
            DomainPattern::parse(s).map(Self::Domain)
        }
    }
}

/// A tag's members, ready to test.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledTag {
    ranges: Vec<IpRange>,
    domains: Vec<DomainPattern>,
}

impl CompiledTag {
    /// Compiles the members that parse, skipping the rest.
    #[must_use]
    pub fn compile<S: AsRef<str>>(members: &[S]) -> Self {
        let mut out = Self::default();
        for m in members {
            match TagMember::parse(m.as_ref()) {
                Ok(TagMember::Block(r)) => out.ranges.push(r),
                Ok(TagMember::Domain(d)) => out.domains.push(d),
                Err(_) => {}
            }
        }
        out
    }

    /// Whether an address is a member.
    #[must_use]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|r| r.contains(ip))
    }

    /// Whether any of the folded names is a member.
    #[must_use]
    pub fn contains_name(&self, names: &[String]) -> bool {
        names
            .iter()
            .any(|n| self.domains.iter().any(|d| d.matches(n)))
    }

    /// The address blocks.
    #[must_use]
    pub fn ranges(&self) -> &[IpRange] {
        &self.ranges
    }
}

/// Checks a tag as the API receives it.
#[must_use]
pub fn lint_tag(tag: &Tag) -> Vec<FwDiagnostic> {
    let mut out = Vec::new();
    let name_ok = !tag.name.is_empty()
        && tag.name.chars().count() <= MAX_NAME_CHARS
        && tag
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !name_ok {
        out.push(FwDiagnostic::error(
            None,
            "tag_name",
            format!("`{}` is not a tag name (letters, digits, `-_.`)", tag.name),
        ));
    }
    if tag.members.len() > MAX_MEMBERS {
        out.push(FwDiagnostic::error(
            None,
            "tag_too_large",
            format!("more than {MAX_MEMBERS} members"),
        ));
    }
    for (i, m) in tag.members.iter().enumerate() {
        if let Err(e) = TagMember::parse(m) {
            out.push(FwDiagnostic::error(Some(i), "tag_member", e));
        }
    }
    if let Some(feed) = &tag.feed {
        if !feed.url.starts_with("https://") || feed.url.len() <= "https://".len() {
            out.push(FwDiagnostic::error(
                None,
                "feed_https",
                "a tag feed must be an `https://` URL".to_owned(),
            ));
        }
        if feed.refresh_secs < MIN_REFRESH_SECS {
            out.push(FwDiagnostic::error(
                None,
                "feed_refresh",
                format!("a feed refreshes at most every {MIN_REFRESH_SECS} seconds"),
            ));
        }
        let pin_ok = match &feed.pin {
            FeedPin::Sha256 { digest } => is_sha256_hex(digest),
            FeedPin::Signed { key_id } => !key_id.trim().is_empty(),
        };
        if !pin_ok {
            out.push(FwDiagnostic::error(
                None,
                "feed_pin",
                "the feed pin needs a 64-digit lowercase SHA-256 or a key ID".to_owned(),
            ));
        }
    }
    out
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The lowercase hex SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in Sha256::digest(data) {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Checks a detached signature: `(key_id, body, signature)`.
pub type SignatureVerifier<'a> = &'a dyn Fn(&str, &[u8], &[u8]) -> bool;

/// Why a feed body was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedError {
    /// The body's digest is not the pinned one.
    DigestMismatch,
    /// The signature is missing or does not verify.
    BadSignature,
    /// The body is not a member list.
    Malformed(String),
}

/// Checks a fetched feed body against the pin and parses its members.
/// `verify` checks a detached signature: `(key_id, body, signature)`.
///
/// # Errors
///
/// Returns why the body was refused. Nothing in it is used then.
pub fn accept_feed(
    feed: &TagFeed,
    body: &[u8],
    signature: Option<&[u8]>,
    verify: SignatureVerifier<'_>,
) -> Result<Vec<String>, FeedError> {
    match &feed.pin {
        FeedPin::Sha256 { digest } => {
            let got = sha256_hex(body);
            if !ct_eq(got.as_bytes(), digest.as_bytes()) {
                return Err(FeedError::DigestMismatch);
            }
        }
        FeedPin::Signed { key_id } => {
            if !signature.is_some_and(|sig| verify(key_id, body, sig)) {
                return Err(FeedError::BadSignature);
            }
        }
    }
    parse_feed_body(body).map_err(FeedError::Malformed)
}

/// Parses a feed body: one member per line, blank lines and `#` comments
/// ignored.
///
/// # Errors
///
/// Returns the first line that is not a member, or why the body is too
/// large or not UTF-8.
pub fn parse_feed_body(body: &[u8]) -> Result<Vec<String>, String> {
    let text = core::str::from_utf8(body).map_err(|_| "the feed is not UTF-8".to_owned())?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        TagMember::parse(line).map_err(|e| format!("line {}: {e}", n + 1))?;
        if out.len() == MAX_MEMBERS {
            return Err(format!("more than {MAX_MEMBERS} members"));
        }
        out.push(line.to_owned());
    }
    Ok(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
