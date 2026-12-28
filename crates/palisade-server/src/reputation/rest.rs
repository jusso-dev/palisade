//! `rest_hash_lookup`: a hash lookup over a configurable REST API.
//!
//! The configuration names a URL template, an optional auth header whose
//! value is a secret, rate limits and a mapping from the JSON response to
//! verdict fields. The provider builds `GET` requests whose only variable
//! part is hex digests, and hands them to a [`Transport`]. Nothing else about
//! the file is available to it.
//!
//! # Outbound safety
//!
//! [`RestConfig::validate`] accepts only `https` templates whose host is a
//! name or a public address, with no user information, and whose only
//! placeholder is `{hash}` or `{hashes}` after the host. A transport must
//! also refuse a connection whose resolved address is not public
//! ([`check_resolved`]), so a name that resolves to an internal address is
//! not reached either. Responses are capped at [`MAX_RESPONSE_BYTES`].

use std::net::IpAddr;
use std::sync::Arc;

use palisade_proto::events::{Sha256Hex, Timestamp};
use serde::Deserialize;
use serde_json::Value;

use super::{
    Detections, FileHash, HashKind, ProviderError, ProviderId, ProviderKind, RateLimit,
    ReputationProvider, Status, Verdict,
};
use crate::secret::Secret;

/// The largest response body read.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// One outbound request. The URL is the whole of what the provider learns.
#[derive(Debug)]
pub struct OutboundRequest<'a> {
    /// The URL, with digests substituted.
    pub url: String,
    /// The auth header, if configured: its name and secret value.
    pub auth: Option<(&'a str, &'a Secret<String>)>,
}

/// A response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The body, at most [`MAX_RESPONSE_BYTES`].
    pub body: Vec<u8>,
    /// The `Retry-After` header in seconds, if any.
    pub retry_after_secs: Option<i64>,
}

/// Sends `GET` requests. The production transport verifies TLS and calls
/// [`check_resolved`] before connecting; tests use a mock.
pub trait Transport: Send + Sync {
    /// Sends `req`.
    ///
    /// # Errors
    ///
    /// The request could not be sent or the response not read.
    fn get(&self, req: &OutboundRequest<'_>) -> Result<HttpResponse, String>;
}

/// How a status text in the response maps to a [`Status`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusMap {
    /// Response path of the status text.
    pub path: String,
    /// Response text to status, compared case-insensitively. Texts that are
    /// not listed are read with [`Status::parse`], then as `unknown`.
    #[serde(default)]
    pub values: std::collections::BTreeMap<String, Status>,
}

/// Where each verdict field is in a response item. Paths are `$`, then
/// `.name` and `[index]` steps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseMapping {
    /// For a batch, the path of the array of items; unset means the whole
    /// response is one item.
    pub items: Option<String>,
    /// For a batch, the path in an item of its SHA-256.
    pub item_hash: Option<String>,
    /// The status text, if the API gives one.
    pub status: Option<StatusMap>,
    /// Scanner matches.
    pub detections_matched: Option<String>,
    /// Scanners asked.
    pub detections_total: Option<String>,
    /// A threat name, or an array of them.
    pub threat_names: Option<String>,
    /// First seen: RFC 3339 or Unix seconds.
    pub first_seen: Option<String>,
    /// Last seen: RFC 3339 or Unix seconds.
    pub last_seen: Option<String>,
    /// The provider's reference for the result.
    pub raw_ref: Option<String>,
}

fn default_confidence() -> u8 {
    70
}

fn default_malicious_min() -> u32 {
    3
}

/// A `rest_hash_lookup` provider's configuration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestConfig {
    /// The provider ID.
    pub id: ProviderId,
    /// The URL template: `{hash}` for one digest, `{hashes}` for a
    /// comma-separated batch.
    pub url_template: String,
    /// The digest the API is keyed by.
    #[serde(default = "default_hash_kind")]
    pub hash_kind: HashKind,
    /// The auth header's name. Its value comes from the secret store.
    pub auth_header: Option<String>,
    /// Requests per minute.
    pub per_minute: Option<u32>,
    /// Requests per day.
    pub per_day: Option<u32>,
    /// Hashes per request; more than 1 needs `{hashes}`.
    #[serde(default = "one")]
    pub max_batch: usize,
    /// Whether the data is public, so a tenant may share cached answers.
    #[serde(default)]
    pub public: bool,
    /// The confidence of a verdict from this provider.
    #[serde(default = "default_confidence")]
    pub confidence: u8,
    /// Without a status mapping: matches from which a file is malicious;
    /// fewer, but at least one, is suspicious.
    #[serde(default = "default_malicious_min")]
    pub malicious_min: u32,
    /// The response mapping.
    pub mapping: ResponseMapping,
}

const fn default_hash_kind() -> HashKind {
    HashKind::Sha256
}

const fn one() -> usize {
    1
}

impl RestConfig {
    /// Checks the template and the mapping.
    ///
    /// # Errors
    ///
    /// What is wrong.
    pub fn validate(&self) -> Result<(), String> {
        let t = &self.url_template;
        if t.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("the URL template must not contain whitespace".into());
        }
        if t.contains('\\') {
            return Err("the URL template must not contain backslashes".into());
        }
        let rest = t
            .strip_prefix("https://")
            .ok_or("the URL template must start with https://")?;
        let (authority, tail) =
            rest.split_at(rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len()));
        if authority.contains(['@', '{', '}']) || authority.is_empty() {
            return Err(
                "the URL template's host must be a fixed name, without user information".into(),
            );
        }
        let (raw_host, is_ipv6) = host_of(authority)?;
        let host = if is_ipv6 {
            raw_host
        } else {
            raw_host.trim_end_matches('.')
        };
        let host_lower = host.to_ascii_lowercase();
        if host_lower.is_empty()
            || host_lower == "localhost"
            || host_lower.ends_with(".localhost")
            || host_lower.ends_with(".local")
            || host_lower.ends_with(".internal")
        {
            return Err("the URL template's host must not be local".into());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !crate::net::is_public(ip) {
                return Err("the URL template's host must be a public address".into());
            }
        } else {
            if is_ipv6 || host.contains(['\\', '[', ']', '%', ':']) {
                return Err("the URL template's host is malformed".into());
            }
            if is_non_standard_numeric_host(&host_lower) {
                return Err(
                    "the URL template's host must use standard dotted IPv4 or a DNS name".into(),
                );
            }
        }
        if let Some(ref auth_header) = self.auth_header
            && !is_rfc9110_token(auth_header)
        {
            return Err("auth_header must be a valid RFC 9110 HTTP header token".into());
        }
        let placeholder = if self.max_batch > 1 {
            "{hashes}"
        } else {
            "{hash}"
        };
        let stripped = tail.replacen(placeholder, "", 1);
        if !tail.contains(placeholder) || stripped.contains(['{', '}']) {
            return Err(format!(
                "the URL template needs exactly one {placeholder} after the host, and no other placeholder"
            ));
        }
        if self.max_batch > 1 && (self.mapping.items.is_none() || self.mapping.item_hash.is_none())
        {
            return Err("a batch lookup needs `mapping.items` and `mapping.item_hash`".into());
        }
        if self.max_batch == 0 || self.max_batch > 100 {
            return Err("max_batch must be 1 to 100".into());
        }
        if self.confidence > 100 {
            return Err("confidence must be 0 to 100".into());
        }
        let paths = [
            &self.mapping.items,
            &self.mapping.item_hash,
            &self.mapping.detections_matched,
            &self.mapping.detections_total,
            &self.mapping.threat_names,
            &self.mapping.first_seen,
            &self.mapping.last_seen,
            &self.mapping.raw_ref,
            &self.mapping.status.as_ref().map(|s| s.path.clone()),
        ];
        for p in paths.into_iter().flatten() {
            parse_path(p)?;
        }
        Ok(())
    }
}

fn validate_port(port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("malformed port in URL template".into());
    }
    match port.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(p),
        _ => Err("port in URL template must be between 1 and 65535".into()),
    }
}

fn host_of(authority: &str) -> Result<(&str, bool), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return Err("malformed IPv6 host in URL template".into());
        };
        if !after.is_empty() {
            let port = after
                .strip_prefix(':')
                .ok_or("malformed port after IPv6 host in URL template")?;
            validate_port(port)?;
        }
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("malformed IPv6 host in URL template".into());
        }
        return Ok((v6, true));
    }
    let host = if let Some((h, port)) = authority.rsplit_once(':') {
        validate_port(port)?;
        h
    } else {
        authority
    };
    if host.contains(['\\', '[', ']', ':']) {
        return Err("malformed host in URL template".into());
    }
    Ok((host, false))
}

/// Validates an HTTP header field name against the RFC 9110 §5.6.2 `token` rule
/// (`1*tchar`), rejecting CRLF, whitespace, control characters, and delimiters.
fn is_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Rejects alternative numeric IPv4 representations (`2130706433`, `0x7f000001`,
/// `0177.0.0.1`, `127.1`) that bypass `IpAddr::from_str` but are parsed as IPv4
/// addresses by system resolvers.
fn is_non_standard_numeric_host(host_lower: &str) -> bool {
    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && if let Some(hex) = label.strip_prefix("0x") {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                label.bytes().all(|b| b.is_ascii_digit())
            }
    })
}

/// Whether a resolved address may be connected to: only public addresses.
///
/// # Errors
///
/// The address is loopback, private, link-local or otherwise not public.
pub fn check_resolved(ip: IpAddr) -> Result<(), String> {
    if crate::net::is_public(ip) {
        Ok(())
    } else {
        Err(format!("refusing to connect to non-public address {ip}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Key(String),
    Index(usize),
}

fn parse_path(p: &str) -> Result<Vec<Step>, String> {
    let err = || format!("response path {p:?} must be `$` followed by `.name` or `[index]` steps");
    let mut rest = p.strip_prefix('$').ok_or_else(err)?;
    let mut steps = Vec::new();
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('.') {
            let end = r.find(['.', '[']).unwrap_or(r.len());
            let (key, tail) = r.split_at(end);
            if key.is_empty() {
                return Err(err());
            }
            steps.push(Step::Key(key.to_owned()));
            rest = tail;
        } else if let Some(r) = rest.strip_prefix('[') {
            let (n, tail) = r.split_once(']').ok_or_else(err)?;
            steps.push(Step::Index(n.parse().map_err(|_| err())?));
            rest = tail;
        } else {
            return Err(err());
        }
    }
    Ok(steps)
}

fn at<'v>(v: &'v Value, p: Option<&String>) -> Option<&'v Value> {
    let steps = parse_path(p?).ok()?;
    steps.iter().try_fold(v, |v, s| match s {
        Step::Key(k) => v.get(k),
        Step::Index(i) => v.get(i),
    })
}

fn number(v: Option<&Value>) -> Option<u32> {
    let v = v?;
    v.as_u64()
        .or_else(|| v.as_str()?.trim().parse().ok())
        .and_then(|n| u32::try_from(n).ok())
}

fn time(v: Option<&Value>) -> Option<Timestamp> {
    let v = v?;
    if let Some(s) = v.as_i64() {
        return Timestamp::from_unix_micros(s.checked_mul(1_000_000)?);
    }
    let s = v.as_str()?;
    Timestamp::parse_utc(s).ok()
}

fn bounded(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(256).collect()
}

/// A `rest_hash_lookup` provider.
pub struct RestProvider {
    config: RestConfig,
    auth: Option<Secret<String>>,
    transport: Arc<dyn Transport>,
}

impl RestProvider {
    /// A provider from a validated configuration.
    ///
    /// # Errors
    ///
    /// The configuration is invalid, or names an auth header without a
    /// secret.
    pub fn new(
        config: RestConfig,
        auth: Option<Secret<String>>,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, String> {
        config.validate()?;
        if config.auth_header.is_some() != auth.is_some() {
            return Err(format!(
                "provider {}: an auth header needs a secret, and a secret an auth header",
                config.id
            ));
        }
        Ok(Self {
            config,
            auth,
            transport,
        })
    }

    /// The request for `batch`. Only hex digests are substituted.
    fn request(&self, batch: &[FileHash]) -> OutboundRequest<'_> {
        let digests: Vec<String> = batch
            .iter()
            .filter_map(|h| h.digest(self.config.hash_kind))
            .collect();
        let (placeholder, value) = if self.config.max_batch > 1 {
            ("{hashes}", digests.join(","))
        } else {
            ("{hash}", digests.into_iter().next().unwrap_or_default())
        };
        OutboundRequest {
            url: self.config.url_template.replacen(placeholder, &value, 1),
            auth: self.config.auth_header.as_deref().zip(self.auth.as_ref()),
        }
    }

    fn verdict(&self, item: &Value, hash: Sha256Hex, now: Timestamp) -> Verdict {
        let m = &self.config.mapping;
        let matched = number(at(item, m.detections_matched.as_ref()));
        let total = number(at(item, m.detections_total.as_ref()));
        let detections = matched.zip(total).map(|(matched, total)| Detections {
            matched: matched.min(total),
            total,
        });
        let status = match &m.status {
            Some(map) => {
                at(item, Some(&map.path))
                    .and_then(Value::as_str)
                    .map_or(Status::Unknown, |s| {
                        map.values
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(s.trim()))
                            .map(|(_, v)| *v)
                            .or_else(|| Status::parse(s))
                            .unwrap_or(Status::Unknown)
                    })
            }
            None => match detections {
                Some(d) if d.matched >= self.config.malicious_min.max(1) => Status::Malicious,
                Some(d) if d.matched > 0 => Status::Suspicious,
                Some(d) if d.total > 0 => Status::Clean,
                _ => Status::Unknown,
            },
        };
        let mut v = Verdict::new(
            self.config.id.clone(),
            hash,
            status,
            self.config.confidence,
            now,
        );
        v.detections = detections;
        v.threat_names = match at(item, m.threat_names.as_ref()) {
            Some(Value::String(s)) => vec![bounded(s)],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .take(32)
                .map(bounded)
                .collect(),
            _ => Vec::new(),
        };
        v.first_seen = time(at(item, m.first_seen.as_ref()));
        v.last_seen = time(at(item, m.last_seen.as_ref()));
        v.raw_ref = at(item, m.raw_ref.as_ref()).and_then(|r| {
            r.as_str()
                .map(bounded)
                .or_else(|| Some(bounded(&r.to_string())))
        });
        v
    }
}

impl ReputationProvider for RestProvider {
    fn id(&self) -> &ProviderId {
        &self.config.id
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::RestHashLookup
    }

    fn supports(&self, kind: HashKind) -> bool {
        kind == self.config.hash_kind
    }

    fn rate_limit(&self) -> RateLimit {
        RateLimit {
            per_minute: self.config.per_minute,
            per_day: self.config.per_day,
            max_batch: self.config.max_batch,
        }
    }

    fn public(&self) -> bool {
        self.config.public
    }

    fn lookup(&self, hashes: &[FileHash], now: Timestamp) -> Result<Vec<Verdict>, ProviderError> {
        let batch: Vec<FileHash> = hashes
            .iter()
            .filter(|h| h.digest(self.config.hash_kind).is_some())
            .take(self.config.max_batch)
            .copied()
            .collect();
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let resp = self
            .transport
            .get(&self.request(&batch))
            .map_err(ProviderError::Unavailable)?;
        match resp.status {
            200 => {}
            404 => {
                return Ok(batch
                    .iter()
                    .map(|h| {
                        Verdict::new(
                            self.config.id.clone(),
                            h.sha256,
                            Status::Unknown,
                            self.config.confidence,
                            now,
                        )
                    })
                    .collect());
            }
            429 => {
                return Err(ProviderError::QuotaExhausted {
                    retry_after_secs: resp.retry_after_secs.unwrap_or(60),
                });
            }
            s => return Err(ProviderError::Unavailable(format!("HTTP status {s}"))),
        }
        if resp.body.len() > MAX_RESPONSE_BYTES {
            return Err(ProviderError::Invalid("response too large".into()));
        }
        let body: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| ProviderError::Invalid(format!("not JSON: {e}")))?;
        let m = &self.config.mapping;
        let Some(items_path) = &m.items else {
            let first = batch.first().map(|h| h.sha256);
            return Ok(first
                .map(|h| self.verdict(&body, h, now))
                .into_iter()
                .collect());
        };
        let items = at(&body, Some(items_path))
            .and_then(Value::as_array)
            .ok_or_else(|| ProviderError::Invalid("no item array at the items path".into()))?;
        let mut out = Vec::new();
        for item in items {
            let Some(text) = at(item, m.item_hash.as_ref()).and_then(Value::as_str) else {
                continue;
            };
            let text = text.trim().to_ascii_lowercase();
            let Some(h) = batch
                .iter()
                .find(|h| h.digest(self.config.hash_kind).as_deref() == Some(text.as_str()))
            else {
                continue;
            };
            out.push(self.verdict(item, h.sha256, now));
        }
        // A batch member the API does not mention is unknown to it.
        for h in &batch {
            if !out.iter().any(|v| v.hash == h.sha256) {
                out.push(Verdict::new(
                    self.config.id.clone(),
                    h.sha256,
                    Status::Unknown,
                    self.config.confidence,
                    now,
                ));
            }
        }
        Ok(out)
    }
}
