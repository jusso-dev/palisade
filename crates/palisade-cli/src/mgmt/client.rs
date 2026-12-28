//! The HTTPS client for the management API (#189).
//!
//! - TLS is rustls with the OS trust store plus an optional custom CA.
//!   There is no way to turn verification off. Plain `http://` is accepted
//!   only for a loopback server (local development and tests).
//! - `HTTPS_PROXY`/`NO_PROXY` are honoured, and `--proxy` overrides them.
//! - 429 and 503 are retried with backoff, honouring `Retry-After`.
//!   Read-only requests are also retried after 502, 504 and connection
//!   failures. Mutations carry an `Idempotency-Key`; after an ambiguous
//!   failure the CLI does not resend them, and says how to check (#185).
//! - Redirects are not followed, so the token never goes to another host.

use std::fmt::Write as _;
use std::io::{BufReader, Read as _};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ring::rand::{SecureRandom as _, SystemRandom};
use serde_json::Value;
use ureq::http::{self, Method};
use zeroize::Zeroizing;

use super::Failure;
use crate::exit;

/// The largest response body read into memory (64 MiB).
const MAX_BODY: u64 = 64 << 20;
/// Retries after the first attempt.
const RETRIES: u32 = 3;
/// The longest `Retry-After` honoured, in seconds.
const MAX_RETRY_AFTER: u64 = 60;
/// The longest line read from an event stream (1 MiB).
const MAX_SSE_LINE_BYTES: usize = 1 << 20;
/// The most `data` kept for one event, each field counted with the newline
/// that joins it to the next (4 MiB).
const MAX_SSE_EVENT_BYTES: usize = 4 << 20;
/// The response header carrying the server's request ID.
pub const REQUEST_ID: &str = "palisade-request-id";

/// Connection settings for a [`Client`].
pub struct Settings<'a> {
    pub server: &'a str,
    pub token: Option<Zeroizing<String>>,
    pub tenant: Option<String>,
    pub ca_cert: Option<&'a Path>,
    pub proxy: Option<&'a str>,
    pub timeout: Duration,
    pub verbose: u8,
    pub dry_run: bool,
}

/// An authenticated, tenant-aware management API client.
pub struct Client {
    base: String,
    token: Option<Zeroizing<String>>,
    tenant: Option<String>,
    agent: ureq::Agent,
    stream_agent: ureq::Agent,
    verbose: u8,
    pub dry_run: bool,
}

/// Checks a server origin: `https://host[:port]`, or `http://` for a
/// loopback host. Returns it without a trailing slash.
pub fn check_origin(server: &str) -> Result<String, Failure> {
    let base = server.trim().trim_end_matches('/');
    let (host, https) = if let Some(h) = base.strip_prefix("https://") {
        (h, true)
    } else if let Some(h) = base.strip_prefix("http://") {
        (h, false)
    } else {
        return Err(Failure::usage(
            "the server must be an https:// origin (http:// only for a loopback server)",
        ));
    };
    if host.is_empty()
        || host.contains(['/', '\\', '@', '#', '?', '%'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Failure::usage(
            "invalid server origin: use scheme://host[:port]",
        ));
    }
    if !https {
        let name = host
            .rsplit_once(':')
            .filter(|(h, p)| !h.ends_with(':') && p.bytes().all(|b| b.is_ascii_digit()))
            .map_or(host, |(h, _)| h)
            .trim_matches(['[', ']']);
        if !matches!(name, "localhost" | "127.0.0.1" | "::1") {
            return Err(Failure::usage(
                "plain http:// is allowed only for a loopback server; use https://",
            ));
        }
    }
    Ok(base.to_owned())
}

/// Percent-encodes `s` for a URL path segment or query component.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Validates and percent-encodes a single URL path segment from user input,
/// rejecting empty strings and dot-segments (`.` and `..`) that would
/// traverse API paths.
pub fn segment(id: &str) -> Result<String, Failure> {
    if id.is_empty() || id == "." || id == ".." {
        return Err(Failure::usage(
            "invalid resource identifier: must not be empty, `.` or `..`",
        ));
    }
    Ok(encode(id))
}

/// A random hex string of `bytes` random bytes.
pub fn random_hex(bytes: usize) -> Result<String, Failure> {
    let mut buf = vec![0_u8; bytes];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| Failure::generic("the secure random source failed"))?;
    Ok(buf.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    }))
}

fn tls_config(ca_cert: Option<&Path>) -> Result<ureq::tls::TlsConfig, Failure> {
    let mut roots: Vec<ureq::tls::Certificate<'static>> = rustls_native_certs::load_native_certs()
        .certs
        .iter()
        .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
        .collect();
    if let Some(path) = ca_cert {
        let pem = crate::local_file::read_bounded(path, 1 << 20).map_err(|e| {
            Failure::usage(format!("cannot read --ca-cert {}: {e}", path.display()))
        })?;
        let before = roots.len();
        for item in ureq::tls::parse_pem(&pem) {
            if let Ok(ureq::tls::PemItem::Certificate(c)) = item {
                roots.push(c);
            }
        }
        if roots.len() == before {
            return Err(Failure::usage(format!(
                "--ca-cert {} holds no PEM certificate",
                path.display()
            )));
        }
    }
    Ok(ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(ring_provider()))
        .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))
        .build())
}

/// The `ring` crypto provider for management API connections.
///
/// rustls 0.23.48 deprecates `ring::default_provider` because `ring` has no
/// post-quantum key exchange. ADR 0008 keeps `ring` as the provider for every
/// Palisade TLS endpoint, matching the server and agent.
#[expect(deprecated, reason = "ADR 0008 keeps ring as the rustls provider")]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Classifies a transport error. Returns the exit code and whether the
/// request may have reached the server.
fn transport_failure(error: &ureq::Error) -> (u8, bool) {
    match error {
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed | ureq::Error::Tls(_) => {
            (exit::GENERIC, false)
        }
        ureq::Error::Timeout(_) | ureq::Error::Io(_) => (exit::GENERIC, true),
        _ => (exit::GENERIC, true),
    }
}

fn retry_after(response: &http::Response<ureq::Body>, attempt: u32) -> Duration {
    let header = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    Duration::from_secs(header.map_or(1 << attempt.min(3), |s| s.min(MAX_RETRY_AFTER)))
}

/// The problem details of an error response, as a message and hints.
fn problem(status: u16, request_id: Option<&str>, body: &[u8]) -> Failure {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let field = |k: &str| {
        parsed
            .as_ref()
            .and_then(|p| p.get(k))
            .and_then(Value::as_str)
            .map(crate::output::escape)
    };
    let title = field("title").unwrap_or_else(|| format!("HTTP {status}"));
    let mut message = match field("detail") {
        Some(detail) if !detail.is_empty() => format!("{title}: {detail}"),
        _ => title,
    };
    let _ = write!(message, " (HTTP {status}");
    if let Some(id) = request_id {
        let _ = write!(message, ", request {}", crate::output::escape(id));
    }
    message.push(')');
    let mut failure = Failure::new(exit::for_status(status), message);
    let mut missing: Vec<String> = Vec::new();
    if let Some(p) = field("missing_permission") {
        missing.push(p);
    }
    if let Some(list) = parsed
        .as_ref()
        .and_then(|p| p.get("missing_permissions"))
        .and_then(Value::as_array)
    {
        missing.extend(
            list.iter()
                .filter_map(Value::as_str)
                .map(crate::output::escape),
        );
    }
    if !missing.is_empty() {
        failure
            .hints
            .push(format!("missing permission: {}", missing.join(", ")));
    }
    match status {
        401 => failure
            .hints
            .push("log in with `pal login --token-stdin`, or set PAL_TOKEN".to_owned()),
        429 => failure
            .hints
            .push("the server is still rate-limiting after retries; try again later".to_owned()),
        _ => {}
    }
    failure
}

impl Client {
    /// A client for `settings.server`.
    pub fn new(settings: Settings<'_>) -> Result<Self, Failure> {
        let base = check_origin(settings.server)?;
        let proxy = match settings.proxy {
            Some(p) => Some(
                ureq::Proxy::new(p).map_err(|e| Failure::usage(format!("invalid --proxy: {e}")))?,
            ),
            None => ureq::Proxy::try_from_env(),
        };
        let tls = tls_config(settings.ca_cert)?;
        let build = |timeout: Option<Duration>| {
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .proxy(proxy.clone())
                .tls_config(tls.clone())
                .timeout_global(timeout)
                .timeout_connect(Some(settings.timeout.min(Duration::from_secs(30))))
                .user_agent(concat!("pal/", env!("CARGO_PKG_VERSION")))
                .build()
                .new_agent()
        };
        Ok(Self {
            base,
            token: settings.token,
            tenant: settings.tenant,
            agent: build(Some(settings.timeout)),
            stream_agent: build(None),
            verbose: settings.verbose,
            dry_run: settings.dry_run,
        })
    }

    /// The server origin.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Whether a token is configured.
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// The non-secret display prefix (`pal_<env>_<id>_`) of the token.
    pub fn token_prefix(&self) -> Option<String> {
        self.token.as_ref().and_then(|t| {
            palisade_proto::secrets::token::ParsedToken::parse(t)
                .ok()
                .map(|p| p.prefix().to_owned())
        })
    }

    fn url(&self, path: &str, query: &[(&str, String)]) -> String {
        let mut url = format!("{}{path}", self.base);
        for (i, (k, v)) in query.iter().enumerate() {
            url.push(if i == 0 { '?' } else { '&' });
            let _ = write!(url, "{}={}", encode(k), encode(v));
        }
        url
    }

    fn build(
        &self,
        method: &Method,
        url: &str,
        body: Option<&[u8]>,
        idempotency_key: Option<&str>,
        request_id: &str,
        extra: &[(&str, &str)],
    ) -> Result<http::Request<Vec<u8>>, Failure> {
        let mut req = http::Request::builder()
            .method(method.clone())
            .uri(url)
            .header("accept", "application/json")
            .header("palisade-request-id", request_id);
        if let Some(token) = &self.token {
            req = req.header("authorization", format!("Bearer {}", token.as_str()));
        }
        if let Some(tenant) = &self.tenant {
            req = req.header("palisade-tenant", tenant);
        }
        if let Some(key) = idempotency_key {
            req = req.header("idempotency-key", key);
        }
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.body(body.map(<[u8]>::to_vec).unwrap_or_default())
            .map_err(|e| Failure::usage(format!("invalid request: {e}")))
    }

    fn print_dry_run(&self, method: &Method, url: &str, key: Option<&str>, body: Option<&[u8]>) {
        let mut out = format!("{method} {}\n", crate::output::escape(url));
        if self.token.is_some() {
            out.push_str("Authorization: Bearer <redacted>\n");
        }
        if let Some(tenant) = &self.tenant {
            let _ = writeln!(out, "Palisade-Tenant: {}", crate::output::escape(tenant));
        }
        if let Some(key) = key {
            let _ = writeln!(out, "Idempotency-Key: {key}");
        }
        if let Some(body) = body {
            out.push_str("Content-Type: application/json\n\n");
            out.push_str(&crate::output::escape(&String::from_utf8_lossy(body)));
            out.push('\n');
        }
        print!("{out}");
    }

    /// Sends a request and returns the parsed JSON response (`null` for an
    /// empty body, or under `--dry-run`, where nothing is sent).
    /// `mutating` adds an `Idempotency-Key` and disables retries after an
    /// ambiguous failure.
    pub fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        mutating: bool,
    ) -> Result<Value, Failure> {
        let url = self.url(path, query);
        let body = body.map(|b| b.to_string().into_bytes());
        let key = if mutating {
            Some(random_hex(16)?)
        } else {
            None
        };
        if self.dry_run {
            self.print_dry_run(&method, &url, key.as_deref(), body.as_deref());
            return Ok(Value::Null);
        }
        let request_id = random_hex(16)?;
        let mut attempt = 0;
        loop {
            let req = self.build(
                &method,
                &url,
                body.as_deref(),
                key.as_deref(),
                &request_id,
                &[],
            )?;
            if self.verbose > 0 {
                eprintln!("> {method} {}", crate::output::escape(&url));
            }
            let response = match self.agent.run(req) {
                Ok(r) => r,
                Err(error) => {
                    let (code, ambiguous) = transport_failure(&error);
                    if attempt < RETRIES && (!mutating || !ambiguous) {
                        std::thread::sleep(Duration::from_secs(1 << attempt));
                        attempt += 1;
                        continue;
                    }
                    let mut failure = Failure::new(
                        code,
                        format!(
                            "cannot reach {}: {error}",
                            crate::output::escape(&self.base)
                        ),
                    );
                    if mutating && ambiguous {
                        failure.hints.push(ambiguous_hint(key.as_deref()));
                    }
                    return Err(failure);
                }
            };
            let status = response.status().as_u16();
            if self.verbose > 0 {
                eprintln!("< {status}");
            }
            let retryable =
                matches!(status, 429 | 503) || (!mutating && matches!(status, 502 | 504));
            if retryable && attempt < RETRIES {
                let wait = retry_after(&response, attempt);
                attempt += 1;
                std::thread::sleep(wait);
                continue;
            }
            return self.finish(response, mutating, key.as_deref());
        }
    }

    fn finish(
        &self,
        response: http::Response<ureq::Body>,
        mutating: bool,
        key: Option<&str>,
    ) -> Result<Value, Failure> {
        let status = response.status().as_u16();
        let request_id = response
            .headers()
            .get(REQUEST_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut bytes = Vec::new();
        response
            .into_body()
            .into_with_config()
            .limit(MAX_BODY)
            .reader()
            .read_to_end(&mut bytes)
            .map_err(|e| Failure::generic(format!("cannot read the response: {e}")))?;
        if let Some(token) = &self.token
            && bytes
                .windows(token.len().max(1))
                .any(|w| w == token.as_bytes())
        {
            return Err(Failure::generic(
                "the response contained a credential; not printed",
            ));
        }
        if !(200..300).contains(&status) {
            let mut failure = problem(status, request_id.as_deref(), &bytes);
            if mutating && matches!(status, 500 | 502 | 504) {
                failure.hints.push(ambiguous_hint(key));
            }
            return Err(failure);
        }
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| Failure::generic("the server returned a response that is not JSON"))
    }

    /// Opens a Server-Sent Events stream and calls `on_event` with each
    /// event (`id`, `event`, `data`) until the stream ends or `on_event`
    /// returns `false`. Returns the last event ID seen.
    pub fn stream(
        &self,
        path: &str,
        last_event_id: Option<&str>,
        on_event: impl FnMut(Value) -> bool,
    ) -> Result<(Option<String>, bool), Failure> {
        let url = self.url(path, &[]);
        if self.dry_run {
            self.print_dry_run(&Method::GET, &url, None, None);
            return Ok((None, false));
        }
        let request_id = random_hex(16)?;
        let mut extra = vec![("accept", "text/event-stream")];
        if let Some(id) = last_event_id {
            extra.push(("last-event-id", id));
        }
        let req = self.build(&Method::GET, &url, None, None, &request_id, &extra)?;
        let response = self.stream_agent.run(req).map_err(|e| {
            Failure::generic(format!(
                "cannot reach {}: {e}",
                crate::output::escape(&self.base)
            ))
        })?;
        if !response.status().is_success() {
            return self.finish(response, false, None).map(|_| (None, false));
        }
        let mut reader = BufReader::new(response.into_body().into_reader());
        read_sse_events(&mut reader, last_event_id, MAX_SSE_EVENT_BYTES, on_event)
    }
}

/// Reads events from `reader` until it ends or `on_event` returns `false`,
/// keeping at most `max_event_bytes` of `data` for each. Returns the last
/// event ID seen, and whether `on_event` ended the stream.
fn read_sse_events(
    reader: &mut impl std::io::BufRead,
    last_event_id: Option<&str>,
    max_event_bytes: usize,
    mut on_event: impl FnMut(Value) -> bool,
) -> Result<(Option<String>, bool), Failure> {
    let mut last_id = last_event_id.map(str::to_owned);
    let (mut id, mut event) = (None::<String>, None::<String>);
    // Every `data` field, each followed by a newline.
    let mut data = String::new();
    let mut raw_line = Vec::new();
    while read_bounded_sse_line(reader, &mut raw_line, MAX_SSE_LINE_BYTES)? {
        let line = std::str::from_utf8(&raw_line)
            .map_err(|_| Failure::generic("the event stream returned invalid UTF-8"))?;
        if line.is_empty() {
            if !data.is_empty() || event.is_some() {
                let mut text = std::mem::take(&mut data);
                text.pop();
                let parsed = serde_json::from_str(&text).unwrap_or(Value::String(text));
                if id.is_some() {
                    last_id.clone_from(&id);
                }
                let ev = serde_json::json!({
                    "id": id.take(),
                    "event": event.take().unwrap_or_else(|| "message".to_owned()),
                    "data": parsed,
                });
                if !on_event(ev) {
                    return Ok((last_id, true));
                }
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "id" => id = Some(value.to_owned()),
            "event" => event = Some(value.to_owned()),
            "data" => {
                // The newline is charged too, so empty fields are not free.
                let size = data.len().saturating_add(value.len()).saturating_add(1);
                if size > max_event_bytes {
                    return Err(Failure::generic(
                        "the event stream exceeded the maximum event size",
                    ));
                }
                data.push_str(value);
                data.push('\n');
            }
            _ => {}
        }
    }
    Ok((last_id, false))
}

/// Reads a single LF/CRLF-terminated line from `reader` bounded to `max_bytes`,
/// preventing unbounded allocation on streams without newlines.
fn read_bounded_sse_line(
    reader: &mut impl std::io::BufRead,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<bool, Failure> {
    out.clear();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| Failure::generic(format!("the event stream failed: {e}")))?;
        if available.is_empty() {
            return Ok(!out.is_empty());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(pos) > max_bytes {
                return Err(Failure::generic(
                    "the event stream exceeded the maximum line length",
                ));
            }
            out.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(true);
        }
        if out.len().saturating_add(available.len()) > max_bytes {
            return Err(Failure::generic(
                "the event stream exceeded the maximum line length",
            ));
        }
        out.extend_from_slice(available);
        let consumed = available.len();
        reader.consume(consumed);
    }
}

fn ambiguous_hint(key: Option<&str>) -> String {
    let mut hint =
        "the change may have been applied: re-read the resource before retrying".to_owned();
    if let Some(key) = key {
        let _ = write!(hint, " (Idempotency-Key {key})");
    }
    hint
}

/// Reads at most `limit` bytes of `reader` (stdin or a file).
pub fn read_limited(mut reader: impl std::io::Read, limit: u64) -> Result<Vec<u8>, Failure> {
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Failure::generic(format!("cannot read the input: {e}")))?;
    if buf.len() as u64 > limit {
        return Err(Failure::usage("the input is too large"));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_https_or_loopback_http() {
        assert_eq!(
            check_origin("https://p.example/").unwrap(),
            "https://p.example"
        );
        check_origin("https://p.example:8443").unwrap();
        check_origin("http://127.0.0.1:9000").unwrap();
        check_origin("http://localhost").unwrap();
        check_origin("http://[::1]:8080").unwrap();
        for bad in [
            "p.example",
            "http://p.example",
            "http://localhost.evil.example",
            "https://user@p.example",
            "https://p.example/api",
            "ftp://p.example",
            "https://",
        ] {
            assert!(check_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn encoding_and_random_ids() {
        assert_eq!(encode("a b/c?d"), "a%20b%2Fc%3Fd");
        assert_eq!(encode("pql: x=1"), "pql%3A%20x%3D1");
        assert_eq!(segment("abc-1.2_3").unwrap(), "abc-1.2_3");
        assert_eq!(segment("a/b").unwrap(), "a%2Fb");
        for bad in ["", ".", ".."] {
            assert_eq!(segment(bad).unwrap_err().code, exit::USAGE, "{bad:?}");
        }
        let a = random_hex(16).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, random_hex(16).unwrap());
    }

    #[test]
    fn problems_carry_title_detail_request_id_and_permission() {
        let body = br#"{"title":"Forbidden","detail":"missing required permission 'policy.delete'","missing_permission":"policy.delete"}"#;
        let f = problem(403, Some("req-1"), body);
        assert_eq!(f.code, exit::FORBIDDEN);
        assert_eq!(
            f.message,
            "Forbidden: missing required permission 'policy.delete' (HTTP 403, request req-1)"
        );
        assert_eq!(
            f.hints,
            vec!["missing permission: policy.delete".to_owned()]
        );
        let f = problem(502, None, b"<html>");
        assert_eq!(
            (f.code, f.message.as_str()),
            (exit::SERVER_ERROR, "HTTP 502 (HTTP 502)")
        );
    }

    #[test]
    fn event_data_is_charged_with_its_newlines() {
        let read = |mut stream: &[u8]| {
            let mut events = Vec::new();
            read_sse_events(&mut stream, None, 8, |ev| {
                events.push(ev["data"].clone());
                true
            })
            .map(|_| events)
        };
        // Exactly the budget, afresh for each event.
        let fits = b"data: abc\ndata: xyz\n\n".repeat(2);
        assert_eq!(read(&fits).unwrap(), vec!["abc\nxyz"; 2]);
        assert_eq!(
            read(&[&b"data:\n".repeat(8)[..], b"\n"].concat()).unwrap(),
            vec!["\n".repeat(7)]
        );
        // Empty fields spend it too, and so does the joining newline.
        for over in [b"data:\n".repeat(9), b"data: abc\ndata: wxyz\n".to_vec()] {
            let err = read(&over).unwrap_err();
            assert!(err.message.contains("maximum event size"), "{err:?}");
        }
    }
}
