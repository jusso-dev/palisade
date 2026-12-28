//! Email over SMTP (#205): STARTTLS or implicit TLS, `PLAIN`, `LOGIN` or
//! `XOAUTH2` authentication, and multipart text plus HTML bodies.
//!
//! - Plaintext SMTP is refused unless the channel sets the explicit lab
//!   flag, and credentials are never sent before TLS is up.
//! - The relay host passes the egress check; an internal relay must be on
//!   the allowlist.
//! - Every server reply line is bounded, and the whole session has a
//!   timeout.
//! - Header values are stripped of control characters and non-ASCII
//!   subjects are RFC 2047-encoded; addresses with CR, LF, `<` or `>` are
//!   refused, so no value can inject a header or SMTP command.
//! - Bodies are base64-encoded, so no body line can end the `DATA` phase.
//! - OAuth2 access tokens come from the configured token endpoint (client
//!   credentials, or a refresh token when one is configured) and are cached
//!   until shortly before they expire.
//!
//! DKIM signing is left to the relay.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::{Connector, HttpRequest, HttpTransport, Io, tls_connect};
use crate::notify::egress::{EgressPolicy, Resolver, parse_url};
use crate::notify::template::RenderedMessage;
use crate::notify::{NotifyError, SecretRef, SecretResolver};
use crate::secret::Secret;

/// The longest SMTP reply line accepted.
const MAX_REPLY_LINE: usize = 4096;
/// The most lines in one SMTP reply.
const MAX_REPLY_LINES: usize = 64;
/// Refresh OAuth2 tokens this long before they expire.
const TOKEN_REFRESH_MARGIN_SECS: i64 = 60;
/// Maximum number of OAuth2 access tokens cached across channels and tenants.
const MAX_CACHED_TOKENS: usize = 256;

/// How the SMTP connection is secured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    /// Plain connection upgraded with `STARTTLS` (usually port 587).
    Starttls,
    /// TLS from the first byte (usually port 465).
    ImplicitTls,
    /// No TLS. Refused unless [`EmailConfig::allow_plaintext_lab`] is set.
    PlaintextLab,
}

/// OAuth2 settings for `XOAUTH2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2Config {
    /// The token endpoint.
    pub token_url: String,
    /// The client id.
    pub client_id: String,
    /// The client secret.
    pub client_secret_ref: SecretRef,
    /// The scope to request.
    pub scope: String,
    /// A refresh token; without one, the client-credentials grant is used.
    #[serde(default)]
    pub refresh_token_ref: Option<SecretRef>,
}

/// SMTP authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mechanism")]
pub enum Auth {
    /// No authentication.
    None,
    /// `AUTH LOGIN`.
    Login {
        /// User name.
        username: String,
        /// Password.
        password_ref: SecretRef,
    },
    /// `AUTH PLAIN`.
    Plain {
        /// User name.
        username: String,
        /// Password.
        password_ref: SecretRef,
    },
    /// `AUTH XOAUTH2`.
    Xoauth2 {
        /// The mailbox user name.
        username: String,
        /// OAuth2 settings.
        oauth2: OAuth2Config,
    },
}

/// An email channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailConfig {
    /// The relay host.
    pub host: String,
    /// The relay port.
    pub port: u16,
    /// Transport security.
    pub security: Security,
    /// Authentication.
    pub auth: Auth,
    /// The `From` address.
    pub from: String,
    /// The `Reply-To` address.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// The name sent in `EHLO`.
    #[serde(default = "default_ehlo")]
    pub ehlo_name: String,
    /// Permit [`Security::PlaintextLab`]. For lab use only.
    #[serde(default)]
    pub allow_plaintext_lab: bool,
}

fn default_ehlo() -> String {
    "palisade.localdomain".to_owned()
}

impl EmailConfig {
    /// Validates the configuration.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Config`] for plaintext without the lab flag, bad
    /// addresses or EHLO name, or a non-https token URL.
    pub fn validate(&self) -> Result<(), NotifyError> {
        if self.security == Security::PlaintextLab && !self.allow_plaintext_lab {
            return Err(NotifyError::Config(
                "plaintext SMTP needs the explicit lab flag".into(),
            ));
        }
        if self.port == 0 {
            return Err(NotifyError::Config("SMTP port must not be 0".into()));
        }
        validate_address(&self.from)?;
        if let Some(r) = &self.reply_to {
            validate_address(r)?;
        }
        crate::notify::egress::validate_host_name(&self.ehlo_name)
            .map_err(|_| NotifyError::Config("invalid EHLO name".into()))?;
        if let Auth::Xoauth2 { oauth2, .. } = &self.auth {
            parse_url(&oauth2.token_url, false)
                .map_err(|_| NotifyError::Config("OAuth2 token URL must be https".into()))?;
        }
        Ok(())
    }
}

/// Validates a bare email address for use in SMTP commands and headers.
///
/// # Errors
///
/// [`NotifyError::Config`] when the address could inject a command or header.
pub fn validate_address(addr: &str) -> Result<(), NotifyError> {
    let bad = || Err(NotifyError::Config("invalid email address".into()));
    if addr.is_empty()
        || addr.len() > 254
        || addr.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"' | '\\')
        })
    {
        return bad();
    }
    match addr.rsplit_once('@') {
        Some((local, domain))
            if !local.is_empty() && domain.contains('.') && !domain.starts_with('.') =>
        {
            Ok(())
        }
        _ => bad(),
    }
}

/// One email to send.
#[derive(Clone, Debug)]
pub struct Email<'a> {
    /// Recipient address.
    pub to: &'a str,
    /// The rendered message.
    pub message: &'a RenderedMessage,
    /// A unique id for `Message-ID`.
    pub message_id: &'a str,
    /// The send time, epoch seconds, for `Date`.
    pub now_secs: i64,
}

/// Builds the RFC 5322 message: headers and a `multipart/alternative` body
/// with base64 text and HTML parts. Lines end in CRLF.
///
/// # Errors
///
/// [`NotifyError::Config`] for invalid addresses.
pub fn build_mime(cfg: &EmailConfig, email: &Email<'_>) -> Result<String, NotifyError> {
    validate_address(email.to)?;
    validate_address(&cfg.from)?;
    let boundary = format!("=_palisade_{}", sanitise_token(email.message_id));
    let date = jiff::Timestamp::from_second(email.now_secs)
        .ok()
        .and_then(|t| {
            jiff::fmt::strtime::format(
                "%a, %d %b %Y %H:%M:%S +0000",
                &t.to_zoned_datetime(jiff::tz::TimeZone::UTC),
            )
            .ok()
        })
        .unwrap_or_else(|| "Thu, 01 Jan 1970 00:00:00 +0000".to_owned());
    let mut m = String::new();
    let mut header = |k: &str, v: &str| {
        m.push_str(k);
        m.push_str(": ");
        m.push_str(v);
        m.push_str("\r\n");
    };
    header("From", &cfg.from);
    header("To", email.to);
    if let Some(r) = &cfg.reply_to {
        header("Reply-To", r);
    }
    header("Subject", &encode_header(&email.message.subject));
    header("Date", &date);
    header(
        "Message-ID",
        &format!("<{}@palisade.notify>", sanitise_token(email.message_id)),
    );
    header("MIME-Version", "1.0");
    header("Auto-Submitted", "auto-generated");
    header(
        "Content-Type",
        &format!("multipart/alternative; boundary=\"{boundary}\""),
    );
    m.push_str("\r\n");
    for (ctype, body) in [
        ("text/plain", email.message.text.as_str()),
        ("text/html", email.message.html.as_str()),
    ] {
        m.push_str(&format!(
            "--{boundary}\r\nContent-Type: {ctype}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        ));
        let encoded = STANDARD.encode(body.as_bytes());
        for chunk in encoded.as_bytes().chunks(76) {
            m.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            m.push_str("\r\n");
        }
    }
    m.push_str(&format!("--{boundary}--\r\n"));
    Ok(m)
}

fn sanitise_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect()
}

/// A header value with controls removed, RFC 2047-encoded when not ASCII.
fn encode_header(v: &str) -> String {
    let clean: String = v
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.is_ascii() && clean.len() <= 900 {
        clean
    } else {
        // Encoded words of at most ~45 input bytes, split on char boundaries.
        let mut words = Vec::new();
        let mut cur = String::new();
        for c in clean.chars().take(400) {
            if cur.len() + c.len_utf8() > 45 {
                words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(cur.as_bytes())));
                cur.clear();
            }
            cur.push(c);
        }
        if !cur.is_empty() {
            words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(cur.as_bytes())));
        }
        words.join("\r\n ")
    }
}

/// Doubles leading dots (RFC 5321 §4.5.2) and terminates the data.
fn dot_stuff(data: &str) -> String {
    let mut out = String::with_capacity(data.len() + 8);
    for line in data.split("\r\n") {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    // `split` yields a trailing empty line for data ending in CRLF.
    if data.ends_with("\r\n") {
        out.truncate(out.len() - 2);
    }
    out.push_str(".\r\n");
    out
}

/// Cache key isolating OAuth2 access tokens across endpoints, clients, scopes,
/// and credential references so distinct tenants/channels never share tokens.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OAuth2CacheKey {
    token_url: String,
    client_id: String,
    scope: String,
    client_secret_ref: String,
    refresh_token_ref: Option<String>,
}

impl OAuth2CacheKey {
    fn from_config(o: &OAuth2Config) -> Self {
        Self {
            token_url: o.token_url.clone(),
            client_id: o.client_id.clone(),
            scope: o.scope.clone(),
            client_secret_ref: o.client_secret_ref.name.clone(),
            refresh_token_ref: o.refresh_token_ref.as_ref().map(|r| r.name.clone()),
        }
    }
}

/// A cached OAuth2 access token.
struct CachedToken {
    token: Secret<String>,
    expires_at: i64,
}

/// Sends email.
pub struct EmailSender {
    /// Opens connections.
    pub connector: Arc<dyn Connector>,
    /// TLS client configuration.
    pub tls: Arc<ClientConfig>,
    /// Resolver for egress checks.
    pub resolver: Arc<dyn Resolver>,
    /// The egress policy.
    pub egress: EgressPolicy,
    /// The secret store.
    pub secrets: Arc<dyn SecretResolver>,
    /// HTTP transport for the OAuth2 token endpoint.
    pub http: Arc<dyn HttpTransport>,
    /// Session timeout.
    pub timeout: Duration,
    tokens: Mutex<BTreeMap<OAuth2CacheKey, CachedToken>>,
}

impl std::fmt::Debug for EmailSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailSender")
            .field("egress", &self.egress)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl EmailSender {
    /// A sender with the default timeout.
    #[must_use]
    pub fn new(
        connector: Arc<dyn Connector>,
        tls: Arc<ClientConfig>,
        resolver: Arc<dyn Resolver>,
        egress: EgressPolicy,
        secrets: Arc<dyn SecretResolver>,
        http: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            connector,
            tls,
            resolver,
            egress,
            secrets,
            http,
            timeout: super::DEFAULT_TIMEOUT,
            tokens: Mutex::new(BTreeMap::new()),
        }
    }

    /// Sends `email` through `cfg`.
    ///
    /// # Errors
    ///
    /// Configuration, egress, secret and delivery errors.
    pub async fn send(&self, cfg: &EmailConfig, email: &Email<'_>) -> Result<(), NotifyError> {
        cfg.validate()?;
        let data = build_mime(cfg, email)?;
        let credentials = self.credentials(cfg, email.now_secs).await?;
        tokio::time::timeout(
            self.timeout,
            self.session(cfg, email.to, &data, credentials),
        )
        .await
        .map_err(|_| NotifyError::retryable("SMTP session timed out"))?
    }

    async fn credentials(
        &self,
        cfg: &EmailConfig,
        now_secs: i64,
    ) -> Result<Option<Secret<String>>, NotifyError> {
        Ok(match &cfg.auth {
            Auth::None => None,
            Auth::Plain {
                username,
                password_ref,
            } => {
                let pw = self.secrets.resolve(password_ref)?;
                Some(Secret::new(
                    STANDARD.encode(format!("\0{username}\0{}", pw.expose())),
                ))
            }
            Auth::Login { password_ref, .. } => Some(self.secrets.resolve(password_ref)?),
            Auth::Xoauth2 { username, oauth2 } => {
                let token = self.access_token(oauth2, now_secs).await?;
                Some(Secret::new(STANDARD.encode(format!(
                    "user={username}\x01auth=Bearer {}\x01\x01",
                    token.expose()
                ))))
            }
        })
    }

    /// The cached or a fresh OAuth2 access token.
    async fn access_token(
        &self,
        o: &OAuth2Config,
        now_secs: i64,
    ) -> Result<Secret<String>, NotifyError> {
        let key = OAuth2CacheKey::from_config(o);
        if let Ok(mut g) = self.tokens.lock()
            && let Some(c) = g.get(&key)
        {
            if c.expires_at > now_secs {
                return Ok(Secret::new(c.token.expose().clone()));
            }
            g.remove(&key);
        }
        let (url, target) = self
            .egress
            .check_url(&o.token_url, self.resolver.as_ref())
            .await?;
        let secret = self.secrets.resolve(&o.client_secret_ref)?;
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("client_id", &o.client_id);
        form.append_pair("client_secret", secret.expose());
        form.append_pair("scope", &o.scope);
        match &o.refresh_token_ref {
            Some(r) => {
                let rt = self.secrets.resolve(r)?;
                form.append_pair("grant_type", "refresh_token");
                form.append_pair("refresh_token", rt.expose());
            }
            None => {
                form.append_pair("grant_type", "client_credentials");
            }
        }
        let body = Secret::new(form.finish().into_bytes());
        let resp = self
            .http
            .send(HttpRequest {
                method: hyper::Method::POST,
                url,
                target,
                headers: vec![("Accept".into(), "application/json".into())],
                content_type: "application/x-www-form-urlencoded".into(),
                body: body.expose().clone(),
            })
            .await?
            .into_result("OAuth2 token endpoint")?;
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            #[serde(default)]
            expires_in: Option<i64>,
        }
        let parsed: TokenResponse = serde_json::from_slice(&resp.body).map_err(|_| {
            NotifyError::permanent("OAuth2 token endpoint returned no access_token")
        })?;
        if parsed.access_token.is_empty()
            || parsed
                .access_token
                .chars()
                .any(|c| c.is_control() || c == '\x01')
        {
            return Err(NotifyError::permanent(
                "OAuth2 token endpoint returned an invalid token",
            ));
        }
        let lifetime = parsed.expires_in.unwrap_or(300).clamp(0, 86_400);
        let expires_at = now_secs
            .saturating_add(lifetime)
            .saturating_sub(TOKEN_REFRESH_MARGIN_SECS);
        let token = Secret::new(parsed.access_token);
        if let Ok(mut g) = self.tokens.lock() {
            g.retain(|_, c| c.expires_at > now_secs);
            if expires_at > now_secs {
                if !g.contains_key(&key)
                    && g.len() >= MAX_CACHED_TOKENS
                    && let Some(evict_key) = g
                        .iter()
                        .min_by_key(|(_, c)| c.expires_at)
                        .map(|(k, _)| k.clone())
                {
                    g.remove(&evict_key);
                }
                g.insert(
                    key,
                    CachedToken {
                        token: Secret::new(token.expose().clone()),
                        expires_at,
                    },
                );
            }
        }
        Ok(token)
    }

    async fn session(
        &self,
        cfg: &EmailConfig,
        to: &str,
        data: &str,
        credentials: Option<Secret<String>>,
    ) -> Result<(), NotifyError> {
        let target = self
            .egress
            .check(&cfg.host, cfg.port, self.resolver.as_ref())
            .await?;
        let io =
            self.connector.connect(&target).await.map_err(|e| {
                NotifyError::retryable(format!("cannot connect to SMTP relay: {e}"))
            })?;
        let io = if cfg.security == Security::ImplicitTls {
            tls_connect(&self.tls, &target.host, io).await?
        } else {
            io
        };
        let mut s = Smtp::new(io);
        s.expect(&[220]).await?;
        let mut caps = s.ehlo(&cfg.ehlo_name).await?;
        let mut secure = cfg.security == Security::ImplicitTls;
        if cfg.security == Security::Starttls {
            if !caps.iter().any(|c| c.eq_ignore_ascii_case("STARTTLS")) {
                return Err(NotifyError::permanent("SMTP relay does not offer STARTTLS"));
            }
            s.command("STARTTLS", &[220]).await?;
            let io = s.into_inner()?;
            let io = tls_connect(&self.tls, &target.host, io).await?;
            s = Smtp::new(io);
            caps = s.ehlo(&cfg.ehlo_name).await?;
            secure = true;
        }
        if let Some(cred) = credentials {
            if !secure {
                return Err(NotifyError::permanent(
                    "refusing to send SMTP credentials without TLS",
                ));
            }
            let mech = match &cfg.auth {
                Auth::Plain { .. } => "PLAIN",
                Auth::Login { .. } => "LOGIN",
                Auth::Xoauth2 { .. } => "XOAUTH2",
                Auth::None => "",
            };
            let offered = caps.iter().any(|c| {
                let up = c.to_ascii_uppercase();
                up.strip_prefix("AUTH")
                    .is_some_and(|rest| rest.split([' ', '=']).any(|m| m == mech))
            });
            if !offered {
                return Err(NotifyError::permanent(format!(
                    "SMTP relay does not offer AUTH {mech}"
                )));
            }
            match &cfg.auth {
                Auth::Login { username, .. } => {
                    s.command("AUTH LOGIN", &[334]).await?;
                    s.command(&STANDARD.encode(username), &[334]).await?;
                    s.secret_command(&STANDARD.encode(cred.expose()), &[235])
                        .await?;
                }
                Auth::Xoauth2 { oauth2, .. } => {
                    let key = OAuth2CacheKey::from_config(oauth2);
                    let code = match s
                        .secret_command(&format!("AUTH XOAUTH2 {}", cred.expose()), &[235, 334])
                        .await
                    {
                        Ok(code) => code,
                        Err(err) => {
                            if let Ok(mut g) = self.tokens.lock() {
                                g.remove(&key);
                            }
                            return Err(err);
                        }
                    };
                    if code == 334 {
                        // The relay sent an error challenge: answer with an
                        // empty line to finish the exchange, then fail.
                        let _ = s.command("", &[535]).await;
                        // A rejected token may have been revoked: drop only this key.
                        if let Ok(mut g) = self.tokens.lock() {
                            g.remove(&key);
                        }
                        return Err(NotifyError::permanent(
                            "SMTP relay rejected the XOAUTH2 token",
                        ));
                    }
                }
                _ => {
                    s.secret_command(&format!("AUTH {mech} {}", cred.expose()), &[235])
                        .await?;
                }
            }
        }
        s.command(&format!("MAIL FROM:<{}>", cfg.from), &[250])
            .await?;
        s.command(&format!("RCPT TO:<{to}>"), &[250, 251]).await?;
        s.command("DATA", &[354]).await?;
        s.write_raw(&dot_stuff(data)).await?;
        s.expect(&[250]).await?;
        let _ = s.command("QUIT", &[221]).await;
        Ok(())
    }
}

/// A minimal SMTP client connection.
struct Smtp {
    io: Option<BufReader<Box<dyn Io>>>,
}

impl Smtp {
    fn new(io: Box<dyn Io>) -> Self {
        Self {
            io: Some(BufReader::new(io)),
        }
    }

    fn io(&mut self) -> Result<&mut BufReader<Box<dyn Io>>, NotifyError> {
        self.io
            .as_mut()
            .ok_or_else(|| NotifyError::retryable("SMTP connection closed"))
    }

    fn into_inner(mut self) -> Result<Box<dyn Io>, NotifyError> {
        let r = self
            .io
            .take()
            .ok_or_else(|| NotifyError::retryable("SMTP connection closed"))?;
        if !r.buffer().is_empty() {
            return Err(NotifyError::permanent(
                "SMTP relay sent data before the TLS handshake",
            ));
        }
        Ok(r.into_inner())
    }

    async fn write_raw(&mut self, data: &str) -> Result<(), NotifyError> {
        let io = self.io()?;
        io.get_mut()
            .write_all(data.as_bytes())
            .await
            .map_err(|e| NotifyError::retryable(format!("SMTP write failed: {e}")))?;
        io.get_mut()
            .flush()
            .await
            .map_err(|e| NotifyError::retryable(format!("SMTP write failed: {e}")))
    }

    /// Reads one reply; returns the code and the text lines.
    async fn reply(&mut self) -> Result<(u16, Vec<String>), NotifyError> {
        let io = self.io()?;
        let mut lines = Vec::new();
        loop {
            let mut buf = Vec::new();
            let n = (&mut *io)
                .take(u64::try_from(MAX_REPLY_LINE).unwrap_or(u64::MAX))
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|e| NotifyError::retryable(format!("SMTP read failed: {e}")))?;
            if n == 0 {
                return Err(NotifyError::retryable("SMTP relay closed the connection"));
            }
            if !buf.ends_with(b"\n") {
                return Err(NotifyError::permanent("SMTP reply line too long"));
            }
            let line = String::from_utf8_lossy(&buf).trim_end().to_owned();
            let code = line
                .get(..3)
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| NotifyError::permanent("malformed SMTP reply"))?;
            let sep = line.as_bytes().get(3).copied();
            lines.push(line.get(4..).unwrap_or_default().to_owned());
            if lines.len() > MAX_REPLY_LINES {
                return Err(NotifyError::permanent("SMTP reply has too many lines"));
            }
            match sep {
                Some(b'-') => {}
                Some(b' ') | None => return Ok((code, lines)),
                _ => return Err(NotifyError::permanent("malformed SMTP reply")),
            }
        }
    }

    async fn expect(&mut self, ok: &[u16]) -> Result<u16, NotifyError> {
        let (code, lines) = self.reply().await?;
        if ok.contains(&code) {
            return Ok(code);
        }
        let text = crate::redact::redact_text(&lines.join(" "));
        let text: String = text.chars().take(200).collect();
        Err(NotifyError::Delivery {
            message: format!("SMTP relay answered {code}: {text}"),
            retryable: (400..500).contains(&code),
            retry_after_secs: None,
        })
    }

    async fn command(&mut self, cmd: &str, ok: &[u16]) -> Result<u16, NotifyError> {
        self.write_raw(&format!("{cmd}\r\n")).await?;
        self.expect(ok).await
    }

    /// Like [`Smtp::command`], for lines that carry credentials.
    async fn secret_command(&mut self, cmd: &str, ok: &[u16]) -> Result<u16, NotifyError> {
        let line = Secret::new(format!("{cmd}\r\n"));
        self.write_raw(line.expose()).await?;
        self.expect(ok).await
    }

    async fn ehlo(&mut self, name: &str) -> Result<Vec<String>, NotifyError> {
        self.write_raw(&format!("EHLO {name}\r\n")).await?;
        let (code, lines) = self.reply().await?;
        if code != 250 {
            return Err(NotifyError::permanent(format!(
                "SMTP EHLO refused with {code}"
            )));
        }
        Ok(lines.into_iter().skip(1).collect())
    }
}

#[cfg(test)]
mod tests;
