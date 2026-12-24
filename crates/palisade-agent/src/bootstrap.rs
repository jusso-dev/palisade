//! The enrolment bootstrap the installer hands to the agent (#57).
//!
//! `msiexec /i … SERVER_URL=… ENROLL_TOKEN=…` must give the agent what it
//! needs to enrol without the token ever reaching an installer log, the
//! registry or a file anyone but SYSTEM and the administrators can read.
//!
//! **The installer side.** The package writes the non-secret settings
//! (`SERVER_URL`, `GROUP_KEY`, `PROXY`, `MODE`, `SKIP_ENROLL`) to
//! `HKLM\SOFTWARE\Palisade\Agent`, which only SYSTEM and Administrators can
//! read. It never writes the token as a registry value or file row: a
//! verbose installer log records every value and file it writes, hidden
//! property or not. Instead, a deferred custom action with a hidden target
//! runs the installed agent, as SYSTEM, with
//! `--stash-enroll-token=<token>` ([`stash_token`]), right after the files
//! are installed and before the service starts.
//!
//! [`stash_token`] checks that only SYSTEM, Administrators and
//! `TrustedInstaller` can write the data folder, then protects the token
//! with machine-scope DPAPI for [`TOKEN_PURPOSE`] and writes it to
//! [`PROTECTED_FILE`] in that folder. If the folder is not protected, or the
//! write fails, the custom action fails and so does the install (ADR 0018):
//! the token is never left somewhere it could be read or replaced.
//!
//! **The handoff file.** Deployment tools that record command lines can
//! instead place the token in [`HANDOFF_FILE`], `%ProgramData%\Palisade\
//! enroll.token`, which inherits the folder's SYSTEM- and
//! Administrators-only ACL. On every start the agent takes it over
//! ([`take_handoff`]):
//!
//! 1. The file's and the folder's security descriptors are checked as
//!    above. A file that fails the check, is too large, is not one line of
//!    printable ASCII, or cannot be read is **deleted and not used**, and
//!    the reason is reported.
//! 2. A token that passes is stored as [`stash_token`] stores it, and only
//!    then is the handoff file deleted. If that fails, the handoff file is
//!    left for the next start.
//!
//! **Enrolment** (#223) reads the protected copy through [`load_token`],
//! and calls [`consume_token`] once the server has accepted it, so the
//! token does not outlive enrolment. [`Bootstrap`] is the interface it
//! consumes: the stored settings, and whether a token is waiting.
//!
//! Only the folder itself is checked, not the folders above it: the
//! standard `%ProgramData%` ACL lets users add entries but not delete or
//! rename one they do not own, so they cannot swap the protected
//! `Palisade` folder for their own.
//!
//! The token's text is never logged, formatted or put in an error:
//! [`EnrollToken`]'s `Debug` prints its length only, and it is wiped from
//! memory when dropped.

#![forbid(unsafe_code)]

pub mod config_file;
pub mod offline;

use std::{collections::BTreeMap, fmt, fs, io, path::Path};

use palisade_core::{
    Mode,
    platform::{FileSystem, Hive, Registry, RegistryValue},
};
use palisade_fileid::fsctx::{
    acl::{AdminSids, Ancestor, EvaluationOptions, ObjectKind, SecurityDescriptor, assess_path},
    sid::well_known,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    config::{LogLevel, TelemetryLevel},
    policy_cache::protect::Protector,
};

/// The installer's settings key under `HKEY_LOCAL_MACHINE`.
pub const SETTINGS_KEY: &str = r"SOFTWARE\Palisade\Agent";
/// The handoff file's name, in the agent's data folder.
pub const HANDOFF_FILE: &str = "enroll.token";
/// The protected copy's name, in the agent's data folder.
pub const PROTECTED_FILE: &str = "enroll.token.dpapi";
/// The DPAPI purpose (entropy) the token is protected for.
pub const TOKEN_PURPOSE: &[u8] = b"palisade-enroll-token-v1";
/// The protected proxy-credentials file's name, in the agent's data folder (#57).
pub const PROXY_AUTH_FILE: &str = "proxy.auth.dpapi";
/// The DPAPI purpose (entropy) proxy credentials are protected for (#57).
pub const PROXY_AUTH_PURPOSE: &[u8] = b"palisade-proxy-auth-v1";
/// Maximum combined length of proxy username + password, in bytes.
pub const MAX_PROXY_AUTH_BYTES: usize = 4096;
/// Maximum number of `TAGS` entries accepted from install settings.
pub const MAX_TAGS: usize = 64;
/// Maximum number of `RELAYS` URLs accepted from install settings.
pub const MAX_RELAYS: usize = 16;
/// The longest token accepted, in bytes. Registration codes are at most 24
/// characters (#223); this leaves room for other token formats.
pub const MAX_TOKEN_BYTES: usize = 4096;
/// The longest protected copy read: far above what DPAPI makes of a
/// [`MAX_TOKEN_BYTES`] token.
const MAX_PROTECTED_BYTES: u64 = 16 * 1024;

/// An enrolment token. Never printed; wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollToken(Zeroizing<String>);

impl EnrollToken {
    /// Checks and wraps `text`: at most [`MAX_TOKEN_BYTES`] of ASCII
    /// letters, digits and `-._~+/=:`, with surrounding whitespace (and a
    /// trailing line break) removed. Nothing that could end a quoted
    /// argument or start another one is accepted.
    ///
    /// # Errors
    ///
    /// [`HandoffProblem::Malformed`]; the error never contains the text.
    pub fn parse(text: &str) -> Result<Self, HandoffProblem> {
        let trimmed = text.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_TOKEN_BYTES
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=:".contains(&b))
        {
            return Err(HandoffProblem::Malformed);
        }
        Ok(Self(Zeroizing::new(trimmed.to_owned())))
    }

    /// The token, for the enrolment request only.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EnrollToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnrollToken(<{} bytes>)", self.0.len())
    }
}

/// Why a handoff file was not taken over. None of these carries the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffProblem {
    /// Someone other than SYSTEM, Administrators or `TrustedInstaller`
    /// could write the file or its folder, or a descriptor could not be
    /// read. The file was deleted.
    Unprotected,
    /// The file is too large, empty, or not one token (see
    /// [`EnrollToken::parse`]). The file was deleted.
    Malformed,
    /// The file could not be read. It was deleted if possible.
    Unreadable,
}

impl fmt::Display for HandoffProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unprotected => {
                "the enrolment token handoff file was writable by someone other than \
                 SYSTEM and administrators; it was deleted and not used"
            }
            Self::Malformed => {
                "the enrolment token handoff file was not a single-line token; it was \
                 deleted and not used"
            }
            Self::Unreadable => "the enrolment token handoff file could not be read",
        })
    }
}

/// What [`take_handoff`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    /// There was no handoff file.
    Absent,
    /// The token was protected and stored, and the handoff file deleted.
    Stored,
    /// The handoff file was refused, for this reason.
    Refused(HandoffProblem),
}

/// Protects `token` and stores it in `data_dir` (see the module docs).
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] if someone other than SYSTEM and
/// administrators could write `data_dir` (nothing is written), or the I/O
/// error if protecting or writing failed. No error contains the token.
pub fn stash_token<F: FileSystem>(
    fs: &F,
    protector: &dyn Protector,
    data_dir: &Path,
    token: &EnrollToken,
) -> io::Result<()> {
    if !protected(fs, None, data_dir) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the data folder can be written by someone other than SYSTEM and administrators",
        ));
    }
    store(protector, data_dir, token)
}

fn store(protector: &dyn Protector, data_dir: &Path, token: &EnrollToken) -> io::Result<()> {
    let blob = protector.protect(token.expose().as_bytes(), TOKEN_PURPOSE)?;
    write_new(&data_dir.join(PROTECTED_FILE), &blob)
}

/// Takes over the handoff file in `data_dir`, if there is one (see the
/// module docs). `fs` reads the security descriptors.
///
/// # Errors
///
/// The I/O error if a valid token could not be protected or stored; the
/// handoff file is then left in place, so the next start tries again.
pub fn take_handoff<F: FileSystem>(
    fs: &F,
    protector: &dyn Protector,
    data_dir: &Path,
) -> io::Result<Handoff> {
    let handoff = data_dir.join(HANDOFF_FILE);
    let bytes = match read_limited(&handoff, MAX_TOKEN_BYTES as u64 + 2) {
        Ok(None) => return Ok(Handoff::Absent),
        Ok(Some(bytes)) => Zeroizing::new(bytes),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return refuse(&handoff, HandoffProblem::Malformed);
        }
        Err(_) => return refuse(&handoff, HandoffProblem::Unreadable),
    };
    if !protected(fs, Some(&handoff), data_dir) {
        return refuse(&handoff, HandoffProblem::Unprotected);
    }
    let token = match std::str::from_utf8(&bytes)
        .map_err(|_| HandoffProblem::Malformed)
        .and_then(EnrollToken::parse)
    {
        Ok(token) => token,
        Err(problem) => return refuse(&handoff, problem),
    };
    store(protector, data_dir, &token)?;
    remove(&handoff)?;
    Ok(Handoff::Stored)
}

/// The stored token, if there is one.
///
/// # Errors
///
/// The I/O error if the copy exists but cannot be read or unprotected
/// (another machine's copy, or one that was changed); enrolment then needs
/// a new token.
pub fn load_token(protector: &dyn Protector, data_dir: &Path) -> io::Result<Option<EnrollToken>> {
    let Some(blob) = read_limited(&data_dir.join(PROTECTED_FILE), MAX_PROTECTED_BYTES)? else {
        return Ok(None);
    };
    let plain = Zeroizing::new(protector.unprotect(&blob, TOKEN_PURPOSE)?);
    let text = std::str::from_utf8(&plain)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stored token is not text"))?;
    EnrollToken::parse(text)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stored token is malformed"))
}

/// Deletes the stored token, once enrolment has used it. A token that is
/// already gone is not an error.
///
/// # Errors
///
/// The I/O error if it exists and cannot be deleted.
pub fn consume_token(data_dir: &Path) -> io::Result<()> {
    remove(&data_dir.join(PROTECTED_FILE))
}

/// Proxy credentials (`PROXYUSER` / `PROXYPASS`, #57). Never printed, logged,
/// or written to the registry; wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

/// Why proxy credentials were rejected. Never contains the credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAuthError {
    /// Missing or malformed `user:pass` format, control characters, empty
    /// username/password, or exceeds [`MAX_PROXY_AUTH_BYTES`].
    Malformed,
}

impl fmt::Display for ProxyAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("proxy credentials must have a non-empty username (without ':') and password")
    }
}

impl std::error::Error for ProxyAuthError {}

impl ProxyCredentials {
    /// Parses `<username>:<password>` (split at the first `:`, per RFC 7617
    /// which forbids `:` in Basic auth usernames).
    ///
    /// # Errors
    ///
    /// [`ProxyAuthError::Malformed`]; never repeats the input.
    pub fn parse(combined: &str) -> Result<Self, ProxyAuthError> {
        let (user, pass) = combined.split_once(':').ok_or(ProxyAuthError::Malformed)?;
        Self::from_parts(user, pass)
    }

    /// Validates and wraps `username` and `password`.
    ///
    /// # Errors
    ///
    /// [`ProxyAuthError::Malformed`]; never repeats the input.
    pub fn from_parts(username: &str, password: &str) -> Result<Self, ProxyAuthError> {
        if username.is_empty()
            || password.is_empty()
            || username.contains(':')
            || username.len().saturating_add(password.len()) > MAX_PROXY_AUTH_BYTES
            || username.chars().any(char::is_control)
            || password.chars().any(char::is_control)
        {
            return Err(ProxyAuthError::Malformed);
        }
        Ok(Self {
            username: Zeroizing::new(username.to_owned()),
            password: Zeroizing::new(password.to_owned()),
        })
    }

    /// The proxy username.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The proxy password.
    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    /// Formats the HTTP `Proxy-Authorization` Basic header value
    /// (`Basic <base64(user:pass)>`).
    #[must_use]
    pub fn basic_header(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(String::with_capacity(
            self.username.len() + 1 + self.password.len(),
        ));
        raw.push_str(&self.username);
        raw.push(':');
        raw.push_str(&self.password);
        let encoded = encode_base64(raw.as_bytes());
        Zeroizing::new(format!("Basic {encoded}"))
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("username", &format!("<{} bytes>", self.username.len()))
            .field("password", &format!("<{} bytes>", self.password.len()))
            .finish()
    }
}

/// Standard RFC 4648 base64 encoding with `=` padding (avoids adding a new
/// crate dependency to `palisade-agent`).
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        let idx = |shift: u32| usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
        out.push(char::from(TABLE[idx(18)]));
        out.push(char::from(TABLE[idx(12)]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[idx(6)]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[idx(0)]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Protects proxy credentials with machine-scope DPAPI and stores them in
/// `data_dir` (`proxy.auth.dpapi`), after verifying that only SYSTEM,
/// Administrators and `TrustedInstaller` can write `data_dir`.
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] if `data_dir` is writable by others, or
/// the I/O error if protecting or writing fails. Never contains the secret.
pub fn stash_proxy_credentials<F: FileSystem>(
    fs: &F,
    protector: &dyn Protector,
    data_dir: &Path,
    creds: &ProxyCredentials,
) -> io::Result<()> {
    if !protected(fs, None, data_dir) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the data folder can be written by someone other than SYSTEM and administrators",
        ));
    }
    let mut plain = Zeroizing::new(String::with_capacity(
        creds.username().len() + 1 + creds.password().len(),
    ));
    plain.push_str(creds.username());
    plain.push(':');
    plain.push_str(creds.password());
    let blob = protector.protect(plain.as_bytes(), PROXY_AUTH_PURPOSE)?;
    write_new(&data_dir.join(PROXY_AUTH_FILE), &blob)
}

/// Loads the machine-protected proxy credentials from `data_dir`, if present.
///
/// # Errors
///
/// I/O, unprotection, or format error if the file exists and is unreadable or
/// tampered.
pub fn load_proxy_credentials(
    protector: &dyn Protector,
    data_dir: &Path,
) -> io::Result<Option<ProxyCredentials>> {
    let Some(blob) = read_limited(&data_dir.join(PROXY_AUTH_FILE), MAX_PROTECTED_BYTES)? else {
        return Ok(None);
    };
    let plain = Zeroizing::new(protector.unprotect(&blob, PROXY_AUTH_PURPOSE)?);
    let text = std::str::from_utf8(&plain).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stored proxy credentials are not text",
        )
    })?;
    ProxyCredentials::parse(text).map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stored proxy credentials are malformed",
        )
    })
}

/// Deletes stored proxy credentials if present.
///
/// # Errors
///
/// Any I/O error other than [`io::ErrorKind::NotFound`].
pub fn consume_proxy_credentials(data_dir: &Path) -> io::Result<()> {
    remove(&data_dir.join(PROXY_AUTH_FILE))
}

/// How the agent picks its initial enforcement mode on first enrolment
/// (`INITIALMODE`, #57).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialMode {
    /// Start in `audit` mode until policy transitions it (default).
    #[default]
    Audit,
    /// Inherit the target group's configured mode immediately on first policy.
    Inherit,
}

impl InitialMode {
    /// Parses `"audit"` or `"inherit"`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "audit" => Self::Audit,
            "inherit" => Self::Inherit,
            _ => return None,
        })
    }
}

/// The install-time settings, as the package stored them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstallSettings {
    /// `SERVER_URL`: the management server. Only `https://` URLs are kept.
    pub server_url: Option<String>,
    /// `GROUP_KEY`: the policy group to join at enrolment.
    pub group_key: Option<String>,
    /// `PROXY`: the proxy for agent traffic.
    pub proxy: Option<String>,
    /// `MODE`: the initial mode. `None` if it is missing or not a mode name.
    pub mode: Option<Mode>,
    /// `SKIP_ENROLL=1`: an offline install, which never enrols.
    pub skip_enroll: bool,
    /// `GOLDENIMAGE=1`: installed in golden-image template mode (#57, #68).
    pub golden_image: bool,
    /// `TAGS`: comma-separated `key=value` device tags (#57).
    pub tags: BTreeMap<String, String>,
    /// `RELAYS`: ordered list of `https://` relay URLs (#57).
    pub relays: Vec<String>,
    /// `TELEMETRYLEVEL`: `full`, `standard`, or `minimal` (#57).
    pub telemetry_level: Option<TelemetryLevel>,
    /// `INITIALMODE`: `audit` or `inherit` (#57).
    pub initial_mode: Option<InitialMode>,
    /// `LOGLEVEL`: `error`, `warn`, `info`, `debug`, or `trace` (#57).
    pub log_level: Option<LogLevel>,
    /// `INSTALLDIR`: custom installation directory when `ALLOWCUSTOMDIR=1` (#57).
    pub install_dir: Option<String>,
    /// `ALLOWCUSTOMDIR=1`: administrator opted into a custom install directory.
    pub allow_custom_dir: bool,
    /// `PALISADE_ENABLE_PPL`: `1` asks for protected process light, which
    /// only a `ppl` build honours (#221, [`crate::ppl`]). Default off; an
    /// invalid value is reported and treated as off.
    pub enable_ppl: crate::ppl::PplRequest,
}

impl InstallSettings {
    /// Reads the settings key through `registry`. A value that is missing,
    /// of the wrong type, or invalid is ignored, and reported in the returned
    /// messages, which never contain secret values.
    ///
    /// # Errors
    ///
    /// The registry error, if the key exists but cannot be read.
    pub fn read(registry: &dyn Registry) -> palisade_core::platform::Result<(Self, Vec<String>)> {
        let mut problems = Vec::new();
        let mut text = |name: &str| -> palisade_core::platform::Result<Option<String>> {
            Ok(
                match registry.value(Hive::LocalMachine, SETTINGS_KEY, name)? {
                    None => None,
                    Some(RegistryValue::String(s)) if !s.is_empty() => Some(s),
                    Some(RegistryValue::String(_)) => None,
                    Some(_) => {
                        problems.push(format!("{name} is not a string; ignored"));
                        None
                    }
                },
            )
        };
        let server_url = text("ServerUrl")?;
        let group_key = text("GroupKey")?;
        let proxy = text("Proxy")?;
        let mode = text("Mode")?;
        let skip_enroll = text("SkipEnroll")?;
        let golden_image = text("GoldenImage")?;
        let tags_raw = text("Tags")?;
        let relays_raw = text("Relays")?;
        let telemetry_raw = text("TelemetryLevel")?;
        let initial_mode_raw = text("InitialMode")?;
        let log_level_raw = text("LogLevel")?;
        let install_dir = text("InstallDir")?;
        let allow_custom_dir = text("AllowCustomDir")?;
        let enable_ppl_raw = text(crate::ppl::SETTINGS_VALUE)?;

        let server_url = server_url.filter(|url| {
            let ok = is_https(url);
            if !ok {
                problems.push("ServerUrl is not an https:// URL; ignored".to_owned());
            }
            ok
        });
        let mode = mode.and_then(|m| {
            let parsed = mode_from_name(&m);
            if parsed.is_none() {
                problems.push("Mode is not a mode name; ignored".to_owned());
            }
            parsed
        });
        let tags = tags_raw
            .as_deref()
            .map(|raw| parse_tags(raw, &mut problems))
            .unwrap_or_default();
        let relays = relays_raw
            .as_deref()
            .map(|raw| parse_relays(raw, &mut problems))
            .unwrap_or_default();
        let telemetry_level = telemetry_raw.and_then(|v| {
            let parsed = TelemetryLevel::from_name(&v);
            if parsed.is_none() {
                problems
                    .push("TelemetryLevel is not full, standard or minimal; ignored".to_owned());
            }
            parsed
        });
        let initial_mode = initial_mode_raw.and_then(|v| {
            let parsed = InitialMode::from_name(&v);
            if parsed.is_none() {
                problems.push("InitialMode is not audit or inherit; ignored".to_owned());
            }
            parsed
        });
        let log_level = log_level_raw.and_then(|v| {
            let parsed = LogLevel::from_name(&v);
            if parsed.is_none() {
                problems.push("LogLevel is not a log level name; ignored".to_owned());
            }
            parsed
        });
        let enable_ppl =
            crate::ppl::PplRequest::parse(enable_ppl_raw.as_deref()).unwrap_or_else(|e| {
                problems.push(e.to_string());
                crate::ppl::PplRequest::Off
            });
        let allow_custom_dir = allow_custom_dir.as_deref() == Some("1");
        let install_dir = if allow_custom_dir { install_dir } else { None };
        Ok((
            Self {
                server_url,
                group_key,
                proxy,
                mode,
                skip_enroll: skip_enroll.as_deref() == Some("1"),
                golden_image: golden_image.as_deref() == Some("1"),
                tags,
                relays,
                telemetry_level,
                initial_mode,
                log_level,
                install_dir,
                allow_custom_dir,
                enable_ppl,
            },
            problems,
        ))
    }
}

/// Parses comma-separated `key=value` device tags, recording a message for any
/// malformed entry or entries beyond [`MAX_TAGS`].
pub fn parse_tags(raw: &str, problems: &mut Vec<String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if out.len() >= MAX_TAGS {
            problems.push(format!(
                "Tags exceeds maximum of {MAX_TAGS} entries; truncated"
            ));
            break;
        }
        let Some((k, v)) = entry.split_once('=') else {
            problems.push("Tags contains an entry without key=value; ignored".to_owned());
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty()
            || v.is_empty()
            || k.len() > 64
            || v.len() > 128
            || k.chars().any(char::is_control)
            || v.chars().any(char::is_control)
        {
            problems.push("Tags contains an invalid key=value entry; ignored".to_owned());
            continue;
        }
        out.insert(k.to_owned(), v.to_owned());
    }
    out
}

/// Parses comma-separated `https://` relay URLs, recording a message for any
/// non-HTTPS entry or entries beyond [`MAX_RELAYS`].
pub fn parse_relays(raw: &str, problems: &mut Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if out.len() >= MAX_RELAYS {
            problems.push(format!(
                "Relays exceeds maximum of {MAX_RELAYS} entries; truncated"
            ));
            break;
        }
        if !is_https(entry) || entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
            problems.push("Relays contains a non-https:// URL; ignored".to_owned());
            continue;
        }
        out.push(entry.to_owned());
    }
    out
}

/// What enrolment (#223) starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bootstrap {
    /// The stored install-time settings.
    pub settings: InstallSettings,
    /// Whether a protected token is waiting ([`load_token`] reads it).
    pub token_waiting: bool,
}

impl Bootstrap {
    /// Reads the settings through `registry` and checks for a stored token
    /// in `data_dir`. Problems with the settings come back as messages.
    ///
    /// # Errors
    ///
    /// The registry error, if the settings key cannot be read.
    pub fn read(
        registry: &dyn Registry,
        data_dir: &Path,
    ) -> palisade_core::platform::Result<(Self, Vec<String>)> {
        let (settings, problems) = InstallSettings::read(registry)?;
        Ok((
            Self {
                settings,
                token_waiting: data_dir.join(PROTECTED_FILE).is_file(),
            },
            problems,
        ))
    }

    /// What enrolment should do.
    #[must_use]
    pub fn next_step(&self) -> NextStep {
        if self.settings.skip_enroll {
            NextStep::Offline
        } else if self.settings.server_url.is_none() {
            NextStep::NeedsServer
        } else if self.token_waiting {
            NextStep::Enrol
        } else {
            NextStep::NeedsToken
        }
    }

    /// What enrolment should do taking golden-image / clone state into account
    /// (#57, #68). A sealed golden-image template never enrols; clones booted
    /// with a new machine GUID proceed to normal enrolment.
    #[must_use]
    pub fn next_step_with_image(&self, identity_state: &crate::image::IdentityState) -> NextStep {
        if !identity_state.may_enrol() {
            return NextStep::SealedTemplate;
        }
        self.next_step()
    }
}

/// What enrolment should do with a [`Bootstrap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStep {
    /// `SKIP_ENROLL=1`: run unmanaged.
    Offline,
    /// `GOLDENIMAGE=1` / sealed template on its capture machine: do not enrol.
    SealedTemplate,
    /// No server is configured: wait for one (a reinstall or repair with
    /// `SERVER_URL`).
    NeedsServer,
    /// A server is configured but no token is waiting. A device that has
    /// enrolled already needs none; one that has not waits for a handoff.
    NeedsToken,
    /// Enrol with the stored token.
    Enrol,
}

/// Result of purging `%ProgramData%\Palisade` on uninstall when `KEEPDATA` is
/// not set (#57).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Number of files removed.
    pub files_removed: usize,
    /// Number of directories removed.
    pub dirs_removed: usize,
    /// Symlinks/reparse points refused and skipped rather than traversed.
    pub symlinks_skipped: usize,
}

/// Safely purges the contents of `data_root` (typically
/// `%ProgramData%\Palisade`) during an authorised uninstall when `KEEPDATA` is
/// not `1`. Never follows symlinks or directory junctions so a planted link
/// cannot redirect deletion outside `data_root`.
///
/// # Errors
///
/// Any I/O error other than a missing `data_root` (which succeeds with an
/// empty report).
pub fn purge_data_dir(data_root: &Path) -> io::Result<PurgeReport> {
    let mut report = PurgeReport::default();
    let meta = match fs::symlink_metadata(data_root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "data folder is not a real directory",
        ));
    }
    purge_children(data_root, &mut report)?;
    Ok(report)
}

fn purge_children(dir: &Path, report: &mut PurgeReport) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            // Remove the symlink entry itself without recursing into its target.
            report.symlinks_skipped += 1;
            let _ = fs::remove_file(&path).or_else(|_| fs::remove_dir(&path));
            continue;
        }
        if ft.is_dir() {
            purge_children(&path, report)?;
            fs::remove_dir(&path)?;
            report.dirs_removed += 1;
        } else {
            fs::remove_file(&path)?;
            report.files_removed += 1;
        }
    }
    Ok(())
}

fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        && url.len() > 8
}

fn mode_from_name(name: &str) -> Option<Mode> {
    Some(match name {
        "disabled" => Mode::Disabled,
        "monitor" => Mode::Monitor,
        "audit" => Mode::Audit,
        "learning" => Mode::Learning,
        "enforce" => Mode::Enforce,
        _ => return None,
    })
}

/// Whether only SYSTEM, Administrators and `TrustedInstaller` can write
/// `file` (if given) and `dir`. An unreadable descriptor is "no".
fn protected<F: FileSystem>(fs: &F, file: Option<&Path>, dir: &Path) -> bool {
    let descriptor = |p: &Path| {
        fs.security_descriptor(&p.to_string_lossy())
            .ok()
            .flatten()
            .and_then(|bytes| SecurityDescriptor::from_self_relative(&bytes).ok())
    };
    let options = EvaluationOptions {
        admins: AdminSids::from_sids([
            well_known::LOCAL_SYSTEM,
            well_known::ADMINISTRATORS,
            well_known::TRUSTED_INSTALLER,
        ]),
        ..EvaluationOptions::default()
    };
    let Some(folder) = descriptor(dir) else {
        return false;
    };
    let folder = Ancestor {
        path: dir.display().to_string(),
        descriptor: Some(folder),
    };
    let writability = match file {
        Some(file) => {
            let Some(target) = descriptor(file) else {
                return false;
            };
            assess_path(Some(&target), ObjectKind::File, &[folder], &options)
        }
        None => assess_path(
            folder.descriptor.as_ref(),
            ObjectKind::Directory,
            &[],
            &options,
        ),
    };
    !writability.path_user_writable()
}

/// Deletes the refused handoff file and reports why. A file that cannot be
/// deleted is still refused; the error is logged without the token.
fn refuse(path: &Path, problem: HandoffProblem) -> io::Result<Handoff> {
    if let Err(e) = remove(path) {
        tracing::warn!(error = %e, "cannot delete the refused enrolment token handoff file");
    }
    Ok(Handoff::Refused(problem))
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Reads at most `limit` bytes. `Ok(None)` if the file does not exist,
/// [`io::ErrorKind::InvalidData`] if it is longer.
fn read_limited(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    use io::Read as _;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        bytes.iter_mut().for_each(|b| *b = 0);
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(Some(bytes))
}

/// Writes `bytes` to `path` through a temporary file in the same folder,
/// which inherits the folder's SYSTEM-only ACL, then renames it over.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use io::Write as _;
    let tmp = path.with_extension("tmp");
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// `palisade-agent --stash-enroll-token=<token>`, run by the installer as
/// SYSTEM: stores the token for enrolment in the agent's data folder.
/// Prints nothing that contains the token.
#[cfg(windows)]
pub fn run_stash(token: &EnrollToken) -> std::process::ExitCode {
    let dir = match crate::config::default_path() {
        Ok(Some(path)) => path.parent().map(Path::to_path_buf),
        _ => None,
    };
    let Some(dir) = dir else {
        eprintln!("palisade-agent: cannot find the data folder (ProgramData)");
        return std::process::ExitCode::FAILURE;
    };
    // The installer cannot check a pin itself. With a wrong one the agent would
    // never enrol, so the installation fails here instead.
    let pin = palisade_core::platform::Registry::value(
        &crate::platform::windows::WindowsRegistry,
        Hive::LocalMachine,
        SETTINGS_KEY,
        "CaPin",
    );
    if let Ok(Some(RegistryValue::String(pin))) = pin
        && !pin.is_empty()
        && let Err(e) = crate::comms::enrol::parse_pin(&pin)
    {
        eprintln!("palisade-agent: CA_PIN is wrong: {e}");
        return std::process::ExitCode::FAILURE;
    }
    let protector = crate::policy_cache::protect::Dpapi;
    match stash_token(
        &crate::platform::windows::WindowsFileSystem,
        &protector,
        &dir,
        token,
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("palisade-agent: cannot store the enrolment token: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// `palisade-agent --stash-proxy-auth=<user>:<pass>`, run by the installer as
/// SYSTEM: protects the proxy credentials with machine-scope DPAPI and stores
/// them in the agent's data folder. Prints nothing that contains credentials.
#[cfg(windows)]
pub fn run_stash_proxy(creds: &ProxyCredentials) -> std::process::ExitCode {
    let dir = match crate::config::default_path() {
        Ok(Some(path)) => path.parent().map(Path::to_path_buf),
        _ => None,
    };
    let Some(dir) = dir else {
        eprintln!("palisade-agent: cannot find the data folder (ProgramData)");
        return std::process::ExitCode::FAILURE;
    };
    let protector = crate::policy_cache::protect::Dpapi;
    match stash_proxy_credentials(
        &crate::platform::windows::WindowsFileSystem,
        &protector,
        &dir,
        creds,
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("palisade-agent: cannot store the proxy credentials: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// `palisade-agent --purge-data`, run by the installer as SYSTEM during an
/// authorised uninstall when `KEEPDATA=1` is not set (#57): removes the
/// contents of `%ProgramData%\Palisade` without traversing symlinks.
#[cfg(windows)]
pub fn run_purge_data() -> std::process::ExitCode {
    let dir = match crate::config::default_path() {
        Ok(Some(path)) => path.parent().map(Path::to_path_buf),
        _ => None,
    };
    let Some(dir) = dir else {
        eprintln!("palisade-agent: cannot find the data folder (ProgramData)");
        return std::process::ExitCode::FAILURE;
    };
    let state_path = dir.join("channel-state.json");
    match crate::eventlog::channel_mgmt::ChannelManager::restore_saved(
        &state_path,
        &crate::eventlog::channel_mgmt::WindowsChannelConfigBackend,
    ) {
        Ok(report) if report.failed.is_empty() => {}
        Ok(report) => {
            eprintln!(
                "palisade-agent: incomplete pre-install event-log channel restoration ({} failed); preserving {} for retry",
                report.failed.len(),
                state_path.display()
            );
            return std::process::ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!(
                "palisade-agent: could not restore pre-install event-log channel state ({e}); preserving {} for retry",
                state_path.display()
            );
            return std::process::ExitCode::FAILURE;
        }
    }
    match purge_data_dir(&dir) {
        Ok(report) => {
            println!(
                "palisade-agent: purged {} files and {} folders from {}",
                report.files_removed,
                report.dirs_removed,
                dir.display()
            );
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: cannot purge the data folder: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// At start-up: takes over a handoff file (see the module docs) and logs
/// what happened, never the token. A failure is logged and does not stop
/// the agent; the file is tried again at the next start.
#[cfg(windows)]
pub fn on_start() {
    let Ok(Some(path)) = crate::config::default_path() else {
        return;
    };
    let Some(dir) = path.parent() else {
        return;
    };
    match take_handoff(
        &crate::platform::windows::WindowsFileSystem,
        &crate::policy_cache::protect::Dpapi,
        dir,
    ) {
        Ok(Handoff::Absent) => {}
        Ok(Handoff::Stored) => tracing::info!("enrolment token taken over from the handoff file"),
        Ok(Handoff::Refused(problem)) => tracing::warn!(%problem, "enrolment token refused"),
        Err(e) => tracing::error!(error = %e, "cannot store the enrolment token; will retry"),
    }
}

#[cfg(test)]
mod tests;
