//! Signature-verified bootstrap `agent.toml` import (`CONFIGFILE`, #57).
//!
//! A per-group or air-gapped installer bundle ships a signed bootstrap file
//! produced by the management server. Before the installer writes anything to
//! `%ProgramData%\Palisade`, [`import_signed_config`] verifies:
//!
//! 1. The target data directory is writable only by SYSTEM, Administrators and
//!    `TrustedInstaller` (fail closed, ADR 0018).
//! 2. The file carries a valid [`SignedBootstrapConfig`] envelope whose
//!    embedded `SignedTrustSet` verifies under its `root_key` (and matches any
//!    expected CA pin).
//! 3. The signature over [`Domain::BootstrapConfig`] + the exact payload bytes
//!    verifies against a valid `policy-signing` key in that `TrustSet` at the
//!    current trusted time.
//! 4. The payload parses strictly as a [`BootstrapConfigPayload`] and passes
//!    [`AgentConfig::validate`].
//!
//! Secrets carried in `[bootstrap]` (`enroll_token`, `proxy_user`/`proxy_pass`)
//! are never written to `%ProgramData%\Palisade\agent.toml` or logged; they
//! are protected with machine-scope DPAPI and stored in `enroll.token.dpapi`
//! and `proxy.auth.dpapi`. When `[bootstrap]` includes `tenant` and `group`
//! (for air-gapped immediate enforcement), the verified trust anchor is sealed
//! into `data/offline_trust.bin`, and any referenced or embedded signed policy
//! bundle is immediately verified and activated into the local policy cache
//! before the service starts.

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    fmt, io,
    path::{Path, PathBuf},
};

use palisade_core::platform::FileSystem;
use palisade_proto::{
    comms::Base64,
    events::{Sha256Hex, TenantId, Timestamp, Uuid7},
    pki::{
        Domain, Kid, PublicKey, Signature, SignatureAlgorithm, Signer, SkewTolerance, TrustAnchor,
        TrustSet, spki_sha256,
    },
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    EnrollToken, InitialMode, ProxyCredentials, is_https,
    offline::{OfflineTrust, OfflineTrustStore},
    protected, stash_proxy_credentials, stash_token, write_new,
};
use crate::{
    config::{AgentConfig, ConfigLayer, MAX_CONFIG_BYTES},
    policy_cache::{Activated, protect::Protector},
};

/// Current signed bootstrap envelope format version.
pub const FORMAT_VERSION: u8 = 1;
/// Maximum size of a signed bootstrap config file (allows an embedded trust
/// set and optional inline policy bundle).
pub const MAX_SIGNED_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum root SPKI DER bytes.
const MAX_ROOT_KEY_BYTES: usize = 512;
/// Maximum signed trust set envelope bytes.
const MAX_TRUST_SET_BYTES: usize = 256 * 1024;
/// Maximum raw signature bytes.
const MAX_SIGNATURE_BYTES: usize = 128;
/// Maximum inline policy bundle bytes inside a single-file air-gapped config.
const MAX_INLINE_POLICY_BYTES: usize = 1024 * 1024;

/// A signed bootstrap `agent.toml` envelope (`CONFIGFILE`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBootstrapConfig {
    /// Envelope version; must be [`FORMAT_VERSION`].
    pub format_version: u8,
    /// Exact UTF-8 bytes of the signed bootstrap TOML payload.
    pub payload: String,
    /// Root CA `SubjectPublicKeyInfo` DER, standard base64.
    pub root_key: Base64<MAX_ROOT_KEY_BYTES>,
    /// Signed trust-set envelope verified under `root_key`, standard base64.
    pub trust_set: Base64<MAX_TRUST_SET_BYTES>,
    /// Signing key ID (32 lowercase hex digits), listed in the trust set's
    /// `policy_keys`.
    pub kid: String,
    /// Signature algorithm (`"ed25519"` or `"ecdsa-p384-sha384"`).
    pub alg: String,
    /// Signature over [`Domain::BootstrapConfig`] prefix followed by
    /// `payload.as_bytes()`, standard base64.
    pub signature: Base64<MAX_SIGNATURE_BYTES>,
}

/// Non-config bootstrap fields embedded in the signed `CONFIGFILE` payload.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSection {
    /// Management server HTTPS base URL.
    pub server_url: Option<String>,
    /// Policy group key to join on enrolment.
    pub group_key: Option<String>,
    /// Pinned root CA fingerprint (`sha256/<64 hex>`). When present, must
    /// match `root_key`.
    pub ca_pin: Option<String>,
    /// Tenant UUIDv7 for offline immediate-enforcement target binding.
    pub tenant: Option<TenantId>,
    /// Group UUIDv7 for offline immediate-enforcement target binding.
    pub group: Option<Uuid7>,
    /// Scoped enrolment token (stashed DPAPI-protected, never persisted in
    /// plaintext `agent.toml`).
    pub enroll_token: Option<String>,
    /// Proxy setting (`none`, `system`, `pac:<url>`, or `http://host:port`).
    pub proxy: Option<String>,
    /// Proxy username (stashed DPAPI-protected alongside `proxy_pass`).
    pub proxy_user: Option<String>,
    /// Proxy password (stashed DPAPI-protected, never persisted in plaintext).
    pub proxy_pass: Option<String>,
    /// Ordered list of `https://` relay URLs.
    #[serde(default)]
    pub relays: Vec<String>,
    /// Device tags (`key=value` map).
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    /// Initial mode (`audit` or `inherit`).
    pub initial_mode: Option<InitialMode>,
    /// Optional path to a signed policy bundle file to activate at install
    /// time (resolved relative to the `CONFIGFILE` directory when relative).
    pub policy_bundle: Option<String>,
    /// Optional inline signed policy bundle (base64) for single-file
    /// air-gapped immediate-enforcement bundles.
    pub policy_bundle_b64: Option<Base64<MAX_INLINE_POLICY_BYTES>>,
}

impl fmt::Debug for BootstrapSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapSection")
            .field("server_url", &self.server_url)
            .field("group_key", &self.group_key)
            .field("ca_pin", &self.ca_pin)
            .field("tenant", &self.tenant)
            .field("group", &self.group)
            .field(
                "enroll_token",
                &self.enroll_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("proxy", &self.proxy)
            .field(
                "proxy_user",
                &self.proxy_user.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "proxy_pass",
                &self.proxy_pass.as_ref().map(|_| "[REDACTED]"),
            )
            .field("relays", &self.relays)
            .field("tags", &self.tags)
            .field("initial_mode", &self.initial_mode)
            .field("policy_bundle", &self.policy_bundle)
            .field(
                "policy_bundle_b64",
                &self
                    .policy_bundle_b64
                    .as_ref()
                    .map(|b| format!("<{} bytes>", b.as_bytes().len())),
            )
            .finish()
    }
}

/// The parsed, verified payload of a signed `CONFIGFILE`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfigPayload {
    /// Air-gapped / offline installation (`offline = true`).
    pub offline: Option<bool>,
    /// Telemetry verbosity (`full`, `standard`, `minimal`).
    pub telemetry_level: Option<crate::config::TelemetryLevel>,
    /// First-start eventlog backfill.
    pub eventlog: Option<crate::config::EventLogLayer>,
    /// `[policy]` settings.
    pub policy: Option<crate::config::PolicyLayer>,
    /// `[tamper]` settings.
    pub tamper: Option<crate::config::TamperLayer>,
    /// `fail_mode`.
    pub fail_mode: Option<crate::config::FailMode>,
    /// `safe_mode_behaviour`.
    pub safe_mode_behaviour: Option<crate::config::SafeModeBehaviour>,
    /// `[runtime]` settings.
    pub runtime: Option<crate::config::RuntimeLayer>,
    /// `[log]` settings.
    pub log: Option<crate::config::LogLayer>,
    /// `[bootstrap]` install-time identity, proxy, and offline bundle fields.
    pub bootstrap: Option<BootstrapSection>,
}

impl BootstrapConfigPayload {
    /// Extracts the secret-free [`ConfigLayer`] persisted to `agent.toml`.
    #[must_use]
    pub fn config_layer(&self) -> ConfigLayer {
        ConfigLayer {
            offline: self.offline,
            telemetry_level: self.telemetry_level,
            eventlog: self.eventlog.clone(),
            policy: self.policy.clone(),
            tamper: self.tamper.clone(),
            fail_mode: self.fail_mode,
            safe_mode_behaviour: self.safe_mode_behaviour,
            runtime: self.runtime.clone(),
            log: self.log.clone(),
            ..ConfigLayer::default()
        }
    }

    /// Builds and validates the resulting [`AgentConfig`].
    ///
    /// # Errors
    ///
    /// [`BootstrapConfigError::InvalidConfig`] if any field is out of range or
    /// invalid.
    pub fn agent_config(&self) -> Result<AgentConfig, BootstrapConfigError> {
        let mut config = AgentConfig::default();
        self.config_layer().apply(&mut config, |_| {});
        config
            .validate()
            .map_err(|e| BootstrapConfigError::InvalidConfig(e.to_string()))?;
        Ok(config)
    }
}

/// A verified bootstrap configuration ready to be applied.
#[derive(Debug)]
pub struct VerifiedBootstrapConfig {
    /// Validated payload.
    pub payload: BootstrapConfigPayload,
    /// Validated effective [`AgentConfig`].
    pub config: AgentConfig,
    /// Verified root CA SPKI DER bytes.
    pub root_key: Vec<u8>,
    /// Verified `SignedTrustSet` envelope bytes.
    pub trust_set_bytes: Vec<u8>,
    /// Verified [`TrustSet`].
    pub trust_set: TrustSet,
    /// Validated enrolment token, if provided.
    pub enroll_token: Option<EnrollToken>,
    /// Validated proxy credentials, if provided.
    pub proxy_credentials: Option<ProxyCredentials>,
}

/// Why a signed bootstrap configuration was refused. Never contains secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapConfigError {
    /// File could not be read or exceeded size bounds.
    Io(String),
    /// The file is not a signed bootstrap envelope (for example, a plain
    /// unsigned `agent.toml` or malformed TOML).
    MalformedEnvelope(String),
    /// Envelope version is unsupported.
    UnsupportedVersion(u8),
    /// Root CA pin did not match the embedded root key.
    PinMismatch,
    /// The embedded trust set did not verify under the root key.
    UntrustedTrustSet(String),
    /// The signature over the payload did not verify.
    BadSignature(String),
    /// The signed payload failed strict parsing or validation.
    InvalidConfig(String),
    /// The destination data folder is not protected (SYSTEM/Administrators
    /// only).
    UnprotectedDestination,
    /// An embedded or referenced offline policy bundle failed verification or
    /// activation.
    PolicyActivation(String),
}

impl fmt::Display for BootstrapConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read bootstrap config: {e}"),
            Self::MalformedEnvelope(e) => {
                write!(f, "bootstrap config must be a signed envelope: {e}")
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported signed bootstrap config version {v}")
            }
            Self::PinMismatch => f.write_str("bootstrap config root key does not match CA pin"),
            Self::UntrustedTrustSet(e) => {
                write!(f, "bootstrap config trust set failed verification: {e}")
            }
            Self::BadSignature(e) => write!(f, "bootstrap config signature failed: {e}"),
            Self::InvalidConfig(e) => write!(f, "bootstrap config payload is invalid: {e}"),
            Self::UnprotectedDestination => f.write_str(
                "the data folder can be written by someone other than SYSTEM and administrators",
            ),
            Self::PolicyActivation(e) => {
                write!(f, "bundled offline policy activation failed: {e}")
            }
        }
    }
}

impl std::error::Error for BootstrapConfigError {}

impl SignedBootstrapConfig {
    /// Signs `payload_toml` in [`Domain::BootstrapConfig`] with `kid` in
    /// `signer`, embedding `root_key` (SPKI DER) and `trust_set` (a
    /// `SignedTrustSet` envelope).
    ///
    /// # Errors
    ///
    /// Encoding or signing errors.
    pub fn sign<S: Signer + ?Sized>(
        payload_toml: String,
        root_key: Vec<u8>,
        trust_set: Vec<u8>,
        kid: Kid,
        signer: &S,
    ) -> Result<Self, String> {
        let sig = signer
            .sign(&kid, Domain::BootstrapConfig, payload_toml.as_bytes())
            .map_err(|e| format!("cannot sign bootstrap config: {e}"))?;
        Ok(Self {
            format_version: FORMAT_VERSION,
            payload: payload_toml,
            root_key: Base64::new(root_key).map_err(|e| format!("root key: {e}"))?,
            trust_set: Base64::new(trust_set).map_err(|e| format!("trust set: {e}"))?,
            kid: kid.to_string(),
            alg: sig.algorithm().to_string(),
            signature: Base64::new(sig.bytes().to_vec()).map_err(|e| format!("signature: {e}"))?,
        })
    }

    /// Serialises this signed envelope to TOML.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn to_toml(&self) -> Result<String, String> {
        use std::fmt::Write as _;
        let mut out = String::new();
        let root_b64 = super::encode_base64(self.root_key.as_bytes());
        let trust_b64 = super::encode_base64(self.trust_set.as_bytes());
        let sig_b64 = super::encode_base64(self.signature.as_bytes());
        let payload_escaped = serde_json::to_string(&self.payload).map_err(|e| e.to_string())?;
        let kid_escaped = serde_json::to_string(&self.kid).map_err(|e| e.to_string())?;
        let alg_escaped = serde_json::to_string(&self.alg).map_err(|e| e.to_string())?;
        let _ = writeln!(out, "format_version = {}", self.format_version);
        let _ = writeln!(out, "payload = {payload_escaped}");
        let _ = writeln!(out, "root_key = \"{root_b64}\"");
        let _ = writeln!(out, "trust_set = \"{trust_b64}\"");
        let _ = writeln!(out, "kid = {kid_escaped}");
        let _ = writeln!(out, "alg = {alg_escaped}");
        let _ = writeln!(out, "signature = \"{sig_b64}\"");
        Ok(out)
    }

    /// Parses and cryptographically verifies a signed bootstrap config file at
    /// `now`. If `expected_ca_pin` is supplied, the embedded `root_key` must
    /// hash to it.
    ///
    /// # Errors
    ///
    /// [`BootstrapConfigError`] on any missing signature, tampered bytes,
    /// untrusted key, pin mismatch, or invalid payload.
    pub fn verify_toml(
        raw_toml: &str,
        expected_ca_pin: Option<&Sha256Hex>,
        now: Timestamp,
    ) -> Result<VerifiedBootstrapConfig, BootstrapConfigError> {
        let envelope: Self = toml::from_str(raw_toml)
            .map_err(|e| BootstrapConfigError::MalformedEnvelope(e.message().to_owned()))?;
        envelope.verify(expected_ca_pin, now)
    }

    /// Verifies this parsed envelope at `now`.
    ///
    /// # Errors
    ///
    /// [`BootstrapConfigError`].
    pub fn verify(
        self,
        expected_ca_pin: Option<&Sha256Hex>,
        now: Timestamp,
    ) -> Result<VerifiedBootstrapConfig, BootstrapConfigError> {
        if self.format_version != FORMAT_VERSION {
            return Err(BootstrapConfigError::UnsupportedVersion(
                self.format_version,
            ));
        }
        if u64::try_from(self.payload.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
            return Err(BootstrapConfigError::InvalidConfig(format!(
                "payload exceeds {MAX_CONFIG_BYTES} bytes"
            )));
        }
        let root_key = self.root_key.into_bytes();
        let root_pin = spki_sha256(&root_key);
        if let Some(expected) = expected_ca_pin
            && root_pin != *expected
        {
            return Err(BootstrapConfigError::PinMismatch);
        }
        let root = PublicKey::from_spki_der(&root_key)
            .map_err(|e| BootstrapConfigError::UntrustedTrustSet(e.to_string()))?;
        let mut anchor = TrustAnchor::new(root, SkewTolerance::DEFAULT)
            .map_err(|e| BootstrapConfigError::UntrustedTrustSet(e.to_string()))?;
        let trust_set_bytes = self.trust_set.into_bytes();
        let trust_set = anchor
            .accept(&trust_set_bytes, now)
            .map_err(|e| BootstrapConfigError::UntrustedTrustSet(e.to_string()))?
            .clone();
        let kid: Kid = self
            .kid
            .parse()
            .map_err(|e| BootstrapConfigError::BadSignature(format!("invalid kid: {e}")))?;
        let alg: SignatureAlgorithm = self
            .alg
            .parse()
            .map_err(|e| BootstrapConfigError::BadSignature(format!("invalid algorithm: {e}")))?;
        let sig = Signature::new(kid, alg, self.signature.into_bytes())
            .map_err(|e| BootstrapConfigError::BadSignature(format!("signature length: {e}")))?;
        trust_set
            .verify(
                Domain::BootstrapConfig,
                self.payload.as_bytes(),
                &sig,
                now,
                SkewTolerance::DEFAULT,
            )
            .map_err(|e| BootstrapConfigError::BadSignature(e.to_string()))?;

        // Signature verified: now strictly parse and validate the payload.
        let payload: BootstrapConfigPayload = toml::from_str(&self.payload)
            .map_err(|e| BootstrapConfigError::InvalidConfig(e.message().to_owned()))?;
        let config = payload.agent_config()?;

        let mut enroll_token = None;
        let mut proxy_credentials = None;
        if let Some(boot) = &payload.bootstrap {
            if let Some(url) = &boot.server_url
                && !is_https(url)
            {
                return Err(BootstrapConfigError::InvalidConfig(
                    "bootstrap.server_url must be an https:// URL".to_owned(),
                ));
            }
            if let Some(pin_str) = &boot.ca_pin {
                let parsed = crate::comms::enrol::parse_pin(pin_str)
                    .map_err(BootstrapConfigError::InvalidConfig)?;
                if parsed != root_pin {
                    return Err(BootstrapConfigError::PinMismatch);
                }
            }
            for relay in &boot.relays {
                if !is_https(relay) {
                    return Err(BootstrapConfigError::InvalidConfig(
                        "bootstrap.relays entries must be https:// URLs".to_owned(),
                    ));
                }
            }
            if let Some(tok) = &boot.enroll_token {
                let parsed = EnrollToken::parse(tok).map_err(|_| {
                    BootstrapConfigError::InvalidConfig(
                        "bootstrap.enroll_token is malformed".to_owned(),
                    )
                })?;
                enroll_token = Some(parsed);
            }
            match (&boot.proxy_user, &boot.proxy_pass) {
                (Some(user), Some(pass)) => {
                    let creds = ProxyCredentials::from_parts(user, pass).map_err(|_| {
                        BootstrapConfigError::InvalidConfig(
                            "bootstrap proxy credentials are invalid".to_owned(),
                        )
                    })?;
                    proxy_credentials = Some(creds);
                }
                (Some(_), None) | (None, Some(_)) => {
                    return Err(BootstrapConfigError::InvalidConfig(
                        "bootstrap.proxy_user and bootstrap.proxy_pass must be set together"
                            .to_owned(),
                    ));
                }
                (None, None) => {}
            }
        }

        Ok(VerifiedBootstrapConfig {
            payload,
            config,
            root_key,
            trust_set_bytes,
            trust_set,
            enroll_token,
            proxy_credentials,
        })
    }
}

/// Summary of what [`import_signed_config`] applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// Path where the secret-free `agent.toml` was written.
    pub config_written: PathBuf,
    /// Whether an enrolment token was stashed DPAPI-protected.
    pub enroll_token_stashed: bool,
    /// Whether proxy credentials were stashed DPAPI-protected.
    pub proxy_credentials_stashed: bool,
    /// Whether an offline trust anchor was persisted for air-gapped policy
    /// verification.
    pub offline_trust_stored: bool,
    /// Outcome of bundled policy activation, if a policy bundle was supplied.
    pub policy_activated: Option<Activated>,
}

/// Verifies and imports a signed `CONFIGFILE` into `install_root`
/// (`%ProgramData%\Palisade`) and `data_dir` (`%ProgramData%\Palisade\data`).
///
/// `make_protector` supplies machine-scope data protectors (DPAPI on Windows,
/// or a mock protector in tests).
///
/// # Errors
///
/// [`BootstrapConfigError`] on any ACL failure, signature failure, validation
/// error, or bundled policy activation failure. Nothing is written until the
/// envelope signature and payload validate.
pub fn import_signed_config<F: FileSystem>(
    fs: &F,
    make_protector: &dyn Fn() -> io::Result<Box<dyn Protector>>,
    install_root: &Path,
    data_dir: &Path,
    config_path: &Path,
    expected_ca_pin: Option<&Sha256Hex>,
    now: Timestamp,
) -> Result<ImportReport, BootstrapConfigError> {
    if !protected(fs, None, install_root) {
        return Err(BootstrapConfigError::UnprotectedDestination);
    }
    let raw_bytes = super::read_limited(config_path, MAX_SIGNED_CONFIG_BYTES)
        .map_err(|e| BootstrapConfigError::Io(e.to_string()))?
        .ok_or_else(|| BootstrapConfigError::Io("file not found".to_owned()))?;
    let raw_bytes = Zeroizing::new(raw_bytes);
    let raw_text = std::str::from_utf8(&raw_bytes)
        .map_err(|_| BootstrapConfigError::MalformedEnvelope("not valid UTF-8".to_owned()))?;
    let verified = SignedBootstrapConfig::verify_toml(raw_text, expected_ca_pin, now)?;

    // Persist secret-free `agent.toml`.
    let clean_layer = verified.payload.config_layer();
    let clean_toml = render_clean_config_toml(&clean_layer);
    let agent_toml = install_root.join("agent.toml");
    write_new(&agent_toml, clean_toml.as_bytes())
        .map_err(|e| BootstrapConfigError::Io(format!("cannot write agent.toml: {e}")))?;

    let mut enroll_token_stashed = false;
    if let Some(token) = &verified.enroll_token {
        let protector = make_protector().map_err(|e| BootstrapConfigError::Io(e.to_string()))?;
        stash_token(fs, protector.as_ref(), install_root, token)
            .map_err(|e| BootstrapConfigError::Io(format!("cannot stash enrolment token: {e}")))?;
        enroll_token_stashed = true;
    }

    let mut proxy_credentials_stashed = false;
    if let Some(creds) = &verified.proxy_credentials {
        let protector = make_protector().map_err(|e| BootstrapConfigError::Io(e.to_string()))?;
        stash_proxy_credentials(fs, protector.as_ref(), install_root, creds).map_err(|e| {
            BootstrapConfigError::Io(format!("cannot stash proxy credentials: {e}"))
        })?;
        proxy_credentials_stashed = true;
    }

    let mut offline_trust_stored = false;
    let mut policy_activated = None;
    if let Some(boot) = &verified.payload.bootstrap {
        if let (Some(tenant), Some(group)) = (boot.tenant, boot.group) {
            let trust = OfflineTrust {
                tenant,
                group,
                root_key: verified.root_key.clone(),
                trust_set: verified.trust_set_bytes.clone(),
            };
            let protector =
                make_protector().map_err(|e| BootstrapConfigError::Io(e.to_string()))?;
            let store = OfflineTrustStore::new(data_dir, protector);
            store.save(&trust, now).map_err(|e| {
                BootstrapConfigError::Io(format!("cannot save offline trust anchor: {e}"))
            })?;
            offline_trust_stored = true;
        }

        let inline_bundle = boot.policy_bundle_b64.as_ref().map(|b| b.as_bytes());
        let file_bundle = boot.policy_bundle.as_deref().map(|rel| {
            let p = Path::new(rel);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                config_path
                    .parent()
                    .map_or_else(|| p.to_path_buf(), |parent| parent.join(p))
            }
        });

        if inline_bundle.is_some() || file_bundle.is_some() {
            if !offline_trust_stored {
                return Err(BootstrapConfigError::PolicyActivation(
                    "bootstrap.tenant and bootstrap.group are required to activate a bundled offline policy"
                        .to_owned(),
                ));
            }
            let cache = crate::admin::open_configured_policy_cache_with_protector(
                Some(data_dir),
                now,
                &verified.config,
                make_protector,
            )
            .map_err(BootstrapConfigError::PolicyActivation)?;
            let activated = if let Some(bytes) = inline_bundle {
                cache
                    .activate(bytes, now)
                    .map_err(|e| BootstrapConfigError::PolicyActivation(e.to_string()))?
            } else if let Some(path) = file_bundle {
                crate::admin::policy_import(&path, &cache, now)
                    .map_err(BootstrapConfigError::PolicyActivation)?
            } else {
                return Err(BootstrapConfigError::PolicyActivation(
                    "missing policy bundle".to_owned(),
                ));
            };
            policy_activated = Some(activated);
        }
    }

    Ok(ImportReport {
        config_written: agent_toml,
        enroll_token_stashed,
        proxy_credentials_stashed,
        offline_trust_stored,
        policy_activated,
    })
}

/// Renders a secret-free [`ConfigLayer`] as canonical TOML accepted by
/// [`AgentConfig::from_toml`].
fn render_clean_config_toml(layer: &ConfigLayer) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(offline) = layer.offline {
        let _ = writeln!(out, "offline = {offline}");
    }
    if let Some(level) = layer.telemetry_level {
        let name = match level {
            crate::config::TelemetryLevel::Full => "full",
            crate::config::TelemetryLevel::Standard => "standard",
            crate::config::TelemetryLevel::Minimal => "minimal",
        };
        let _ = writeln!(out, "telemetry_level = \"{name}\"");
    }
    if let Some(fm) = layer.fail_mode {
        let name = match fm {
            crate::config::FailMode::FailOpen => "fail_open",
            crate::config::FailMode::FailClosed => "fail_closed",
        };
        let _ = writeln!(out, "fail_mode = \"{name}\"");
    }
    if let Some(sm) = layer.safe_mode_behaviour {
        let name = match sm {
            crate::config::SafeModeBehaviour::EnforceCached => "enforce_cached",
            crate::config::SafeModeBehaviour::AuditOnly => "audit_only",
            crate::config::SafeModeBehaviour::Disabled => "disabled",
        };
        let _ = writeln!(out, "safe_mode_behaviour = \"{name}\"");
    }
    if let Some(el) = &layer.eventlog
        && let Some(days) = el.backfill_days
    {
        let _ = writeln!(out, "\n[eventlog]\nbackfill_days = {days}");
    }
    if let Some(policy) = &layer.policy
        && (policy.native.is_some()
            || policy.native_soak_secs.is_some()
            || policy.enforcement_strategy.is_some()
            || policy.signature_mode.is_some()
            || policy.reverify_interval_secs.is_some()
            || policy.stale_after_secs.is_some())
    {
        out.push_str("\n[policy]\n");
        if let Some(native) = policy.native {
            let name = match native {
                crate::config::NativeEnforcement::Auto => "auto",
                crate::config::NativeEnforcement::Off => "off",
            };
            let _ = writeln!(out, "native = \"{name}\"");
        }
        if let Some(secs) = policy.native_soak_secs {
            let _ = writeln!(out, "native_soak_secs = {secs}");
        }
        if let Some(strategy) = policy.enforcement_strategy {
            let name = match strategy {
                crate::policy_cache::Enforcement::Palisade => "palisade",
                crate::policy_cache::Enforcement::NativeOnly => "native_only",
            };
            let _ = writeln!(out, "enforcement_strategy = \"{name}\"");
        }
        if let Some(mode) = policy.signature_mode {
            let name = match mode {
                palisade_proto::policy_bundle::SignatureMode::Enforce => "enforce",
                palisade_proto::policy_bundle::SignatureMode::Warn => "warn",
                palisade_proto::policy_bundle::SignatureMode::Audit => "audit",
            };
            let _ = writeln!(out, "signature_mode = \"{name}\"");
        }
        if let Some(secs) = policy.reverify_interval_secs {
            let _ = writeln!(out, "reverify_interval_secs = {secs}");
        }
        if let Some(secs) = policy.stale_after_secs {
            let _ = writeln!(out, "stale_after_secs = {secs}");
        }
    }
    if let Some(tamper) = &layer.tamper
        && let Some(level) = tamper.config_read_level
    {
        let _ = writeln!(out, "\n[tamper]\nconfig_read_level = {level}");
    }
    if let Some(rt) = &layer.runtime
        && (rt.worker_threads.is_some() || rt.max_blocking_threads.is_some())
    {
        out.push_str("\n[runtime]\n");
        if let Some(w) = rt.worker_threads {
            let _ = writeln!(out, "worker_threads = {w}");
        }
        if let Some(b) = rt.max_blocking_threads {
            let _ = writeln!(out, "max_blocking_threads = {b}");
        }
    }
    if let Some(log) = &layer.log
        && (log.level.is_some() || log.files.is_some() || log.file_size_mib.is_some())
    {
        out.push_str("\n[log]\n");
        if let Some(level) = log.level {
            let name = match level {
                crate::config::LogLevel::Error => "error",
                crate::config::LogLevel::Warn => "warn",
                crate::config::LogLevel::Info => "info",
                crate::config::LogLevel::Debug => "debug",
                crate::config::LogLevel::Trace => "trace",
            };
            let _ = writeln!(out, "level = \"{name}\"");
        }
        if let Some(files) = log.files {
            let _ = writeln!(out, "files = {files}");
        }
        if let Some(mib) = log.file_size_mib {
            let _ = writeln!(out, "file_size_mib = {mib}");
        }
    }
    out
}

/// `palisade-agent --import-config=<path>`, run by the installer as SYSTEM:
/// verifies a signed bootstrap `agent.toml` and imports it into
/// `%ProgramData%\Palisade` before the service starts.
#[cfg(windows)]
pub fn run_import_config(config_path: &Path) -> std::process::ExitCode {
    use palisade_core::platform::Clock as _;
    let install_root = match crate::config::default_path() {
        Ok(Some(path)) => path.parent().map(Path::to_path_buf),
        _ => None,
    };
    let Some(install_root) = install_root else {
        eprintln!("palisade-agent: cannot find the data folder (ProgramData)");
        return std::process::ExitCode::FAILURE;
    };
    let data_dir = match crate::comms::data_dir(|k| std::env::var(k).ok()) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("palisade-agent: cannot locate the agent data directory: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let expected_pin = match std::env::var("PALISADE_CA_PIN") {
        Ok(pin) if !pin.trim().is_empty() => match crate::comms::enrol::parse_pin(pin.trim()) {
            Ok(parsed) => Some(parsed),
            Err(e) => {
                eprintln!("palisade-agent: invalid PALISADE_CA_PIN: {e}");
                return std::process::ExitCode::FAILURE;
            }
        },
        _ => None,
    };
    let now_micros = crate::platform::SystemClock.now_utc().0;
    let now = Timestamp::from_unix_micros(now_micros).unwrap_or(Timestamp::MIN);
    let make_protector =
        || -> io::Result<Box<dyn Protector>> { Ok(crate::policy_cache::protect::platform()) };
    match import_signed_config(
        &crate::platform::windows::WindowsFileSystem,
        &make_protector,
        &install_root,
        &data_dir,
        config_path,
        expected_pin.as_ref(),
        now,
    ) {
        Ok(report) => {
            println!(
                "palisade-agent: imported signed bootstrap config to {}",
                report.config_written.display()
            );
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Reads an optional file up to [`MAX_SIGNED_CONFIG_BYTES`] (re-exported for
/// tests).
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn read_signed_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    super::read_limited(path, MAX_SIGNED_CONFIG_BYTES)
}
