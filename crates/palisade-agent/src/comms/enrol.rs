//! Enrolment (#223): from a registration code and a CA pin to a stored
//! device identity.
//!
//! 1. Provision a device key via [`DeviceKeyProvider`] (Windows TPM 2.0 CNG
//!    KSP non-exportable key when available, or software `LeafKey`).
//! 2. Connect to the server with TLS, authenticating it by the installed CA
//!    pin (or `pinned+os` when configured) and the configured crypto profile
//!    (`default` | `asd-strict`).
//! 3. Fetch a single-use server escrow key (`GET /v1/enrol/escrow-key`),
//!    generate the device's 256-bit offline daily-code secret (#222 Mechanism
//!    C) locally, and encrypt it to the server's escrow key bound to the
//!    device's public key.
//! 4. Post the signed enrolment request (`POST /v1/enrol`) and check the
//!    reply before trusting any of it: the certificate must certify this
//!    device's key, the root key must hash to the installed pin, and the
//!    trust set must verify under that root.
//! 5. Seal and store the identity.
//!
//! A refusal the agent cannot fix by waiting (a rejected code, a source
//! outside the restrictions, a hardware key required) is
//! [`EnrolError::Refused`]: the agent stops and waits for an administrator.
//! A rate limit or a network failure is [`EnrolError::Retry`].

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use palisade_fileid::authenticode::CertSummary;
use palisade_proto::comms::{
    self, Base64, DeviceFacts, EnrolPayload, EnrolRequest, EnrolResponse, ErrorCode,
    EscrowKeyResponse, EscrowedSecret, ReenrolPayload, ReenrolRequest, RenewResponse,
};
use palisade_proto::events::{HostId, Sha256Hex, Text, Timestamp};
use palisade_proto::pki::daily_code::DeviceSecret;
use palisade_proto::pki::escrow::{EscrowOffer, KEY_ID_LEN, seal_device_secret};
use palisade_proto::pki::leaf_key::Pkcs8;
use palisade_proto::pki::{PublicKey, SkewTolerance, TrustAnchor, spki_sha256};
use zeroize::Zeroizing;

use super::identity::Identity;
use super::key_provider::{
    DeviceKey, DeviceKeyProvider, PersistedKeyMaterial, SoftwareKeyProvider, allocate_tpm_key_name,
};
use super::tls::{self, CryptoProfile, TlsOptions, TrustMode};
use super::transport::{Client, Endpoint, Proxy, TransportError};

/// What enrolment needs.
#[derive(Clone)]
pub struct EnrolConfig {
    /// The server's enrolment URL (`PALISADE_SERVER`).
    pub server: Endpoint,
    /// The registration code (`PALISADE_REGCODE`). A secret until used.
    pub code: String,
    /// The installed CA pin (`PALISADE_CA_PIN=sha256/<hex>`).
    pub ca_pin: Sha256Hex,
    /// Destinations excluded from explicit and machine proxy resolution.
    pub no_proxy: Vec<String>,
    /// An explicit proxy, if any.
    pub proxy: Option<Proxy>,
    /// TLS cipher suite & key exchange profile (`default` | `asd-strict`).
    pub crypto_profile: CryptoProfile,
    /// Server certificate trust mode (`pinned` | `pinned+os`).
    pub trust_mode: TrustMode,
    /// Refuse to fall back to software keys when hardware TPM 2.0 protection
    /// is unavailable.
    pub require_hardware_key: bool,
}

impl fmt::Debug for EnrolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrolConfig")
            .field("server", &self.server)
            .field("code", &"[REDACTED]")
            .field("ca_pin", &self.ca_pin)
            .field("proxy", &self.proxy)
            .field("crypto_profile", &self.crypto_profile)
            .field("trust_mode", &self.trust_mode)
            .field("require_hardware_key", &self.require_hardware_key)
            .finish()
    }
}

/// Parses a CA pin: `sha256/` and 64 lowercase hex digits.
///
/// # Errors
///
/// A message if it is not in that form.
pub fn parse_pin(text: &str) -> Result<Sha256Hex, String> {
    text.strip_prefix("sha256/")
        .and_then(|hex| hex.parse().ok())
        .ok_or_else(|| "a CA pin is sha256/ followed by 64 lowercase hex digits".to_owned())
}

/// Why enrolment did not complete.
#[derive(Debug)]
pub enum EnrolError {
    /// The server refused for a reason waiting will not fix.
    Refused(ErrorCode),
    /// Try again later: a rate limit (with the server's delay, if any), a
    /// network failure or a server error.
    Retry {
        /// Why.
        reason: String,
        /// The server's `Retry-After`, in seconds.
        after: Option<u32>,
    },
    /// The server's chain did not end in the pinned CA.
    PinMismatch,
    /// The reply failed a check: possible tampering or a misconfigured
    /// server. Nothing from it was stored.
    BadReply(String),
    /// A local failure: key generation or the request could not be built.
    Local(String),
}

impl fmt::Display for EnrolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(code) => write!(f, "the server refused the enrolment ({code:?})"),
            Self::Retry { reason, .. } => write!(f, "enrolment will be retried: {reason}"),
            Self::PinMismatch => f.write_str(
                "the server's certificate chain does not end in the pinned CA (transport.pin_mismatch)",
            ),
            Self::BadReply(e) => write!(f, "the enrolment reply failed a check: {e}"),
            Self::Local(e) => write!(f, "enrolment failed locally: {e}"),
        }
    }
}

impl std::error::Error for EnrolError {}

impl From<TransportError> for EnrolError {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::PinMismatch => Self::PinMismatch,
            other => Self::Retry {
                reason: other.to_string(),
                after: None,
            },
        }
    }
}

/// A random 32-byte nonce.
fn nonce() -> Result<Vec<u8>, EnrolError> {
    let mut n = vec![0u8; 32];
    tls::provider()
        .secure_random
        .fill(&mut n)
        .map_err(|_| EnrolError::Local("the secure random source failed".to_owned()))?;
    Ok(n)
}

/// Enrols the device using a software key, returning the identity and its
/// PKCS#8 private key document for the caller to seal.
///
/// # Errors
///
/// [`EnrolError`].
pub async fn enrol(
    config: &EnrolConfig,
    facts: DeviceFacts,
    now: Timestamp,
) -> Result<(Identity, Pkcs8), EnrolError> {
    let (identity, material) =
        enrol_with_provider(config, facts, now, &SoftwareKeyProvider).await?;
    match material {
        PersistedKeyMaterial::Software(pkcs8) => Ok((identity, pkcs8)),
        PersistedKeyMaterial::Hardware(_) => Err(EnrolError::Local(
            "expected software key material".to_owned(),
        )),
    }
}

/// Enrols the device using `provider` (for example, [`super::key_provider::PlatformKeyProvider`]
/// for Windows TPM 2.0 CNG hardware keys with software fallback).
///
/// # Errors
///
/// [`EnrolError`].
pub async fn enrol_with_provider(
    config: &EnrolConfig,
    facts: DeviceFacts,
    now: Timestamp,
    provider: &dyn DeviceKeyProvider,
) -> Result<(Identity, PersistedKeyMaterial), EnrolError> {
    let (identity, material, _) =
        enrol_with_policy_head(config, facts, now, provider, None).await?;
    Ok((identity, material))
}

pub(super) async fn enrol_with_policy_head(
    config: &EnrolConfig,
    facts: DeviceFacts,
    now: Timestamp,
    provider: &dyn DeviceKeyProvider,
    origin: Option<comms::ImageOrigin>,
) -> Result<(Identity, PersistedKeyMaterial, Option<comms::PolicyHead>), EnrolError> {
    let key_name = allocate_tpm_key_name().map_err(EnrolError::Local)?;
    let provisioned = provider.generate(&key_name).map_err(EnrolError::Local)?;
    let cleanup_handle = provisioned.material.hardware_handle().cloned();
    let result = enrol_with_provisioned(config, facts, now, provisioned, origin).await;
    if result.is_err()
        && let Some(handle) = cleanup_handle
    {
        let _ = provider.delete(&handle);
    }
    result
}

async fn enrol_with_provisioned(
    config: &EnrolConfig,
    facts: DeviceFacts,
    now: Timestamp,
    provisioned: super::key_provider::ProvisionedKey,
    origin: Option<comms::ImageOrigin>,
) -> Result<(Identity, PersistedKeyMaterial, Option<comms::PolicyHead>), EnrolError> {
    let key = provisioned.key;
    let key_protection = key.key_protection();
    let device_spki_sha256 = spki_sha256(key.public_key().spki_der());

    let tls_opts = TlsOptions {
        crypto_profile: config.crypto_profile,
        trust_mode: config.trust_mode,
        os_roots: None,
    };
    let tls = tls::client_config_with_options(vec![config.ca_pin], None, &tls_opts)
        .map_err(EnrolError::Local)?;
    let client = Client::new(config.server.clone(), tls, config.proxy.clone())
        .with_bypass(config.no_proxy.clone())
        .with_image_origin(origin);

    // Fetch a single-use server escrow key and seal a device-generated
    // 256-bit offline daily-code secret (#222 Mechanism C, #223).
    let (escrowed_secret, local_daily_secret) =
        prepare_escrowed_secret(&client, &device_spki_sha256).await?;

    let payload = EnrolPayload {
        code: Text::new(config.code.clone())
            .map_err(|_| EnrolError::Refused(ErrorCode::CodeRejected))?,
        public_key: Base64::new(key.public_key().spki_der().to_vec())
            .map_err(|e| EnrolError::Local(e.to_string()))?,
        key_protection,
        nonce: Base64::new(nonce()?).map_err(|e| EnrolError::Local(e.to_string()))?,
        created_at: now,
        facts,
        escrowed_secret,
    };
    let request =
        EnrolRequest::sign(&payload, key.as_ref()).map_err(|e| EnrolError::Local(e.to_string()))?;
    let body = serde_json::to_vec(&request).map_err(|e| EnrolError::Local(e.to_string()))?;
    let response = client
        .request(
            "POST",
            comms::PATH_ENROL,
            Some(&body),
            comms::MAX_ENROL_RESPONSE,
        )
        .await?;
    if response.status != 200 {
        return Err(refusal(
            response.status,
            &response.body,
            response.retry_after,
        ));
    }
    let reply: EnrolResponse = serde_json::from_slice(&response.body)
        .map_err(|_| EnrolError::BadReply("not an enrolment response".to_owned()))?;
    let hardware_handle = match &provisioned.material {
        PersistedKeyMaterial::Hardware(h) => Some(h.clone()),
        PersistedKeyMaterial::Software(_) => None,
    };
    let head = reply.policy_head;
    let identity = check_reply_with_key(
        reply,
        key,
        hardware_handle,
        local_daily_secret,
        &config.ca_pin,
        &config.server,
        now,
    )?;
    Ok((identity, provisioned.material, head))
}

async fn prepare_escrowed_secret(
    client: &Client,
    device_spki_sha256: &Sha256Hex,
) -> Result<(Option<EscrowedSecret>, Option<Zeroizing<[u8; 32]>>), EnrolError> {
    let response = client
        .request("GET", comms::PATH_ESCROW_KEY, None, 4096)
        .await?;
    if response.status == 404 {
        return Ok((None, None));
    }
    if response.status != 200 {
        return Err(refusal(
            response.status,
            &response.body,
            response.retry_after,
        ));
    }
    let offer_resp: EscrowKeyResponse = serde_json::from_slice(&response.body)
        .map_err(|_| EnrolError::BadReply("malformed escrow-key response".to_owned()))?;
    let key_id: [u8; KEY_ID_LEN] = offer_resp
        .key_id
        .as_bytes()
        .try_into()
        .map_err(|_| EnrolError::BadReply("escrow key_id must be 16 bytes".to_owned()))?;
    let public_point: [u8; 97] = offer_resp
        .public_key
        .as_bytes()
        .try_into()
        .map_err(|_| EnrolError::BadReply("escrow public_key must be 97 bytes".to_owned()))?;
    let offer = EscrowOffer {
        key_id,
        public_point,
    };
    let secret = DeviceSecret::generate()
        .map_err(|e| EnrolError::Local(format!("cannot generate device secret: {e}")))?;
    let sealed = seal_device_secret(&offer, device_spki_sha256, &secret)
        .map_err(|e| EnrolError::Local(format!("cannot seal device secret for escrow: {e}")))?;
    let wire = EscrowedSecret {
        key_id: Base64::new(sealed.key_id.to_vec())
            .map_err(|e| EnrolError::Local(e.to_string()))?,
        ephemeral_key: Base64::new(sealed.ephemeral_point.to_vec())
            .map_err(|e| EnrolError::Local(e.to_string()))?,
        ciphertext: Base64::new(sealed.ciphertext).map_err(|e| EnrolError::Local(e.to_string()))?,
    };
    Ok((Some(wire), Some(Zeroizing::new(*secret.as_bytes()))))
}

/// Performs expired-certificate grace-period re-enrolment (`POST /v1/reenrol`,
/// #223), dual-signed by both the newly provisioned key and the expired key.
///
/// # Errors
///
/// [`EnrolError`] on refusal, network error, or invalid reply.
#[allow(clippy::too_many_arguments)]
pub async fn reenrol_expired(
    server: &Endpoint,
    ca_pin: Sha256Hex,
    device_id: HostId,
    expired_serial: &[u8],
    previous_key: &dyn DeviceKey,
    provider: &dyn DeviceKeyProvider,
    options: &TlsOptions,
    proxy: Option<Proxy>,
    no_proxy: Vec<String>,
    now: Timestamp,
) -> Result<
    (
        Vec<Vec<u8>>,
        Option<Vec<u8>>,
        Arc<dyn DeviceKey>,
        PersistedKeyMaterial,
    ),
    EnrolError,
> {
    let key_name = allocate_tpm_key_name().map_err(EnrolError::Local)?;
    let provisioned = provider.generate(&key_name).map_err(EnrolError::Local)?;
    let cleanup_handle = provisioned.material.hardware_handle().cloned();
    let result = reenrol_expired_with_provisioned(
        server,
        ca_pin,
        device_id,
        expired_serial,
        previous_key,
        provisioned,
        options,
        proxy,
        no_proxy,
        now,
    )
    .await;
    if result.is_err()
        && let Some(handle) = cleanup_handle
    {
        let _ = provider.delete(&handle);
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn reenrol_expired_with_provisioned(
    server: &Endpoint,
    ca_pin: Sha256Hex,
    device_id: HostId,
    expired_serial: &[u8],
    previous_key: &dyn DeviceKey,
    provisioned: super::key_provider::ProvisionedKey,
    options: &TlsOptions,
    proxy: Option<Proxy>,
    no_proxy: Vec<String>,
    now: Timestamp,
) -> Result<
    (
        Vec<Vec<u8>>,
        Option<Vec<u8>>,
        Arc<dyn DeviceKey>,
        PersistedKeyMaterial,
    ),
    EnrolError,
> {
    let new_key = provisioned.key;
    let payload = ReenrolPayload {
        device_id,
        expired_serial: Base64::new(expired_serial.to_vec())
            .map_err(|e| EnrolError::Local(e.to_string()))?,
        previous_public_key: Base64::new(previous_key.public_key().spki_der().to_vec())
            .map_err(|e| EnrolError::Local(e.to_string()))?,
        public_key: Base64::new(new_key.public_key().spki_der().to_vec())
            .map_err(|e| EnrolError::Local(e.to_string()))?,
        key_protection: new_key.key_protection(),
        nonce: Base64::new(nonce()?).map_err(|e| EnrolError::Local(e.to_string()))?,
        created_at: now,
    };
    let request = ReenrolRequest::sign(&payload, new_key.as_ref(), previous_key)
        .map_err(|e| EnrolError::Local(e.to_string()))?;
    let body = serde_json::to_vec(&request).map_err(|e| EnrolError::Local(e.to_string()))?;
    let tls =
        tls::client_config_with_options(vec![ca_pin], None, options).map_err(EnrolError::Local)?;
    let client = Client::new(server.clone(), tls, proxy).with_bypass(no_proxy);
    let response = client
        .request(
            "POST",
            comms::PATH_REENROL,
            Some(&body),
            comms::MAX_ENROL_RESPONSE,
        )
        .await?;
    if response.status != 200 {
        return Err(refusal(
            response.status,
            &response.body,
            response.retry_after,
        ));
    }
    let reply: RenewResponse = serde_json::from_slice(&response.body)
        .map_err(|_| EnrolError::BadReply("not a renewal response".to_owned()))?;
    let leaf = reply
        .chain
        .iter()
        .next()
        .ok_or_else(|| EnrolError::BadReply("empty certificate chain".to_owned()))?;
    let summary = CertSummary::from_der(leaf.as_bytes())
        .map_err(|_| EnrolError::BadReply("re-enrolled certificate does not parse".to_owned()))?;
    let expected_hash = spki_sha256(new_key.public_key().spki_der()).to_string();
    if summary.spki_sha256 != expected_hash {
        return Err(EnrolError::BadReply(
            "re-enrolled certificate does not certify the new key".to_owned(),
        ));
    }
    if summary.subject.common_name() != Some(device_id.0.to_string().as_str()) {
        return Err(EnrolError::BadReply(
            "re-enrolled certificate is not for this device".to_owned(),
        ));
    }
    let chain = reply.chain.iter().map(|c| c.as_bytes().to_vec()).collect();
    let trust_set = reply.trust_set.map(Base64::into_bytes);
    Ok((chain, trust_set, new_key, provisioned.material))
}

/// Maps a refusal's status and problem `code` to an [`EnrolError`].
pub(super) fn refusal(status: u16, body: &[u8], retry_after: Option<u32>) -> EnrolError {
    let code = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("code").cloned())
        .and_then(|c| serde_json::from_value::<ErrorCode>(c).ok());
    match code {
        Some(
            c @ (ErrorCode::CodeRejected
            | ErrorCode::SourceRejected
            | ErrorCode::HardwareKeyRequired
            | ErrorCode::ReenrolDisabled
            | ErrorCode::DeviceRejected),
        ) => EnrolError::Refused(c),
        Some(ErrorCode::BadRequest) if status == 400 => EnrolError::Refused(ErrorCode::BadRequest),
        _ => EnrolError::Retry {
            reason: format!("the server answered {status}"),
            after: retry_after,
        },
    }
}

/// Checks everything in the reply against what the device knows.
#[cfg(test)]
pub(super) fn check_reply(
    reply: EnrolResponse,
    key: palisade_proto::pki::leaf_key::LeafKey,
    pin: &Sha256Hex,
    server: &Endpoint,
    now: Timestamp,
) -> Result<Identity, EnrolError> {
    check_reply_with_key(reply, Arc::new(key), None, None, pin, server, now)
}

fn check_reply_with_key(
    reply: EnrolResponse,
    key: Arc<dyn DeviceKey>,
    hardware_handle: Option<super::key_provider::HardwareKeyHandle>,
    local_daily_secret: Option<Zeroizing<[u8; 32]>>,
    pin: &Sha256Hex,
    server: &Endpoint,
    now: Timestamp,
) -> Result<Identity, EnrolError> {
    let bad = |s: &str| EnrolError::BadReply(s.to_owned());
    if spki_sha256(reply.root_key.as_bytes()) != *pin {
        return Err(bad("the root key does not match the installed CA pin"));
    }
    let root = PublicKey::from_spki_der(reply.root_key.as_bytes())
        .map_err(|_| bad("the root key is not a P-384 key"))?;
    let mut anchor = TrustAnchor::new(root, SkewTolerance::DEFAULT)
        .map_err(|_| bad("the root key is not a P-384 key"))?;
    anchor
        .accept(reply.trust_set.as_bytes(), now)
        .map_err(|e| EnrolError::BadReply(format!("the trust set does not verify: {e}")))?;
    let leaf = reply
        .chain
        .iter()
        .next()
        .ok_or_else(|| bad("the chain is empty"))?;
    let summary = CertSummary::from_der(leaf.as_bytes())
        .map_err(|_| bad("the device certificate does not parse"))?;
    let key_hash = spki_sha256(key.public_key().spki_der()).to_string();
    if summary.spki_sha256 != key_hash {
        return Err(bad("the certificate does not certify this device's key"));
    }
    if summary.subject.common_name() != Some(reply.device_id.0.to_string().as_str()) {
        return Err(bad("the certificate is not for the device ID in the reply"));
    }
    let checkin_url = match &reply.checkin_url {
        Some(u) => {
            Endpoint::parse(u.as_str()).map_err(EnrolError::BadReply)?;
            u.to_string()
        }
        None => server.to_string(),
    };
    let daily_code_secret = match local_daily_secret {
        Some(secret) => Some(secret),
        None => reply
            .daily_code_secret
            .map(|b| {
                let raw = Zeroizing::new(b.into_bytes());
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| bad("the daily-code secret must be 32 bytes"))?;
                Ok::<_, EnrolError>(Zeroizing::new(arr))
            })
            .transpose()?,
    };
    let key_protection = key.key_protection();
    Ok(Identity {
        device: reply.device_id,
        // The authority issues the initial leaf with notBefore = its enrolment
        // clock. Capture it here, while this is known to be the first leaf.
        enrolled_at_secs: Some(summary.not_before),
        pending_key: None,
        clone_policy: None,
        tenant: reply.tenant_id,
        group: reply.group_id,
        chain: reply.chain.iter().map(|c| c.as_bytes().to_vec()).collect(),
        root_key: reply.root_key.into_bytes(),
        trust_set: reply.trust_set.into_bytes(),
        previous_trust: None,
        checkin_url,
        key,
        key_protection,
        hardware_handle,
        daily_code_secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_parse_strictly() {
        let hex = "ab".repeat(32);
        assert!(parse_pin(&format!("sha256/{hex}")).is_ok());
        assert!(parse_pin(&hex).is_err());
        assert!(parse_pin(&format!("sha256/{}", "AB".repeat(32))).is_err());
        assert!(parse_pin("sha256/abc").is_err());
    }

    #[test]
    fn refusals_are_told_apart_from_retries() {
        let body = |c: &str| format!(r#"{{"status":403,"code":"{c}"}}"#).into_bytes();
        assert!(matches!(
            refusal(403, &body("code_rejected"), None),
            EnrolError::Refused(ErrorCode::CodeRejected)
        ));
        assert!(matches!(
            refusal(403, &body("source_rejected"), None),
            EnrolError::Refused(ErrorCode::SourceRejected)
        ));
        assert!(matches!(
            refusal(403, &body("hardware_key_required"), None),
            EnrolError::Refused(ErrorCode::HardwareKeyRequired)
        ));
        assert!(matches!(
            refusal(403, &body("reenrol_disabled"), None),
            EnrolError::Refused(ErrorCode::ReenrolDisabled)
        ));
        assert!(matches!(
            refusal(400, &body("bad_request"), None),
            EnrolError::Refused(ErrorCode::BadRequest)
        ));
        assert!(matches!(
            refusal(429, &body("rate_limited"), Some(30)),
            EnrolError::Retry {
                after: Some(30),
                ..
            }
        ));
        assert!(matches!(
            refusal(503, b"oops", None),
            EnrolError::Retry { .. }
        ));
    }

    #[test]
    fn the_config_never_prints_the_code() {
        let c = EnrolConfig {
            server: Endpoint::parse("https://localhost:8443").unwrap(),
            code: "SECRETCODE12".to_owned(),
            ca_pin: Sha256Hex::from_bytes([0; 32]),
            proxy: None,
            no_proxy: Vec::new(),
            crypto_profile: CryptoProfile::Default,
            trust_mode: TrustMode::Pinned,
            require_hardware_key: false,
        };
        assert!(!format!("{c:?}").contains("SECRETCODE12"));
        for e in [
            EnrolError::Refused(ErrorCode::CodeRejected),
            EnrolError::Retry {
                reason: "x".to_owned(),
                after: None,
            },
            EnrolError::PinMismatch,
            EnrolError::BadReply("x".to_owned()),
            EnrolError::Local("x".to_owned()),
        ] {
            assert!(!e.to_string().is_empty());
        }
        assert!(matches!(
            EnrolError::from(TransportError::PinMismatch),
            EnrolError::PinMismatch
        ));
        assert!(matches!(
            EnrolError::from(TransportError::Timeout),
            EnrolError::Retry { .. }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reenrol_expired_allocates_unique_tpm_key_without_overwriting_previous_and_cleans_up_on_error()
     {
        use super::super::key_provider::tests::MockHardwareKeyProvider;
        use std::str::FromStr as _;

        let provider = MockHardwareKeyProvider::default();
        let initial_name = allocate_tpm_key_name().unwrap();
        let previous = provider.generate(&initial_name).unwrap();
        assert_eq!(provider.live_key_names(), vec![initial_name.clone()]);

        // Point at an unreachable local port so reenrol_expired completes key
        // generation and dual-signing (requiring `previous.key` to stay intact!)
        // before failing at transport, and then cleans up the unused new key.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let server = Endpoint::parse(&format!("https://127.0.0.1:{port}")).unwrap();
        let device = HostId(
            palisade_proto::events::Uuid7::from_str("019a0000-0000-7000-8000-000000000042")
                .unwrap(),
        );
        let err = reenrol_expired(
            &server,
            Sha256Hex::from_bytes([0x11; 32]),
            device,
            &[1, 2, 3],
            previous.key.as_ref(),
            &provider,
            &TlsOptions::default(),
            None,
            Vec::new(),
            Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap(),
        )
        .await
        .unwrap_err();
        // Must fail at transport Retry (proving dual-sign with `previous.key` succeeded!),
        // NOT EnrolError::Local (which would happen if `previous.key` had been overwritten).
        assert!(
            matches!(err, EnrolError::Retry { .. }),
            "expected Retry after successful dual-sign, got {err:?}"
        );
        // Original TPM key is still intact and usable; unused replacement key was cleaned up.
        assert_eq!(provider.live_key_names(), vec![initial_name.clone()]);
        assert_eq!(provider.deleted_key_names().len(), 1);
        assert_ne!(provider.deleted_key_names()[0], initial_name);
        assert!(previous.key.sign_renewal(b"still-alive").is_ok());
    }
}
