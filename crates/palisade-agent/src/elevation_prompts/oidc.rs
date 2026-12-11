//! OIDC step-up MFA helpers: PKCE S256, loopback redirect URLs, and ID-token
//! claims validation (#156).
//!
//! Validates issuer, audience, nonce, expiry, `auth_time` within `max_age`,
//! `acr_values`, `required_claims`, and session-user identity mapping (unless
//! `allow_different_identity` is explicitly enabled).

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::constant_time_eq;

/// Default clock-skew allowance in seconds for JWT expiry and `auth_time`
/// checks.
pub const DEFAULT_OIDC_CLOCK_SKEW_SECS: i64 = 60;

/// Errors returned while constructing OIDC requests or validating ID tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcError {
    /// Loopback port was 0.
    InvalidLoopbackPort,
    /// Authorization endpoint is not `https://` or contains control characters.
    InvalidAuthorizationEndpoint,
    /// Required OIDC request parameter (`client_id`, `state`, `nonce`, or PKCE
    /// challenge) was empty.
    MissingParameter(&'static str),
    /// JWT did not consist of three dot-separated segments or had an empty
    /// signature.
    MalformedJwt,
    /// JWT header specified the disallowed `"none"` algorithm.
    DisallowedAlgorithm(String),
    /// JWT header or payload failed Base64URL or JSON decoding.
    MalformedClaims,
    /// Caller attempted to validate claims without a verified JWKS signature.
    SignatureNotVerified,
    /// `iss` claim did not match expected issuer.
    IssuerMismatch,
    /// `aud` claim did not contain expected client ID.
    AudienceMismatch,
    /// `exp` claim is in the past.
    TokenExpired,
    /// `nonce` claim was missing or did not match the issued nonce.
    NonceMismatch,
    /// `max_age` was required but `auth_time` was missing, in the future, or
    /// older than `max_age`.
    MaxAgeExceeded,
    /// `acr` claim was missing or not in `required_acr_values`.
    AcrNotSatisfied,
    /// A required claim was missing or had a non-matching value.
    RequiredClaimFailed(String),
    /// Verified identity (`sub`/`upn`/`email`) did not match the active session
    /// user and `allow_different_identity` is false.
    SessionIdentityMismatch,
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLoopbackPort => f.write_str("OIDC loopback redirect port must be > 0"),
            Self::InvalidAuthorizationEndpoint => {
                f.write_str("OIDC authorization endpoint must be a valid https:// URL")
            }
            Self::MissingParameter(p) => write!(f, "missing required OIDC parameter '{p}'"),
            Self::MalformedJwt => f.write_str("malformed OIDC ID-token JWT"),
            Self::DisallowedAlgorithm(alg) => {
                write!(f, "disallowed OIDC ID-token algorithm '{alg}'")
            }
            Self::MalformedClaims => f.write_str("malformed OIDC ID-token header or claims"),
            Self::SignatureNotVerified => {
                f.write_str("OIDC ID-token JWKS signature was not verified")
            }
            Self::IssuerMismatch => f.write_str("OIDC ID-token issuer mismatch"),
            Self::AudienceMismatch => f.write_str("OIDC ID-token audience mismatch"),
            Self::TokenExpired => f.write_str("OIDC ID-token has expired"),
            Self::NonceMismatch => f.write_str("OIDC ID-token nonce mismatch"),
            Self::MaxAgeExceeded => f.write_str("OIDC ID-token auth_time exceeds max_age"),
            Self::AcrNotSatisfied => f.write_str("OIDC ID-token acr claim did not satisfy policy"),
            Self::RequiredClaimFailed(k) => {
                write!(
                    f,
                    "OIDC ID-token required claim '{k}' missing or mismatched"
                )
            }
            Self::SessionIdentityMismatch => {
                f.write_str("OIDC ID-token identity does not match the active session user")
            }
        }
    }
}

impl std::error::Error for OidcError {}

/// RFC 7636 PKCE verifier/challenge pair using the `S256` challenge method.
#[derive(Clone)]
pub struct PkcePair {
    verifier: Zeroizing<String>,
    /// `BASE64URL_NOPAD(SHA256(verifier))`.
    pub challenge: String,
    /// Always `"S256"`.
    pub method: &'static str,
}

impl PkcePair {
    /// Derives a PKCE S256 verifier and challenge from 32 bytes of CSPRNG
    /// entropy.
    #[must_use]
    pub fn from_entropy(entropy: &[u8; 32]) -> Self {
        let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(entropy));
        let challenge = pkce_s256_challenge(&verifier);
        Self {
            verifier,
            challenge,
            method: "S256",
        }
    }

    /// Exposes the PKCE code verifier for token-endpoint redemption.
    #[must_use]
    pub fn verifier(&self) -> &str {
        &self.verifier
    }
}

impl fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkcePair")
            .field("verifier", &"<redacted>")
            .field("challenge", &self.challenge)
            .field("method", &self.method)
            .finish()
    }
}

/// Computes `BASE64URL_NOPAD(SHA256(verifier))`.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Verifies that `verifier` produces `expected_challenge` under PKCE `S256`
/// using constant-time comparison.
#[must_use]
pub fn verify_pkce(verifier: &str, expected_challenge: &str) -> bool {
    let computed = pkce_s256_challenge(verifier);
    constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

/// Builds an RFC 8252 loopback redirect URI (`http://127.0.0.1:<port>/callback`).
///
/// # Errors
///
/// Returns [`OidcError::InvalidLoopbackPort`] if `ephemeral_port == 0`.
pub fn build_loopback_redirect_uri(ephemeral_port: u16) -> Result<String, OidcError> {
    if ephemeral_port == 0 {
        return Err(OidcError::InvalidLoopbackPort);
    }
    Ok(format!("http://127.0.0.1:{ephemeral_port}/callback"))
}

/// Parameters for building an OIDC Authorization Code + PKCE request URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcAuthRequestParams {
    /// Registered OIDC client ID.
    pub client_id: String,
    /// Loopback redirect URI from [`build_loopback_redirect_uri`].
    pub redirect_uri: String,
    /// Requested scopes (at least `openid`).
    pub scopes: Vec<String>,
    /// Requested `acr_values`.
    pub acr_values: Vec<String>,
    /// Optional `max_age` in seconds.
    pub max_age_secs: Option<u64>,
    /// Optional `login_hint` (session UPN).
    pub login_hint: Option<String>,
    /// CSRF `state` token.
    pub state: String,
    /// Replay-protection `nonce`.
    pub nonce: String,
    /// PKCE `S256` code challenge.
    pub pkce_challenge: String,
}

/// Builds a percent-encoded OIDC Authorization Code + PKCE URL.
///
/// # Errors
///
/// Returns [`OidcError`] if `authorization_endpoint` is not `https://` or a
/// required parameter is empty.
pub fn build_authorization_url(
    authorization_endpoint: &str,
    params: &OidcAuthRequestParams,
) -> Result<String, OidcError> {
    if !authorization_endpoint.starts_with("https://")
        || authorization_endpoint.chars().any(char::is_control)
    {
        return Err(OidcError::InvalidAuthorizationEndpoint);
    }
    if params.client_id.trim().is_empty() {
        return Err(OidcError::MissingParameter("client_id"));
    }
    if params.redirect_uri.trim().is_empty() {
        return Err(OidcError::MissingParameter("redirect_uri"));
    }
    if params.state.trim().is_empty() {
        return Err(OidcError::MissingParameter("state"));
    }
    if params.nonce.trim().is_empty() {
        return Err(OidcError::MissingParameter("nonce"));
    }
    if params.pkce_challenge.trim().is_empty() {
        return Err(OidcError::MissingParameter("code_challenge"));
    }

    let mut scopes = params.scopes.clone();
    if !scopes.iter().any(|s| s == "openid") {
        scopes.insert(0, "openid".to_owned());
    }
    let scope_str = scopes.join(" ");

    let mut pairs: Vec<(&str, String)> = vec![
        ("response_type", "code".to_owned()),
        ("client_id", params.client_id.clone()),
        ("redirect_uri", params.redirect_uri.clone()),
        ("scope", scope_str),
        ("state", params.state.clone()),
        ("nonce", params.nonce.clone()),
        ("code_challenge", params.pkce_challenge.clone()),
        ("code_challenge_method", "S256".to_owned()),
    ];
    if !params.acr_values.is_empty() {
        pairs.push(("acr_values", params.acr_values.join(" ")));
    }
    if let Some(max_age) = params.max_age_secs {
        pairs.push(("max_age", max_age.to_string()));
    }
    if let Some(hint) = &params.login_hint
        && !hint.trim().is_empty()
    {
        pairs.push(("login_hint", hint.clone()));
    }

    let sep = if authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut url = String::from(authorization_endpoint);
    url.push(sep);
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            url.push('&');
        }
        url.push_str(k);
        url.push('=');
        percent_encode_component(v, &mut url);
    }
    Ok(url)
}

fn percent_encode_component(input: &str, out: &mut String) {
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hi = byte >> 4;
            let lo = byte & 0x0f;
            out.push(hex_upper(hi));
            out.push(hex_upper(lo));
        }
    }
}

const fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

/// Decoded JOSE header of an OIDC ID token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHeader {
    /// JWS signature algorithm (for example `"RS256"` or `"ES256"`).
    pub alg: String,
    /// Optional JWKS key identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Optional token type (`"JWT"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
}

/// RFC 7519 `aud` claim (either a single string or an array of strings).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AudienceClaim {
    /// Single audience string.
    Single(String),
    /// Multiple audience strings.
    Multiple(Vec<String>),
}

impl AudienceClaim {
    /// Returns `true` if `expected` is present in the audience claim.
    #[must_use]
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multiple(list) => list.iter().any(|s| s == expected),
        }
    }
}

/// Decoded OIDC ID-token claims payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Token issuer (`iss`).
    pub iss: String,
    /// Subject identifier (`sub`).
    pub sub: String,
    /// Audience (`aud`).
    pub aud: AudienceClaim,
    /// Expiration time (Unix seconds UTC).
    pub exp: i64,
    /// Issued-at time (Unix seconds UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    /// End-user authentication time (Unix seconds UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    /// Replay-protection nonce.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Authentication Context Class Reference (`acr`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Authentication Methods References (`amr`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// User Principal Name (`upn`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upn: Option<String>,
    /// Email address (`email`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Additional claims (for example group memberships or device compliance).
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Decodes the JOSE header and [`IdTokenClaims`] from a compact JWS string.
///
/// Rejects `"alg": "none"` and empty signatures. Callers must still verify the
/// JWS signature against the issuer's JWKS before passing
/// `signature_verified = true` to [`validate_id_token_claims`].
///
/// # Errors
///
/// Returns [`OidcError`] if the JWT structure, algorithm, or JSON is invalid.
pub fn decode_jwt_payload(jwt: &str) -> Result<(JwtHeader, IdTokenClaims), OidcError> {
    let mut parts = jwt.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(OidcError::MalformedJwt);
    };
    let Some(payload_b64) = parts.next() else {
        return Err(OidcError::MalformedJwt);
    };
    let Some(sig_b64) = parts.next() else {
        return Err(OidcError::MalformedJwt);
    };
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(OidcError::MalformedJwt);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| OidcError::MalformedClaims)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| OidcError::MalformedClaims)?;
    if header.alg.eq_ignore_ascii_case("none") || header.alg.trim().is_empty() {
        return Err(OidcError::DisallowedAlgorithm(header.alg));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| OidcError::MalformedClaims)?;
    let claims: IdTokenClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| OidcError::MalformedClaims)?;

    Ok((header, claims))
}

/// Policy inputs for validating decoded OIDC ID-token claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcValidationPolicy {
    /// Expected `iss` value.
    pub expected_issuer: String,
    /// Expected client ID in `aud`.
    pub expected_audience: String,
    /// Expected `nonce` bound to the current elevation prompt.
    pub expected_nonce: String,
    /// Optional `max_age` in seconds enforced against `auth_time`.
    pub max_age_secs: Option<u64>,
    /// If non-empty, `claims.acr` must match at least one entry.
    pub required_acr_values: Vec<String>,
    /// Required additional claims (`key -> expected value`).
    pub required_claims: BTreeMap<String, String>,
    /// Session user identifiers (for example UPN, email, or subject) used to
    /// verify the authenticating identity matches the active session user.
    pub session_user_identifiers: Vec<String>,
    /// Allow a different user identity (delegated approver scenario).
    pub allow_different_identity: bool,
    /// Clock-skew tolerance in seconds (default 60).
    pub clock_skew_secs: i64,
}

/// Non-secret verified OIDC identity context ready for evaluation and auditing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOidcIdentity {
    /// Verified `iss` claim.
    pub issuer: String,
    /// Verified `sub` claim.
    pub subject: String,
    /// Verified `acr` claim, if present.
    pub acr: Option<String>,
    /// Verified `amr` values.
    pub amr: Vec<String>,
    /// Verified `upn`, if present.
    pub upn: Option<String>,
    /// Verified `email`, if present.
    pub email: Option<String>,
    /// Verified `auth_time`, if present.
    pub auth_time: Option<i64>,
    /// Whether the verified identity matches one of `session_user_identifiers`.
    pub identity_matches_session: bool,
}

/// Validates decoded [`IdTokenClaims`] against `policy` at `now_unix_secs`.
///
/// # Errors
///
/// Returns [`OidcError`] if `signature_verified` is false or any claim check
/// fails.
pub fn validate_id_token_claims(
    claims: &IdTokenClaims,
    policy: &OidcValidationPolicy,
    now_unix_secs: i64,
    signature_verified: bool,
) -> Result<VerifiedOidcIdentity, OidcError> {
    if !signature_verified {
        return Err(OidcError::SignatureNotVerified);
    }
    if claims.iss.trim_end_matches('/') != policy.expected_issuer.trim_end_matches('/') {
        return Err(OidcError::IssuerMismatch);
    }
    if !claims.aud.contains(&policy.expected_audience) {
        return Err(OidcError::AudienceMismatch);
    }
    let skew = policy.clock_skew_secs.max(0);
    if claims.exp.saturating_add(skew) < now_unix_secs {
        return Err(OidcError::TokenExpired);
    }
    let nonce_ok = claims.nonce.as_deref().is_some_and(|n| {
        !policy.expected_nonce.is_empty()
            && constant_time_eq(n.as_bytes(), policy.expected_nonce.as_bytes())
    });
    if !nonce_ok {
        return Err(OidcError::NonceMismatch);
    }

    if let Some(max_age) = policy.max_age_secs {
        let Some(auth_time) = claims.auth_time else {
            return Err(OidcError::MaxAgeExceeded);
        };
        if auth_time > now_unix_secs.saturating_add(skew) {
            return Err(OidcError::MaxAgeExceeded);
        }
        let max_age_i64 = i64::try_from(max_age).unwrap_or(i64::MAX);
        if now_unix_secs.saturating_sub(auth_time) > max_age_i64.saturating_add(skew) {
            return Err(OidcError::MaxAgeExceeded);
        }
    }

    if !policy.required_acr_values.is_empty() {
        let acr_ok = claims
            .acr
            .as_deref()
            .is_some_and(|acr| policy.required_acr_values.iter().any(|want| want == acr));
        if !acr_ok {
            return Err(OidcError::AcrNotSatisfied);
        }
    }

    for (key, expected) in &policy.required_claims {
        let Some(val) = claims.extra.get(key) else {
            return Err(OidcError::RequiredClaimFailed(key.clone()));
        };
        if !claim_value_matches(val, expected) {
            return Err(OidcError::RequiredClaimFailed(key.clone()));
        }
    }

    let identity_matches_session = matches_session_user(claims, &policy.session_user_identifiers);
    if !policy.allow_different_identity && !identity_matches_session {
        return Err(OidcError::SessionIdentityMismatch);
    }

    Ok(VerifiedOidcIdentity {
        issuer: claims.iss.clone(),
        subject: claims.sub.clone(),
        acr: claims.acr.clone(),
        amr: claims.amr.clone(),
        upn: claims.upn.clone(),
        email: claims.email.clone(),
        auth_time: claims.auth_time,
        identity_matches_session,
    })
}

fn claim_value_matches(value: &serde_json::Value, expected: &str) -> bool {
    match value {
        serde_json::Value::String(s) => s == expected,
        serde_json::Value::Bool(b) => (if *b { "true" } else { "false" }) == expected,
        serde_json::Value::Number(n) => n.to_string() == expected,
        serde_json::Value::Array(items) => {
            items.iter().any(|item| claim_value_matches(item, expected))
        }
        _ => false,
    }
}

fn matches_session_user(claims: &IdTokenClaims, session_ids: &[String]) -> bool {
    let candidates = [
        Some(claims.sub.as_str()),
        claims.upn.as_deref(),
        claims.email.as_deref(),
    ];
    session_ids.iter().any(|id| {
        let trimmed = id.trim();
        !trimmed.is_empty()
            && candidates
                .iter()
                .flatten()
                .any(|c| c.trim().eq_ignore_ascii_case(trimmed))
    })
}
