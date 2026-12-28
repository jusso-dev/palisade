//! OpenID Connect relying party (#204): authorization code flow with PKCE
//! (S256), discovery with issuer pinning, JWKS, and ID token validation
//! (signature, `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce`,
//! `auth_time`/`max_age`, `acr`), 60 s clock skew.
//!
//! Only asymmetric JOSE algorithms are accepted (`RS256/384/512`,
//! `PS256/384/512`, `ES256/384`); `none` and every `HS*` algorithm are
//! refused, so a token cannot be forged with the client secret or by
//! switching algorithms.

use std::collections::BTreeMap;

use base64::Engine as _;
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;

/// Allowed clock skew in seconds (#204).
pub const CLOCK_SKEW_SECS: i64 = 60;
/// Largest ID token accepted.
const MAX_JWT_BYTES: usize = 64 * 1024;
/// Oldest `iat` accepted (seconds).
const MAX_TOKEN_AGE_SECS: i64 = 10 * 60;

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// An OIDC validation failure; messages never include token contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcError(pub String);

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn fail(msg: impl Into<String>) -> OidcError {
    OidcError(msg.into())
}

/// The subset of OpenID Provider metadata the RP uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderMetadata {
    /// Issuer identifier.
    pub issuer: String,
    /// Authorization endpoint.
    pub authorization_endpoint: String,
    /// Token endpoint.
    pub token_endpoint: String,
    /// JWKS URI.
    pub jwks_uri: String,
    /// Optional end-session endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    /// Supported PKCE methods, if advertised.
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

impl ProviderMetadata {
    /// Validates discovery output against the configured issuer: the
    /// document's `issuer` must equal the configured issuer exactly (OIDC
    /// Discovery §4.3), every endpoint must be HTTPS on the issuer's host,
    /// and the provider must not exclude `S256` PKCE.
    ///
    /// # Errors
    ///
    /// An [`OidcError`] naming the first problem.
    pub fn validate(&self, configured_issuer: &str) -> Result<(), OidcError> {
        if self.issuer != configured_issuer {
            return Err(fail(
                "discovery issuer does not match the configured issuer (issuer pinning)",
            ));
        }
        let issuer_host = https_host(configured_issuer)?;
        for (name, url) in [
            (
                "authorization_endpoint",
                self.authorization_endpoint.as_str(),
            ),
            ("token_endpoint", self.token_endpoint.as_str()),
            ("jwks_uri", self.jwks_uri.as_str()),
        ]
        .into_iter()
        .chain(
            self.end_session_endpoint
                .as_deref()
                .map(|u| ("end_session_endpoint", u)),
        ) {
            let host = https_host(url).map_err(|e| fail(format!("{name}: {e}")))?;
            if !same_site(&host, &issuer_host) {
                return Err(fail(format!(
                    "{name} host '{host}' is not on the issuer's domain"
                )));
            }
        }
        if !self.code_challenge_methods_supported.is_empty()
            && !self
                .code_challenge_methods_supported
                .iter()
                .any(|m| m == "S256")
        {
            return Err(fail("provider does not support PKCE S256"));
        }
        Ok(())
    }
}

/// The host of an `https://` URL (lowercase), rejecting userinfo and
/// fragments (redirect builders append query parameters, which a fragment
/// would swallow).
///
/// # Errors
///
/// An [`OidcError`] when the URL is not HTTPS or is malformed.
pub fn https_host(url: &str) -> Result<String, OidcError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| fail("URL must use https://"))?;
    if rest.contains('#') {
        return Err(fail("URL must not contain a fragment"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(fail("URL has no host or embeds credentials"));
    }
    let host = if let Some(b) = authority.strip_prefix('[') {
        b.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    if host.is_empty() {
        return Err(fail("URL has an empty host"));
    }
    Ok(host.to_ascii_lowercase())
}

/// Returns `true` if `suffix` is a multi-label public suffix (such as
/// `com.au`, `co.uk`, `org.uk`, or a state `.gov.au` zone) under which
/// unrelated tenants register independent domains.
fn is_multi_label_public_suffix(suffix: &str) -> bool {
    const TWO_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
        "uk.com", "us.com", "eu.com", "de.com", "br.com", "cn.com", "jpn.com", "ru.com", "sa.com",
        "za.com", "gb.com", "gb.net", "uk.net", "se.net", "hu.net", "in.net", "jp.net", "no.com",
        "qc.com", "se.com", "uy.com", "ar.com", "gr.com", "hu.com", "kr.com", "mex.com", "ae.org",
        "us.org", "eu.org",
    ];
    const CCTLD_SECOND_LEVEL_CATEGORIES: &[&str] = &[
        "ac", "adm", "adv", "agr", "am", "app", "arq", "art", "asn", "ato", "bio", "biz", "blog",
        "bmd", "cc", "cim", "cng", "cnt", "co", "com", "dev", "ecn", "ed", "edu", "eng", "es",
        "esp", "etc", "eti", "far", "fed", "firm", "flog", "fm", "fnd", "fot", "fst", "g12", "gen",
        "ggf", "go", "gob", "gov", "govt", "gr", "gub", "gv", "hs", "id", "imb", "ind", "inf",
        "info", "int", "jor", "jus", "k12", "kg", "leg", "lel", "lg", "lib", "ltd", "mat", "me",
        "med", "mi", "mil", "mod", "ms", "mus", "name", "ne", "net", "nhs", "nic", "nom", "not",
        "nsn", "ntr", "odo", "or", "org", "pe", "plc", "police", "ppg", "priv", "pro", "psi",
        "qsl", "re", "rec", "sc", "sch", "slg", "srv", "state", "store", "tmp", "trd", "tur",
        "vet", "vlog", "web", "wiki", "zlg",
    ];
    const THREE_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
        "act.edu.au",
        "act.gov.au",
        "nsw.edu.au",
        "nsw.gov.au",
        "nt.edu.au",
        "nt.gov.au",
        "qld.edu.au",
        "qld.gov.au",
        "sa.edu.au",
        "sa.gov.au",
        "tas.edu.au",
        "tas.gov.au",
        "vic.edu.au",
        "vic.gov.au",
        "wa.edu.au",
        "wa.gov.au",
    ];

    if TWO_LABEL_PUBLIC_SUFFIXES.contains(&suffix) || THREE_LABEL_PUBLIC_SUFFIXES.contains(&suffix)
    {
        return true;
    }
    let mut parts = suffix.split('.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(sld), Some(tld), None) => {
            tld.len() == 2
                && tld.bytes().all(|b| b.is_ascii_alphabetic())
                && CCTLD_SECOND_LEVEL_CATEGORIES.contains(&sld)
        }
        _ => false,
    }
}

/// Whether `host` equals `issuer_host`, is a direct subdomain of
/// `issuer_host`, or shares its registrable parent domain (when that parent is
/// not a public suffix). IP literals only match themselves.
fn same_site(host: &str, issuer_host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let issuer_host = issuer_host.strip_suffix('.').unwrap_or(issuer_host);
    if host.is_empty() || issuer_host.is_empty() {
        return false;
    }
    if host == issuer_host {
        return true;
    }
    // Distinct IP literals are never treated as sibling subdomains.
    if host.parse::<std::net::IpAddr>().is_ok() || issuer_host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    // Reject empty labels or non-canonical numeric final labels (e.g. `127.1`).
    if host.split('.').any(str::is_empty)
        || issuer_host.split('.').any(str::is_empty)
        || issuer_host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    // Direct subdomain of the issuer host is always within the issuer's control.
    if host.ends_with(&format!(".{issuer_host}")) {
        return true;
    }
    let Some((_, parent)) = issuer_host.split_once('.') else {
        return false;
    };
    parent.contains('.')
        && !is_multi_label_public_suffix(parent)
        && (host == parent || host.ends_with(&format!(".{parent}")))
}

/// A JSON Web Key (public parts only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type (`RSA` or `EC`).
    pub kty: String,
    /// Key ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Intended use.
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    /// Algorithm hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// RSA modulus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    /// RSA exponent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    /// EC curve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    /// EC x coordinate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    /// EC y coordinate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

/// A JWK set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    /// Keys.
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct JoseHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
    #[serde(default)]
    jku: Option<Value>,
    #[serde(default)]
    jwk: Option<Value>,
    #[serde(default)]
    x5u: Option<Value>,
}

fn b64url(s: &str) -> Result<Vec<u8>, OidcError> {
    B64URL
        .decode(s.as_bytes())
        .map_err(|_| fail("invalid base64url in token"))
}

fn verify_jws(alg: &str, jwk: &Jwk, msg: &[u8], sig: &[u8]) -> Result<(), OidcError> {
    if jwk.use_.as_deref().is_some_and(|u| u != "sig") {
        return Err(fail("JWK is not a signing key"));
    }
    if let Some(a) = &jwk.alg
        && a != alg
    {
        return Err(fail("token algorithm does not match the key"));
    }
    match (alg, jwk.kty.as_str()) {
        ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512", "RSA") => {
            let n = b64url(jwk.n.as_deref().ok_or_else(|| fail("RSA JWK has no n"))?)?;
            let e = b64url(jwk.e.as_deref().ok_or_else(|| fail("RSA JWK has no e"))?)?;
            let n: Vec<u8> = n.into_iter().skip_while(|&b| b == 0).collect();
            if n.len() * 8 < 2048 {
                return Err(fail("RSA keys shorter than 2048 bits are refused"));
            }
            let params = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                _ => &signature::RSA_PSS_2048_8192_SHA512,
            };
            signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(params, msg, sig)
                .map_err(|_| fail("ID token signature is invalid"))
        }
        ("ES256" | "ES384", "EC") => {
            let (crv, alg_ring, len): (
                &str,
                &'static signature::EcdsaVerificationAlgorithm,
                usize,
            ) = if alg == "ES256" {
                ("P-256", &signature::ECDSA_P256_SHA256_FIXED, 32)
            } else {
                ("P-384", &signature::ECDSA_P384_SHA384_FIXED, 48)
            };
            if jwk.crv.as_deref() != Some(crv) {
                return Err(fail("EC key curve does not match the algorithm"));
            }
            let x = b64url(jwk.x.as_deref().ok_or_else(|| fail("EC JWK has no x"))?)?;
            let y = b64url(jwk.y.as_deref().ok_or_else(|| fail("EC JWK has no y"))?)?;
            if x.len() != len || y.len() != len {
                return Err(fail("EC JWK coordinates have the wrong length"));
            }
            let mut point = vec![4u8];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(alg_ring, &point)
                .verify(msg, sig)
                .map_err(|_| fail("ID token signature is invalid"))
        }
        _ => Err(fail(format!(
            "token algorithm '{alg}' is not allowed with key type '{}'",
            jwk.kty
        ))),
    }
}

/// Expected values for ID token validation.
#[derive(Debug, Clone)]
pub struct IdTokenExpectations<'a> {
    /// Pinned issuer.
    pub issuer: &'a str,
    /// Our `client_id`.
    pub client_id: &'a str,
    /// The `nonce` sent in the authorization request.
    pub nonce: &'a str,
    /// `max_age` sent, if any (step-up).
    pub max_age_secs: Option<i64>,
    /// Required `acr` values, if any (step-up).
    pub acr_values: &'a [String],
}

/// A validated ID token.
#[derive(Debug, Clone, PartialEq)]
pub struct IdToken {
    /// Subject.
    pub sub: String,
    /// `auth_time` (falls back to `iat`).
    pub auth_time: i64,
    /// `acr`, if present.
    pub acr: Option<String>,
    /// All claims, for claim mapping.
    pub claims: serde_json::Map<String, Value>,
}

/// Largest accepted NumericDate (year 9999). Claims outside
/// `0..=MAX_NUMERIC_DATE` are refused before any arithmetic, so timestamp
/// checks can neither overflow nor wrap.
const MAX_NUMERIC_DATE: i64 = 253_402_300_799;

fn num_claim(claims: &serde_json::Map<String, Value>, k: &str) -> Result<Option<i64>, OidcError> {
    let v = match claims.get(k) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| {
                n.as_f64().and_then(|f| {
                    #[allow(clippy::cast_possible_truncation)]
                    let v = f.trunc() as i64;
                    f.is_finite().then_some(v)
                })
            })
            .ok_or_else(|| fail(format!("claim '{k}' is not a number")))?,
        Some(_) => return Err(fail(format!("claim '{k}' is not a number"))),
    };
    if !(0..=MAX_NUMERIC_DATE).contains(&v) {
        return Err(fail(format!("claim '{k}' is out of range")));
    }
    Ok(Some(v))
}

/// Validates a compact-serialized ID token against `jwks` and `exp`.
///
/// # Errors
///
/// An [`OidcError`] when any check fails.
pub fn validate_id_token(
    token: &str,
    jwks: &Jwks,
    exp: &IdTokenExpectations<'_>,
    now: i64,
) -> Result<IdToken, OidcError> {
    if token.len() > MAX_JWT_BYTES {
        return Err(fail("ID token is too large"));
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(fail("ID token is not a compact JWS"));
    };
    let header: JoseHeader =
        serde_json::from_slice(&b64url(h)?).map_err(|_| fail("ID token header is malformed"))?;
    if header.crit.is_some() {
        return Err(fail("critical JOSE header parameters are not supported"));
    }
    if header.jku.is_some() || header.jwk.is_some() || header.x5u.is_some() {
        return Err(fail(
            "embedded or remote keys in the token header are refused",
        ));
    }
    if header.alg == "none" || header.alg.starts_with("HS") {
        return Err(fail(format!(
            "token algorithm '{}' is not allowed",
            header.alg
        )));
    }
    let signing_input = &token[..h.len() + 1 + p.len()];
    let sig = b64url(s)?;
    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| match (&header.kid, &k.kid) {
            (Some(want), Some(have)) => want == have,
            (Some(_), None) => false,
            (None, _) => true,
        })
        .collect();
    if candidates.is_empty() {
        return Err(fail("no JWKS key matches the token kid"));
    }
    if !candidates
        .iter()
        .any(|k| verify_jws(&header.alg, k, signing_input.as_bytes(), &sig).is_ok())
    {
        return Err(fail("ID token signature is invalid"));
    }

    let claims: serde_json::Map<String, Value> =
        serde_json::from_slice(&b64url(p)?).map_err(|_| fail("ID token claims are malformed"))?;
    if claims.get("iss").and_then(Value::as_str) != Some(exp.issuer) {
        return Err(fail("ID token issuer does not match"));
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == exp.client_id,
        Some(Value::Array(list)) => {
            let has = list.iter().any(|v| v.as_str() == Some(exp.client_id));
            let azp_ok =
                list.len() == 1 || claims.get("azp").and_then(Value::as_str) == Some(exp.client_id);
            has && azp_ok
        }
        _ => false,
    };
    if !aud_ok {
        return Err(fail("ID token audience does not match this client"));
    }
    if let Some(azp) = claims.get("azp").and_then(Value::as_str)
        && azp != exp.client_id
    {
        return Err(fail("ID token azp does not match this client"));
    }
    // Claims are range-checked by `num_claim`; widened arithmetic keeps
    // every comparison exact even for an out-of-range `now`.
    let now_w = i128::from(now);
    let skew = i128::from(CLOCK_SKEW_SECS);
    let exp_at = num_claim(&claims, "exp")?.ok_or_else(|| fail("ID token has no exp"))?;
    if now_w >= i128::from(exp_at) + skew {
        return Err(fail("ID token has expired"));
    }
    let iat = num_claim(&claims, "iat")?.ok_or_else(|| fail("ID token has no iat"))?;
    if i128::from(iat) > now_w + skew {
        return Err(fail("ID token was issued in the future"));
    }
    if now_w - i128::from(iat) > i128::from(MAX_TOKEN_AGE_SECS) + skew {
        return Err(fail("ID token is too old"));
    }
    if let Some(nbf) = num_claim(&claims, "nbf")?
        && now_w + skew < i128::from(nbf)
    {
        return Err(fail("ID token is not yet valid"));
    }
    let nonce = claims.get("nonce").and_then(Value::as_str).unwrap_or("");
    if nonce.is_empty() || !super::super::auth::ct_eq(nonce.as_bytes(), exp.nonce.as_bytes()) {
        return Err(fail("ID token nonce does not match the request"));
    }
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .ok_or_else(|| fail("ID token has no valid sub"))?
        .to_owned();
    let auth_time_claim = num_claim(&claims, "auth_time")?;
    if exp.max_age_secs.is_some() && auth_time_claim.is_none() {
        return Err(fail(
            "ID token lacks auth_time although max_age was requested",
        ));
    }
    let auth_time = auth_time_claim.unwrap_or(iat);
    if let Some(max_age) = exp.max_age_secs
        && now_w - i128::from(auth_time) > i128::from(max_age) + skew
    {
        return Err(fail("authentication is older than max_age"));
    }
    let acr = claims.get("acr").and_then(Value::as_str).map(str::to_owned);
    if !exp.acr_values.is_empty() && !acr.as_ref().is_some_and(|a| exp.acr_values.contains(a)) {
        return Err(fail(
            "ID token acr does not satisfy the requested acr_values",
        ));
    }
    Ok(IdToken {
        sub,
        auth_time,
        acr,
        claims,
    })
}

/// PKCE S256 challenge for `verifier`.
#[must_use]
pub fn pkce_challenge(verifier: &str) -> String {
    B64URL.encode(sha2::Sha256::digest(verifier.as_bytes()))
}

/// Parameters for an authorization request.
#[derive(Debug, Clone)]
pub struct AuthRequest<'a> {
    /// Provider authorization endpoint.
    pub authorization_endpoint: &'a str,
    /// Client ID.
    pub client_id: &'a str,
    /// Redirect URI.
    pub redirect_uri: &'a str,
    /// Scopes (`openid` is always included).
    pub scopes: &'a [String],
    /// CSRF `state`.
    pub state: &'a str,
    /// Replay `nonce`.
    pub nonce: &'a str,
    /// PKCE verifier.
    pub code_verifier: &'a str,
    /// `max_age`, for step-up.
    pub max_age_secs: Option<i64>,
    /// `acr_values`, for step-up.
    pub acr_values: &'a [String],
    /// Send `prompt=login`.
    pub prompt_login: bool,
    /// Optional `login_hint`.
    pub login_hint: Option<&'a str>,
}

/// Builds the authorization URL.
#[must_use]
pub fn authorization_url(r: &AuthRequest<'_>) -> String {
    let mut scopes: Vec<&str> = vec!["openid"];
    for s in r.scopes {
        if s != "openid" && !scopes.contains(&s.as_str()) {
            scopes.push(s);
        }
    }
    let mut q = form_urlencoded::Serializer::new(String::new());
    q.append_pair("response_type", "code")
        .append_pair("client_id", r.client_id)
        .append_pair("redirect_uri", r.redirect_uri)
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", r.state)
        .append_pair("nonce", r.nonce)
        .append_pair("code_challenge", &pkce_challenge(r.code_verifier))
        .append_pair("code_challenge_method", "S256");
    if let Some(m) = r.max_age_secs {
        q.append_pair("max_age", &m.to_string());
    }
    if !r.acr_values.is_empty() {
        q.append_pair("acr_values", &r.acr_values.join(" "));
    }
    if r.prompt_login {
        q.append_pair("prompt", "login");
    }
    if let Some(h) = r.login_hint {
        q.append_pair("login_hint", h);
    }
    let sep = if r.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    format!("{}{sep}{}", r.authorization_endpoint, q.finish())
}

/// Token endpoint client authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth<'a> {
    /// `client_secret_basic`.
    SecretBasic(&'a str),
    /// `private_key_jwt` assertion (already signed).
    PrivateKeyJwt(&'a str),
    /// Public client (PKCE only).
    None,
}

/// Builds the token request form body and optional `Authorization` header.
#[must_use]
pub fn token_request(
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    auth: ClientAuth<'_>,
) -> (String, Option<String>) {
    let mut q = form_urlencoded::Serializer::new(String::new());
    q.append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_verifier", code_verifier);
    let header = match auth {
        ClientAuth::SecretBasic(secret) => {
            let enc =
                |s: &str| -> String { form_urlencoded::byte_serialize(s.as_bytes()).collect() };
            let raw = zeroize::Zeroizing::new(format!("{}:{}", enc(client_id), enc(secret)));
            Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
            ))
        }
        ClientAuth::PrivateKeyJwt(assertion) => {
            q.append_pair("client_id", client_id)
                .append_pair(
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                )
                .append_pair("client_assertion", assertion);
            None
        }
        ClientAuth::None => {
            q.append_pair("client_id", client_id);
            None
        }
    };
    (q.finish(), header)
}

/// Builds a `private_key_jwt` client assertion signed with an ECDSA P-256
/// PKCS#8 key (`ES256`).
///
/// # Errors
///
/// An [`OidcError`] when the key cannot be used.
pub fn private_key_jwt(
    pkcs8_der: &[u8],
    client_id: &str,
    token_endpoint: &str,
    jti: &str,
    now: i64,
) -> Result<String, OidcError> {
    let rng = ring::rand::SystemRandom::new();
    let pair = signature::EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8_der,
        &rng,
    )
    .map_err(|_| fail("private_key_jwt key must be an ECDSA P-256 PKCS#8 key"))?;
    let header = B64URL.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
    let claims = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": token_endpoint,
        "jti": jti,
        "iat": now,
        "exp": now + 120,
    });
    let payload = B64URL.encode(claims.to_string().as_bytes());
    let input = format!("{header}.{payload}");
    let sig = pair
        .sign(&rng, input.as_bytes())
        .map_err(|_| fail("could not sign client assertion"))?;
    Ok(format!("{input}.{}", B64URL.encode(sig.as_ref())))
}

/// Reads a claim as a list of strings (a string, or an array of strings).
///
/// A top-level claim whose name is exactly `path` wins (so flat names with
/// dots, such as `https://idp.example.test/groups`, work). Otherwise a
/// dotted path (`realm_access.roles`) walks nested objects.
#[must_use]
pub fn claim_strings(claims: &serde_json::Map<String, Value>, path: &str) -> Vec<String> {
    let cur = claims.get(path).or_else(|| {
        let mut segs = path.split('.');
        let first = claims.get(segs.next()?);
        segs.fold(first, |cur, seg| cur.and_then(|v| v.get(seg)))
    });
    match cur {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// Pending authorization state stored server-side between the redirect and
/// the callback (never in the browser).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingAuth {
    /// Connection ID.
    pub connection_id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// PKCE verifier.
    pub code_verifier: String,
    /// Nonce.
    pub nonce: String,
    /// `max_age` requested.
    pub max_age_secs: Option<i64>,
    /// `acr_values` requested.
    pub acr_values: Vec<String>,
    /// Session to step up (when this is a step-up flow).
    pub step_up_session: Option<String>,
    /// SAML request ID (for SAML flows).
    pub saml_request_id: Option<String>,
    /// SHA-256 of the browser-binding cookie set when the flow started, so a
    /// callback cannot be replayed in another browser (login CSRF).
    pub browser_binding: String,
    /// Created at (Unix seconds).
    pub created_at: i64,
}

/// Parsed token response (only the fields used).
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    /// ID token.
    pub id_token: String,
}

/// Convenience: base64url SHA-256 over `data`, used for opaque state keys.
#[must_use]
pub fn b64url_sha256(data: &[u8]) -> String {
    B64URL.encode(sha2::Sha256::digest(data))
}

/// Parses claims from a set of `BTreeMap<String, Vec<String>>` (SAML style)
/// into a JSON map so one claim mapper serves both protocols.
#[must_use]
pub fn attributes_to_claims(
    attrs: &BTreeMap<String, Vec<String>>,
) -> serde_json::Map<String, Value> {
    attrs
        .iter()
        .map(|(k, v)| {
            let val = if v.len() == 1 {
                Value::String(v[0].clone())
            } else {
                Value::Array(v.iter().cloned().map(Value::String).collect())
            };
            (k.clone(), val)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::json;

    #[test]
    fn numeric_claims_outside_the_date_range_are_refused_before_arithmetic() {
        let claims = |v: Value| json!({ "t": v }).as_object().cloned().unwrap();
        for bad in [
            json!(i64::MIN),
            json!(-1),
            json!(i64::MAX),
            json!(1e300),
            json!("1"),
        ] {
            assert!(num_claim(&claims(bad.clone()), "t").is_err(), "{bad}");
        }
        assert_eq!(
            num_claim(&claims(json!(1_780_000_000)), "t").unwrap(),
            Some(1_780_000_000)
        );
        assert_eq!(num_claim(&claims(json!(1.5)), "t").unwrap(), Some(1));
        assert_eq!(num_claim(&claims(Value::Null), "t").unwrap(), None);
    }

    #[test]
    fn fragments_are_rejected_and_queries_kept() {
        assert!(https_host("https://idp.example.test/authorize#login").is_err());
        assert!(https_host("https://idp.example.test#x").is_err());
        assert_eq!(
            https_host("https://idp.example.test/authorize?tenant=a").unwrap(),
            "idp.example.test"
        );
    }

    #[test]
    fn claim_lookup_prefers_exact_flat_names_then_walks_paths() {
        let c = json!({
            "https://idp.example.test/groups": ["flat"],
            "realm_access": { "roles": ["nested"] },
            "a.b": "flat-ab",
            "a": { "b": "nested-ab" }
        });
        let c = c.as_object().unwrap();
        assert_eq!(
            claim_strings(c, "https://idp.example.test/groups"),
            vec!["flat"]
        );
        assert_eq!(claim_strings(c, "realm_access.roles"), vec!["nested"]);
        // Documented precedence: an exact top-level key wins over a path.
        assert_eq!(claim_strings(c, "a.b"), vec!["flat-ab"]);
        assert!(claim_strings(c, "missing.path").is_empty());
    }

    const ISS: &str = "https://idp.example.test/realms/palisade";
    const NOW: i64 = 1_780_000_000;

    struct Signer {
        pair: EcdsaKeyPair,
    }

    impl Signer {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            Self {
                pair: EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .unwrap(),
            }
        }
        fn jwk(&self, kid: &str) -> Jwk {
            let pt = self.pair.public_key().as_ref();
            Jwk {
                kty: "EC".to_owned(),
                kid: Some(kid.to_owned()),
                use_: Some("sig".to_owned()),
                alg: Some("ES256".to_owned()),
                n: None,
                e: None,
                crv: Some("P-256".to_owned()),
                x: Some(B64URL.encode(&pt[1..33])),
                y: Some(B64URL.encode(&pt[33..65])),
            }
        }
        fn sign(&self, header: &Value, claims: &Value) -> String {
            let input = format!(
                "{}.{}",
                B64URL.encode(header.to_string()),
                B64URL.encode(claims.to_string())
            );
            let sig = self
                .pair
                .sign(&SystemRandom::new(), input.as_bytes())
                .unwrap();
            format!("{input}.{}", B64URL.encode(sig.as_ref()))
        }
    }

    fn claims() -> Value {
        json!({
            "iss": ISS, "aud": "palisade", "sub": "u-1", "nonce": "n-1",
            "iat": NOW, "exp": NOW + 300, "auth_time": NOW - 10,
            "email": "ada@example.test", "groups": ["admins", "ops"],
            "realm_access": { "roles": ["auditor"] }
        })
    }

    fn expect() -> IdTokenExpectations<'static> {
        IdTokenExpectations {
            issuer: ISS,
            client_id: "palisade",
            nonce: "n-1",
            max_age_secs: None,
            acr_values: &[],
        }
    }

    #[test]
    fn valid_token_verifies_and_exposes_claims() {
        let s = Signer::new();
        let jwks = Jwks {
            keys: vec![s.jwk("k1")],
        };
        let t = s.sign(&json!({"alg":"ES256","kid":"k1"}), &claims());
        let got = validate_id_token(&t, &jwks, &expect(), NOW).unwrap();
        assert_eq!(got.sub, "u-1");
        assert_eq!(claim_strings(&got.claims, "groups"), vec!["admins", "ops"]);
        assert_eq!(
            claim_strings(&got.claims, "realm_access.roles"),
            vec!["auditor"]
        );
        assert_eq!(
            claim_strings(&got.claims, "email"),
            vec!["ada@example.test"]
        );
    }

    #[test]
    fn rejects_alg_none_hs256_and_header_keys() {
        let s = Signer::new();
        let jwks = Jwks {
            keys: vec![s.jwk("k1")],
        };
        let body = B64URL.encode(claims().to_string());
        let none = format!("{}.{body}.", B64URL.encode(r#"{"alg":"none"}"#));
        assert!(
            validate_id_token(&none, &jwks, &expect(), NOW)
                .unwrap_err()
                .0
                .contains("not allowed")
        );
        let hs = format!(
            "{}.{body}.AAAA",
            B64URL.encode(r#"{"alg":"HS256","kid":"k1"}"#)
        );
        assert!(validate_id_token(&hs, &jwks, &expect(), NOW).is_err());
        let jku = s.sign(
            &json!({"alg":"ES256","kid":"k1","jku":"https://evil.test/jwks"}),
            &claims(),
        );
        assert!(
            validate_id_token(&jku, &jwks, &expect(), NOW)
                .unwrap_err()
                .0
                .contains("embedded or remote")
        );
        let crit = s.sign(&json!({"alg":"ES256","kid":"k1","crit":["b64"]}), &claims());
        assert!(validate_id_token(&crit, &jwks, &expect(), NOW).is_err());
    }

    #[test]
    fn rejects_wrong_key_kid_issuer_audience_nonce_and_times() {
        let s = Signer::new();
        let other = Signer::new();
        let jwks = Jwks {
            keys: vec![s.jwk("k1")],
        };
        let h = json!({"alg":"ES256","kid":"k1"});

        let forged = other.sign(&h, &claims());
        assert!(validate_id_token(&forged, &jwks, &expect(), NOW).is_err());
        let unknown_kid = s.sign(&json!({"alg":"ES256","kid":"k9"}), &claims());
        assert!(validate_id_token(&unknown_kid, &jwks, &expect(), NOW).is_err());

        for (k, v) in [
            ("iss", json!("https://evil.test")),
            ("aud", json!("other-client")),
            ("aud", json!(["palisade", "other"])),
            ("azp", json!("other")),
            ("nonce", json!("n-2")),
            ("exp", json!(NOW - 61)),
            ("iat", json!(NOW + 120)),
            ("iat", json!(NOW - 3600)),
            ("nbf", json!(NOW + 120)),
            ("sub", json!("")),
        ] {
            let mut c = claims();
            c[k] = v.clone();
            let t = s.sign(&h, &c);
            assert!(
                validate_id_token(&t, &jwks, &expect(), NOW).is_err(),
                "{k}={v}"
            );
        }
        let mut c = claims();
        c.as_object_mut().unwrap().remove("nonce");
        assert!(validate_id_token(&s.sign(&h, &c), &jwks, &expect(), NOW).is_err());

        // Within the 60 s skew is accepted.
        let mut c = claims();
        c["exp"] = json!(NOW - 30);
        assert!(validate_id_token(&s.sign(&h, &c), &jwks, &expect(), NOW).is_ok());
        // Tampered payload breaks the signature.
        let t = s.sign(&h, &claims());
        let mut parts: Vec<&str> = t.split('.').collect();
        let mut c = claims();
        c["sub"] = json!("admin");
        let evil = B64URL.encode(c.to_string());
        parts[1] = &evil;
        assert!(validate_id_token(&parts.join("."), &jwks, &expect(), NOW).is_err());
    }

    #[test]
    fn step_up_max_age_and_acr_are_enforced() {
        let s = Signer::new();
        let jwks = Jwks {
            keys: vec![s.jwk("k1")],
        };
        let h = json!({"alg":"ES256","kid":"k1"});
        let acr = vec!["urn:mfa".to_owned()];
        let mut e = expect();
        e.max_age_secs = Some(0);
        // auth_time NOW-10 is within max_age 0 + 60 s skew.
        assert!(validate_id_token(&s.sign(&h, &claims()), &jwks, &e, NOW).is_ok());
        let mut c = claims();
        c["auth_time"] = json!(NOW - 600);
        assert!(validate_id_token(&s.sign(&h, &c), &jwks, &e, NOW).is_err());
        let mut c = claims();
        c.as_object_mut().unwrap().remove("auth_time");
        assert!(validate_id_token(&s.sign(&h, &c), &jwks, &e, NOW).is_err());

        let mut e = expect();
        e.acr_values = &acr;
        assert!(validate_id_token(&s.sign(&h, &claims()), &jwks, &e, NOW).is_err());
        let mut c = claims();
        c["acr"] = json!("urn:mfa");
        assert_eq!(
            validate_id_token(&s.sign(&h, &c), &jwks, &e, NOW)
                .unwrap()
                .acr
                .as_deref(),
            Some("urn:mfa")
        );
    }

    #[test]
    fn discovery_issuer_is_pinned_and_endpoints_must_be_https_on_issuer_domain() {
        let good = ProviderMetadata {
            issuer: ISS.to_owned(),
            authorization_endpoint: format!("{ISS}/protocol/openid-connect/auth"),
            token_endpoint: format!("{ISS}/protocol/openid-connect/token"),
            jwks_uri: "https://keys.example.test/certs".to_owned(),
            end_session_endpoint: None,
            code_challenge_methods_supported: vec!["plain".to_owned(), "S256".to_owned()],
        };
        assert!(good.validate(ISS).is_ok());
        assert!(
            good.validate("https://idp.example.test/realms/other")
                .is_err()
        );
        let mut bad = good.clone();
        bad.token_endpoint = "http://idp.example.test/token".to_owned();
        assert!(bad.validate(ISS).is_err());
        let mut bad = good.clone();
        bad.jwks_uri = "https://evil.test/certs".to_owned();
        assert!(bad.validate(ISS).is_err());
        let mut bad = good.clone();
        bad.jwks_uri = "https://user@idp.example.test/certs".to_owned();
        assert!(bad.validate(ISS).is_err());
        let mut bad = good;
        bad.code_challenge_methods_supported = vec!["plain".to_owned()];
        assert!(bad.validate(ISS).is_err());

        // Multi-label public suffixes and IPv4 literals must not widen same_site.
        assert!(!same_site("evil.com.au", "acme.com.au"));
        assert!(!same_site("evil.co.uk", "acme.co.uk"));
        assert!(!same_site("evil.org.uk", "acme.org.uk"));
        assert!(!same_site("other.gov.au", "agency.gov.au"));
        assert!(!same_site("other.nsw.gov.au", "agency.nsw.gov.au"));
        assert!(!same_site("203.51.100.1", "198.51.100.1"));
        assert!(!same_site("51.100.1", "198.51.100.1"));
        assert!(same_site("198.51.100.1", "198.51.100.1"));
        assert!(same_site("keys.acme.com.au", "acme.com.au"));
        assert!(same_site("keys.acme.com.au", "idp.acme.com.au"));
        assert!(same_site("keys.acme.co.uk", "idp.acme.co.uk"));
    }

    #[test]
    fn authorization_url_carries_pkce_state_nonce_and_step_up() {
        let scopes = vec!["email".to_owned(), "groups".to_owned()];
        let acr = vec!["urn:mfa".to_owned()];
        let url = authorization_url(&AuthRequest {
            authorization_endpoint: "https://idp.example.test/auth",
            client_id: "palisade",
            redirect_uri: "https://palisade.example.test/cb",
            scopes: &scopes,
            state: "st",
            nonce: "nn",
            code_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            max_age_secs: Some(0),
            acr_values: &acr,
            prompt_login: true,
            login_hint: Some("ada@example.test"),
        });
        let q: BTreeMap<String, String> =
            form_urlencoded::parse(url.split_once('?').unwrap().1.as_bytes())
                .into_owned()
                .collect();
        // RFC 7636 appendix B test vector.
        assert_eq!(
            q["code_challenge"],
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["scope"], "openid email groups");
        assert_eq!(q["prompt"], "login");
        assert_eq!(q["max_age"], "0");
        assert_eq!(q["acr_values"], "urn:mfa");
        assert_eq!(q["state"], "st");
        assert_eq!(q["nonce"], "nn");
    }

    #[test]
    fn token_request_variants() {
        let (body, hdr) = token_request(
            "c id",
            "code1",
            "https://cb",
            "v",
            ClientAuth::SecretBasic("s:cr&t"),
        );
        assert!(hdr.unwrap().starts_with("Basic "));
        assert!(!body.contains("client_secret"));
        assert!(body.contains("code_verifier=v"));
        let (body, hdr) = token_request(
            "cid",
            "code1",
            "https://cb",
            "v",
            ClientAuth::PrivateKeyJwt("a.b.c"),
        );
        assert!(hdr.is_none());
        assert!(body.contains("client_assertion=a.b.c"));
    }

    #[test]
    fn private_key_jwt_is_verifiable() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let jwt = private_key_jwt(pkcs8.as_ref(), "cid", "https://idp/token", "j1", NOW).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_FIXED,
            pair.public_key().as_ref(),
        )
        .verify(input.as_bytes(), &B64URL.decode(sig).unwrap())
        .unwrap();
        assert!(private_key_jwt(b"junk", "cid", "aud", "j", NOW).is_err());
    }
}
