//! Agent-side elevation prompt verification, MFA clients, nonce-bound IPC
//! envelopes, in-memory suppression cache, lockout enforcement, and audit
//! records (#156).
//!
//! Security boundary: the agent **never** trusts a tray "approved" reply on its
//! own. Every credential, offline TOTP code, OIDC ID-token claim set, and
//! RADIUS `Access-Accept` packet is verified inside the privileged agent before
//! an elevated token is minted.

#![forbid(unsafe_code)]

pub mod oidc;
pub mod radius;
pub mod session;
pub mod totp;

#[cfg(test)]
mod tests;

pub use oidc::{
    AudienceClaim, IdTokenClaims, JwtHeader, OidcAuthRequestParams, OidcError,
    OidcValidationPolicy, PkcePair, VerifiedOidcIdentity, build_authorization_url,
    build_loopback_redirect_uri, decode_jwt_payload, validate_id_token_claims, verify_pkce,
};
pub use radius::{
    MSCHAPV2_VENDOR_ID, MsChapV2Attributes, RADIUS_HEADER_LEN, RADIUS_MAX_PACKET_LEN,
    RadiusAttribute, RadiusAttributeType, RadiusCode, RadiusError, RadiusPacket,
    build_mschapv2_access_request, build_pap_access_request, compute_response_authenticator,
    decode_packet, deobfuscate_pap_password, encode_packet, obfuscate_pap_password,
    verify_response_packet,
};
pub use session::{
    DEFAULT_LOCKOUT_COOLDOWN_SECS, DEFAULT_LOCKOUT_MAX_FAILURES, DEFAULT_LOCKOUT_WINDOW_SECS,
    ElevationPromptSessionManager, IpcSigningKey, LockoutConfig, LockoutEvent, LockoutStatus,
    LockoutTracker, MfaAuditContext, PromptAuditOutcome, PromptAuditRecord, PromptButtonChoice,
    PromptCompletion, SessionError, SignedPromptRequest, SignedPromptResponse, SuppressionCache,
    SuppressionKey,
};
pub use totp::{TotpConfig, TotpError, TotpSecret, TotpVerification, generate_code, verify_code};

/// Constant-time byte-slice comparison (does not short-circuit on mismatch).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
