//! The audit trail and integrity of report generation.
//!
//! Every generation writes `admin.report.generated` with the report id,
//! parameters, hash and recipients ([`generated_record`]). Rendered
//! artefacts get a detached Ed25519 signature over their SHA-256
//! ([`sign_artefact`]); [`verify_artefact`] is what `pal report verify`
//! runs, and it fails for any change to the file.

use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::ReportError;
use super::delivery::{Format, Recipient};
use super::render::{Report, hex};
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};

/// The audit action for a generated report.
pub const ACTION: &str = "admin.report.generated";

/// The domain separator signed with every artefact digest.
const SIGNATURE_CONTEXT: &[u8] = b"palisade.report-signature.v1\0";

/// Who asked for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Requester {
    /// A console user, interactively.
    User {
        /// The user's id.
        id: String,
        /// The user's display name.
        display: String,
        /// The request id.
        request_id: String,
    },
    /// A schedule.
    Schedule {
        /// The schedule's id.
        id: String,
    },
}

/// The audit record for one generation.
#[must_use]
pub fn generated_record(
    report: &Report,
    formats: &[Format],
    recipients: &[Recipient],
    requester: &Requester,
) -> NewAuditRecord {
    let (actor_id, actor_kind, actor_display, auth_method, channel, request_id) = match requester {
        Requester::User {
            id,
            display,
            request_id,
        } => (
            id.clone(),
            ActorKind::User,
            display.clone(),
            AuthMethod::Token,
            AuditChannel::Console,
            request_id.clone(),
        ),
        Requester::Schedule { id } => (
            format!("schedule:{id}"),
            ActorKind::SystemJob,
            "Report scheduler".to_owned(),
            AuthMethod::System,
            AuditChannel::Job,
            format!("report-schedule-{id}"),
        ),
    };
    NewAuditRecord {
        tenant_id: report.tenant.0,
        on_behalf_of_tenant: None,
        actor_id,
        actor_kind,
        actor_display,
        auth_method,
        session_id: None,
        source_ip: String::new(),
        user_agent: String::new(),
        channel,
        action: ACTION.to_owned(),
        category: AuditCategory::Export,
        outcome: AuditOutcome::Success,
        severity: AuditSeverity::Info,
        target_type: "report".to_owned(),
        target_id: report.report_id.to_string(),
        target_display: report.name.clone(),
        before: None,
        after: Some(json!({
            "report_id": report.report_id.to_string(),
            "name": report.name,
            "parameters": report.parameters,
            "time_zone": report.time_zone,
            "locale": report.locale,
            "window": report.window,
            "report_hash": report.hash,
            "formats": formats,
            "recipients": recipients,
        })),
        reason: None,
        ticket_ref: None,
        request_id,
        correlation_id: Some(report.report_id.to_string()),
    }
}

/// A detached signature for one artefact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedSignature {
    /// Always `palisade.report-signature.v1`.
    pub format: String,
    /// The artefact's SHA-256, lowercase hex.
    pub sha256: String,
    /// The Ed25519 signature over the context and the digest, lowercase hex.
    pub signature: String,
}

/// Signs an artefact with the server's report signing key.
#[must_use]
pub fn sign_artefact(key: &Ed25519KeyPair, artefact: &[u8]) -> DetachedSignature {
    let digest = Sha256::digest(artefact);
    let mut message = SIGNATURE_CONTEXT.to_vec();
    message.extend_from_slice(&digest);
    DetachedSignature {
        format: "palisade.report-signature.v1".to_owned(),
        sha256: hex(&digest),
        signature: hex(key.sign(&message).as_ref()),
    }
}

/// Checks an artefact against its detached signature and the server's
/// public key.
///
/// # Errors
///
/// [`ReportError::Invalid`] when the artefact was changed or the signature
/// is not the key's.
pub fn verify_artefact(
    public_key: &[u8],
    artefact: &[u8],
    signature: &DetachedSignature,
) -> Result<(), ReportError> {
    let fail = || ReportError::Invalid("report signature does not verify".into());
    if signature.format != "palisade.report-signature.v1" {
        return Err(fail());
    }
    let digest = Sha256::digest(artefact);
    if hex(&digest) != signature.sha256 {
        return Err(ReportError::Invalid(
            "report file has been modified since it was signed".into(),
        ));
    }
    let raw = unhex(&signature.signature).ok_or_else(fail)?;
    let mut message = SIGNATURE_CONTEXT.to_vec();
    message.extend_from_slice(&digest);
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&message, &raw)
        .map_err(|_| fail())
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}
