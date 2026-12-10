//! The restrict-administrative-privileges evidence report (#218).
//!
//! [`build`] gathers every section an assessor asks for: the elevation log
//! with approval linkage, JIT statistics, session-wide elevations, local
//! Administrators per host with change history, privileged account hygiene,
//! audit policy readiness, platform protections, privilege monitoring, the
//! evaluator outcomes and a manual attestation slot for every control
//! Palisade cannot observe.
//!
//! The body is deterministic: every list is sorted and every map is ordered,
//! so the same snapshot always gives the same bytes. [`seal`] attaches the
//! SHA-256 of the canonical JSON body and an HMAC-SHA256 of that digest under
//! a server-held key; changing any byte fails [`verify`].
//! [`render_summary`] prints the text summary.

use std::fmt::Write as _;

use palisade_proto::events::{Sha256Hex, Timestamp};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::demo::JitDemoEvidence;
use super::{
    AccountRow, Attestation, ElevationFilter, ElevationRow, HostAdminRow, HostAuditRow,
    HostProtectionRow, JitSummary, PrivilegeOpsRow, RapConfig, RapSnapshot, SessionWideElevation,
    account_rows, elevation_log, evaluate_all, host_admin_rows, host_audit_rows,
    host_protection_rows, jit_summary, privilege_monitoring, session_wide_elevations,
};
use crate::compliance::{ControlResult, Outcome};

/// The report format version.
pub const REPORT_VERSION: u32 = 1;

/// The HMAC algorithm label recorded in the seal.
pub const SEAL_ALGORITHM: &str = "hmac-sha256";

/// A control that needs a manual attestation, and the attestation if made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationSlot {
    /// The control ID.
    pub control: String,
    /// The control title.
    pub title: String,
    /// The attestation, if one was made.
    pub attestation: Option<Attestation>,
}

/// The report body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBody {
    /// [`REPORT_VERSION`].
    pub version: u32,
    /// The time the report is for.
    pub generated_at: Timestamp,
    /// The start of the reporting window.
    pub window_start: Timestamp,
    /// The configuration used.
    pub config: RapConfig,
    /// Every evaluator's outcome.
    pub results: Vec<ControlResult>,
    /// The elevation log.
    pub elevations: Vec<ElevationRow>,
    /// JIT statistics.
    pub jit: JitSummary,
    /// Session-wide elevations, each labelled as not meeting the intent.
    pub session_wide: Vec<SessionWideElevation>,
    /// Local Administrators, per host.
    pub local_admins: Vec<HostAdminRow>,
    /// Privileged account hygiene.
    pub accounts: Vec<AccountRow>,
    /// When the directory was last synced.
    pub directory_synced_at: Option<Timestamp>,
    /// Audit policy readiness, per host.
    pub audit_policy: Vec<HostAuditRow>,
    /// Platform protections, per host.
    pub protections: Vec<HostProtectionRow>,
    /// Privileged operations by elevated applications.
    pub privilege_monitoring: Vec<PrivilegeOpsRow>,
    /// Manual attestation slots.
    pub attestation_slots: Vec<AttestationSlot>,
    /// The guided JIT demo evidence, if recorded.
    pub jit_demo: Option<JitDemoEvidence>,
}

/// Builds the report body from `snapshot`.
#[must_use]
pub fn build(
    snapshot: &RapSnapshot,
    config: &RapConfig,
    jit_demo: Option<JitDemoEvidence>,
) -> ReportBody {
    let results = evaluate_all(snapshot, config);
    let mut attestation_slots: Vec<AttestationSlot> = results
        .iter()
        .filter(|r| r.outcome == Outcome::NoVisibility)
        .flat_map(|r| {
            r.controls.iter().map(|c| AttestationSlot {
                control: c.clone(),
                title: r.title.clone(),
                attestation: snapshot.attestations.get(c).cloned(),
            })
        })
        .collect();
    attestation_slots.sort_by(|a, b| a.control.cmp(&b.control));
    attestation_slots.dedup_by(|a, b| a.control == b.control);
    ReportBody {
        version: REPORT_VERSION,
        generated_at: snapshot.now,
        window_start: snapshot.window_start,
        config: config.clone(),
        results,
        elevations: elevation_log(snapshot, &ElevationFilter::default()),
        jit: jit_summary(snapshot, config),
        session_wide: session_wide_elevations(snapshot, config),
        local_admins: host_admin_rows(snapshot, config),
        accounts: account_rows(snapshot, config),
        directory_synced_at: snapshot.directory.as_ref().map(|d| d.synced_at),
        audit_policy: host_audit_rows(snapshot),
        protections: host_protection_rows(snapshot),
        privilege_monitoring: privilege_monitoring(snapshot),
        attestation_slots,
        jit_demo,
    }
}

/// The seal over a [`ReportBody`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seal {
    /// [`SEAL_ALGORITHM`].
    pub algorithm: String,
    /// The ID of the key that sealed it.
    pub key_id: String,
    /// The SHA-256 of the body's canonical JSON.
    pub body_sha256: Sha256Hex,
    /// The HMAC of `body_sha256`, hex encoded.
    pub mac: String,
}

/// A sealed report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceReport {
    /// The body.
    pub body: ReportBody,
    /// Its seal.
    pub seal: Seal,
}

/// Why a report failed to seal or verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The body did not serialise.
    Encode,
    /// The algorithm or key ID is not the one expected.
    Algorithm,
    /// The body does not hash to the sealed digest.
    Digest,
    /// The MAC does not verify under the key.
    Mac,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Encode => "the report body did not serialise",
            Self::Algorithm => "the seal algorithm or key is not the one expected",
            Self::Digest => "the report body does not match the sealed digest",
            Self::Mac => "the seal MAC does not verify",
        })
    }
}

impl std::error::Error for SealError {}

/// The key that seals reports.
pub struct SealKey {
    id: String,
    key: hmac::Key,
}

impl SealKey {
    /// A key with ID `id` from `secret`.
    #[must_use]
    pub fn new(id: &str, secret: &[u8]) -> Self {
        Self {
            id: id.to_owned(),
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        }
    }
}

impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|p| u8::from_str_radix(p, 16).ok()))
        .collect()
}

/// The canonical JSON of a body: compact, struct fields in declaration
/// order, maps ordered.
///
/// # Errors
///
/// The body did not serialise.
pub fn canonical_json(body: &ReportBody) -> Result<Vec<u8>, SealError> {
    serde_json::to_vec(body).map_err(|_| SealError::Encode)
}

/// The SHA-256 of the body's canonical JSON.
///
/// # Errors
///
/// The body did not serialise.
pub fn digest(body: &ReportBody) -> Result<Sha256Hex, SealError> {
    Ok(Sha256Hex::from_bytes(
        Sha256::digest(canonical_json(body)?).into(),
    ))
}

/// Seals `body` under `key`.
///
/// # Errors
///
/// The body did not serialise.
pub fn seal(body: ReportBody, key: &SealKey) -> Result<EvidenceReport, SealError> {
    let d = digest(&body)?;
    let mac = hmac::sign(&key.key, d.as_bytes());
    Ok(EvidenceReport {
        body,
        seal: Seal {
            algorithm: SEAL_ALGORITHM.to_owned(),
            key_id: key.id.clone(),
            body_sha256: d,
            mac: hex(mac.as_ref()),
        },
    })
}

/// Verifies `report`'s seal under `key`.
///
/// # Errors
///
/// The body or seal was changed after sealing, or it was sealed under
/// another key.
pub fn verify(report: &EvidenceReport, key: &SealKey) -> Result<(), SealError> {
    let s = &report.seal;
    if s.algorithm != SEAL_ALGORITHM || s.key_id != key.id {
        return Err(SealError::Algorithm);
    }
    let d = digest(&report.body)?;
    if d != s.body_sha256 {
        return Err(SealError::Digest);
    }
    let mac = unhex(&s.mac).ok_or(SealError::Mac)?;
    hmac::verify(&key.key, d.as_bytes(), &mac).map_err(|_| SealError::Mac)
}

/// Renders the text summary of a sealed report.
#[must_use]
pub fn render_summary(report: &EvidenceReport) -> String {
    let b = &report.body;
    let mut out = String::new();
    let _ = writeln!(out, "Restrict administrative privileges evidence report");
    let _ = writeln!(out, "Window: {} to {}", b.window_start, b.generated_at);
    let _ = writeln!(
        out,
        "Integrity: sha256 {} ({} key {})",
        report.seal.body_sha256, report.seal.algorithm, report.seal.key_id
    );

    let _ = writeln!(out, "\nControls");
    for r in &b.results {
        let _ = writeln!(
            out,
            "  [{}] {}: {}",
            r.outcome.label(),
            r.controls.join(", "),
            r.title
        );
        for reason in &r.reasons {
            let _ = writeln!(out, "      - {reason}");
        }
    }

    let j = &b.jit;
    let _ = writeln!(out, "\nJust-in-time administration");
    let _ = writeln!(
        out,
        "  {} elevations; {} per-process, {} session-wide; {} time-boxed, {} approved, {} auto-expired, {} all three",
        j.total,
        j.per_process,
        j.session_wide,
        j.time_boxed,
        j.approved,
        j.auto_expired,
        j.jit_complete
    );
    if let (Some(m), Some(x)) = (j.median_duration_seconds, j.max_duration_seconds) {
        let _ = writeln!(out, "  duration: median {m} s, maximum {x} s");
    }
    for s in &b.session_wide {
        let _ = writeln!(
            out,
            "  ! {} on {} at {}: {}",
            s.member, s.host, s.started_at, s.label
        );
    }

    let _ = writeln!(out, "\nElevation log ({} rows)", b.elevations.len());
    for e in &b.elevations {
        let _ = writeln!(
            out,
            "  {} {} {} {} {} approver={} ticket={}{}",
            e.at,
            e.host,
            e.user,
            e.method,
            e.app.path,
            e.approver.as_deref().unwrap_or("-"),
            e.ticket.as_deref().unwrap_or("-"),
            if e.flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", e.flags.join("; "))
            }
        );
    }

    let _ = writeln!(out, "\nLocal Administrators");
    for h in &b.local_admins {
        let members = h.members.as_ref().map_or_else(
            || "not probed".to_owned(),
            |m| {
                m.iter()
                    .map(|x| {
                        if x.enabled {
                            x.name.clone()
                        } else {
                            format!("{} (disabled)", x.name)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        );
        let _ = writeln!(out, "  {}: {members}", h.host);
    }

    let _ = writeln!(out, "\nPrivileged accounts");
    for a in &b.accounts {
        let flags = if a.is_lure {
            "credential lure (excluded)".to_owned()
        } else if a.flags.is_empty() {
            "ok".to_owned()
        } else {
            a.flags
                .iter()
                .map(|f| f.label())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(out, "  {}: {flags}", a.account);
    }

    if !b.attestation_slots.is_empty() {
        let _ = writeln!(out, "\nManual attestation");
        for s in &b.attestation_slots {
            let state = s.attestation.as_ref().map_or_else(
                || "awaiting attestation".to_owned(),
                |a| format!("attested by {} at {}", a.attested_by, a.attested_at),
            );
            let _ = writeln!(out, "  {} ({}): {state}", s.control, s.title);
        }
    }

    if let Some(d) = &b.jit_demo {
        let _ = writeln!(
            out,
            "\nJIT demo: {} on {}, sha256 {}",
            d.body.application, d.body.host, d.body_sha256
        );
        for s in &d.body.steps {
            let _ = writeln!(
                out,
                "  {:?} at {} by {} ({}): {}",
                s.step, s.at, s.actor, s.evidence_id, s.detail
            );
        }
    }
    out
}
