//! Endpoint compliance probes (#210).
//!
//! Read-only checks of the effective configuration of controls that
//! Palisade does not enforce but can verify: UAC, PowerShell logging and
//! language mode, legacy components, virtualisation-based protections,
//! LSA protection, credential isolation, Secure Boot, the OS
//! attack-surface-reduction rules, per-user office suite macro settings,
//! local Administrators membership and the security audit subcategories
//! assessors check (Essential Eight / ISM).
//!
//! Every probe implements [`ComplianceProbe`] and reads the device only
//! through the traits in [`ProbeContext`] ([`Registry`], [`IdentityProvider`]
//! and [`AuditSubcategoryReader`]), so the whole catalogue runs against
//! mocks on every OS. Most probes are data ([`registry::RegistryProbe`]):
//! a registry path, a value name and the value the control expects, so a
//! new check needs no new code. Each result names the exact source it was
//! read from, so the evidence shows *how* a value was obtained.
//!
//! [`subsystem::ComplianceSubsystem`] runs the catalogue at agent start,
//! every [`DEFAULT_INTERVAL_HOURS`] hours (configurable) and on demand, and
//! offers one `compliance.probe.result` event per result to the event
//! pipeline. The pipeline hash-chains the events and uploads them over the
//! device-authenticated channel, which is what binds them to the agent.

#![forbid(unsafe_code)]

use palisade_core::platform::{IdentityProvider, Registry};
use palisade_proto::events::{
    Description, Event, EventType, JsonValue, Name, Outcome, Probe, ProbeStatus, Sid, Timestamp,
    Token, User,
};
use serde::Serialize;

pub mod audit;
pub mod identity;
pub mod registry;
pub mod subsystem;

#[cfg(test)]
mod tests;

pub use audit::{AuditFlags, AuditSubcategoryReader};

/// Default hours between scheduled probe runs (#210: every 12 h).
pub const DEFAULT_INTERVAL_HOURS: u32 = 12;

/// The longest allowed interval between scheduled probe runs (one week).
pub const MAX_INTERVAL_HOURS: u32 = 168;

/// What a probe reads the device through.
#[derive(Clone, Copy)]
pub struct ProbeContext<'a> {
    /// Registry reads (machine hive and loaded user hives).
    pub registry: &'a dyn Registry,
    /// Local group membership and account names.
    pub identity: &'a dyn IdentityProvider,
    /// The system audit policy.
    pub audit: &'a dyn AuditSubcategoryReader,
}

impl std::fmt::Debug for ProbeContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeContext").finish_non_exhaustive()
    }
}

/// One read-only compliance check.
pub trait ComplianceProbe: Send + Sync {
    /// The probe's stable ID, a lowercase token such as
    /// `powershell_script_block_logging`.
    fn id(&self) -> &str;

    /// Reads the device and reports one result, or one per user SID for a
    /// per-user probe.
    fn collect(&self, ctx: &ProbeContext<'_>) -> Vec<ProbeResult>;
}

/// The result of one probe, for one device or one user.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProbeResult {
    /// The probe's stable ID.
    pub id: String,
    /// What the probe checks.
    pub description: String,
    /// The ISM controls it evidences, such as `ISM-1623`.
    pub ism_ids: Vec<String>,
    /// The result.
    pub status: ProbeStatus,
    /// What was found, keyed by the exact source (such as a registry value).
    pub observed: serde_json::Map<String, serde_json::Value>,
    /// What the control expects.
    pub expected: serde_json::Value,
    /// Where and how the values were read.
    pub source: String,
    /// The user the result is for, for a per-user probe.
    pub user_sid: Option<String>,
    /// Why the probe could not run or does not apply, when it did not pass
    /// or fail.
    pub note: Option<String>,
}

impl ProbeResult {
    /// The `compliance.probe.result` event for this result, at `ts`. `None`
    /// if a field does not fit the event schema.
    #[must_use]
    pub fn to_event(&self, ts: Timestamp) -> Option<Event> {
        let outcome = match self.status {
            ProbeStatus::Error => Outcome::Failed,
            _ => Outcome::Info,
        };
        let mut event = crate::pipeline::core::new_event(
            EventType::ComplianceProbeResult,
            outcome,
            "probe",
            EventType::ComplianceProbeResult.description(),
            ts,
        )?;
        let mut detail = self.description.clone();
        if let Some(note) = &self.note {
            detail.push(' ');
            detail.push_str(note);
        }
        detail.push_str(" Source: ");
        detail.push_str(&self.source);
        event.probe = Some(Probe {
            id: Some(self.id.parse::<Token>().ok()?),
            name: Name::new(self.id.replace('_', " ")).ok(),
            control: (!self.ism_ids.is_empty())
                .then(|| Name::new(self.ism_ids.join(", ")).ok())
                .flatten(),
            status: Some(self.status),
            expected: JsonValue::new(self.expected.clone()).ok(),
            observed: JsonValue::new(serde_json::Value::Object(self.observed.clone())).ok(),
            detail: Description::new(clip(&detail, 1024)).ok(),
        });
        event.user = self
            .user_sid
            .as_deref()
            .and_then(|s| s.parse::<Sid>().ok())
            .map(|sid| User {
                sid: Some(sid),
                ..User::default()
            });
        Some(event)
    }
}

/// `text` cut to at most `max` characters.
fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => text[..at].to_owned(),
        None => text.to_owned(),
    }
}

/// The probes Palisade ships, in a stable order.
#[must_use]
pub fn builtin_probes() -> Vec<Box<dyn ComplianceProbe>> {
    let mut probes: Vec<Box<dyn ComplianceProbe>> = registry::catalogue()
        .into_iter()
        .map(|p| Box::new(p) as Box<dyn ComplianceProbe>)
        .collect();
    probes.push(Box::new(identity::LocalAdministratorsProbe));
    probes.extend(
        audit::catalogue()
            .into_iter()
            .map(|p| Box::new(p) as Box<dyn ComplianceProbe>),
    );
    probes
}

/// Runs every probe in `probes` against `ctx`.
#[must_use]
pub fn run_all(probes: &[Box<dyn ComplianceProbe>], ctx: &ProbeContext<'_>) -> Vec<ProbeResult> {
    probes.iter().flat_map(|p| p.collect(ctx)).collect()
}
