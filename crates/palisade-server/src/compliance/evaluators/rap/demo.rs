//! The guided JIT demo for assessors (ISM-1649): request → approve → run →
//! expire, recorded as evidence.
//!
//! The assessor watches an operator request elevation for one application,
//! an approver approve it, the application run elevated, and the grant
//! expire on its own. [`JitDemo`] records each step as it happens and checks
//! the order and the time box; [`JitDemo::finish`] returns a
//! [`JitDemoEvidence`] that carries a SHA-256 digest of its body.
//!
//! Times are passed in, so the demo is deterministic in tests.

use palisade_proto::events::{Sha256Hex, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::ElevationMethod;
use super::ElevationScope;

/// The steps, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DemoStep {
    /// The user asked for elevation.
    Request,
    /// An approver approved it.
    Approve,
    /// The application ran elevated.
    Run,
    /// The grant expired.
    Expire,
}

impl DemoStep {
    /// The assessor-facing instruction for the step.
    #[must_use]
    pub const fn instruction(self) -> &'static str {
        match self {
            Self::Request => {
                "As a standard user, request just-in-time elevation for one application, with a justification and ticket."
            }
            Self::Approve => {
                "As a different, authorised approver, approve the request with a time box."
            }
            Self::Run => {
                "As the user, run the application; confirm only it runs elevated and the session does not."
            }
            Self::Expire => {
                "Wait for the time box to end; confirm the grant expires without manual revocation."
            }
        }
    }
}

/// The ordered steps of the script.
pub const SCRIPT: [DemoStep; 4] = [
    DemoStep::Request,
    DemoStep::Approve,
    DemoStep::Run,
    DemoStep::Expire,
];

/// One recorded step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemoRecord {
    /// The step.
    pub step: DemoStep,
    /// When it happened.
    pub at: Timestamp,
    /// Who did it.
    pub actor: String,
    /// The event or record ID that evidences it.
    pub evidence_id: String,
    /// What was observed.
    pub detail: String,
}

/// Why a step was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemoError {
    /// The step is not the next one in the script.
    OutOfOrder {
        /// The step expected.
        expected: Option<DemoStep>,
        /// The step given.
        got: DemoStep,
    },
    /// The step is earlier than the previous one.
    TimeWentBackwards(DemoStep),
    /// The requester approved their own request.
    SelfApproved,
    /// The approval had no time box.
    NoTimeBox,
    /// The run was not a per-process JIT elevation.
    NotPerProcessJit,
    /// The grant ended before its time box.
    EndedEarly,
    /// The demo is not finished.
    Incomplete(DemoStep),
}

impl std::fmt::Display for DemoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutOfOrder { expected, got } => {
                write!(f, "expected the {expected:?} step, got {got:?}")
            }
            Self::TimeWentBackwards(s) => {
                write!(f, "the {s:?} step is earlier than the step before it")
            }
            Self::SelfApproved => f.write_str("the requester cannot approve their own request"),
            Self::NoTimeBox => f.write_str("the approval has no time box"),
            Self::NotPerProcessJit => f.write_str("the run must be a per-process JIT elevation"),
            Self::EndedEarly => {
                f.write_str("the grant ended before its time box; that is revocation, not expiry")
            }
            Self::Incomplete(s) => write!(f, "the demo stopped before the {s:?} step"),
        }
    }
}

impl std::error::Error for DemoError {}

/// A demo in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JitDemo {
    host: String,
    application: String,
    requester: Option<String>,
    duration_seconds: Option<u64>,
    records: Vec<DemoRecord>,
}

impl JitDemo {
    /// Starts a demo for `application` on `host`.
    #[must_use]
    pub fn new(host: &str, application: &str) -> Self {
        Self {
            host: host.to_owned(),
            application: application.to_owned(),
            requester: None,
            duration_seconds: None,
            records: Vec::new(),
        }
    }

    /// The next step, or `None` when the script is done.
    #[must_use]
    pub fn next_step(&self) -> Option<DemoStep> {
        SCRIPT.get(self.records.len()).copied()
    }

    fn push(&mut self, record: DemoRecord) -> Result<(), DemoError> {
        let expected = self.next_step();
        if expected != Some(record.step) {
            return Err(DemoError::OutOfOrder {
                expected,
                got: record.step,
            });
        }
        if self.records.last().is_some_and(|p| p.at > record.at) {
            return Err(DemoError::TimeWentBackwards(record.step));
        }
        self.records.push(record);
        Ok(())
    }

    /// Records the request.
    pub fn request(
        &mut self,
        at: Timestamp,
        user: &str,
        request_id: &str,
        justification: &str,
    ) -> Result<(), DemoError> {
        self.push(DemoRecord {
            step: DemoStep::Request,
            at,
            actor: user.to_owned(),
            evidence_id: request_id.to_owned(),
            detail: format!("justification: {justification}"),
        })?;
        self.requester = Some(user.to_owned());
        Ok(())
    }

    /// Records the approval, with its time box.
    pub fn approve(
        &mut self,
        at: Timestamp,
        approver: &str,
        ticket: &str,
        duration_seconds: Option<u64>,
    ) -> Result<(), DemoError> {
        if self
            .requester
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case(approver))
        {
            return Err(DemoError::SelfApproved);
        }
        let Some(duration) = duration_seconds else {
            return Err(DemoError::NoTimeBox);
        };
        self.push(DemoRecord {
            step: DemoStep::Approve,
            at,
            actor: approver.to_owned(),
            evidence_id: ticket.to_owned(),
            detail: format!("approved for {duration} s"),
        })?;
        self.duration_seconds = Some(duration);
        Ok(())
    }

    /// Records the elevated run.
    pub fn run(
        &mut self,
        at: Timestamp,
        event_id: &str,
        method: Option<ElevationMethod>,
        scope: ElevationScope,
    ) -> Result<(), DemoError> {
        if method != Some(ElevationMethod::Jit) || scope != ElevationScope::PerProcess {
            return Err(DemoError::NotPerProcessJit);
        }
        let actor = self.requester.clone().unwrap_or_default();
        self.push(DemoRecord {
            step: DemoStep::Run,
            at,
            actor,
            evidence_id: event_id.to_owned(),
            detail: format!("{} ran elevated, per-process", self.application),
        })
    }

    /// Records the expiry. The grant must end no earlier than the time box
    /// after approval.
    pub fn expire(&mut self, at: Timestamp, event_id: &str) -> Result<(), DemoError> {
        if self.next_step() == Some(DemoStep::Expire) {
            let approved = self
                .records
                .iter()
                .find(|r| r.step == DemoStep::Approve)
                .map(|r| r.at);
            if let (Some(approved), Some(d)) = (approved, self.duration_seconds) {
                let box_micros = i64::try_from(d.saturating_mul(1_000_000)).unwrap_or(i64::MAX);
                if at.unix_micros() - approved.unix_micros() < box_micros {
                    return Err(DemoError::EndedEarly);
                }
            }
        }
        self.push(DemoRecord {
            step: DemoStep::Expire,
            at,
            actor: "system".to_owned(),
            evidence_id: event_id.to_owned(),
            detail: "grant expired without revocation".to_owned(),
        })
    }

    /// Finishes the demo and returns its evidence.
    pub fn finish(self) -> Result<JitDemoEvidence, DemoError> {
        if let Some(step) = self.next_step() {
            return Err(DemoError::Incomplete(step));
        }
        let body = JitDemoBody {
            controls: vec!["ISM-1649".to_owned(), "ISM-1507".to_owned()],
            host: self.host,
            application: self.application,
            duration_seconds: self.duration_seconds.unwrap_or_default(),
            steps: self.records,
        };
        let digest = Sha256Hex::from_bytes(
            Sha256::digest(serde_json::to_vec(&body).unwrap_or_default()).into(),
        );
        Ok(JitDemoEvidence {
            body,
            body_sha256: digest,
        })
    }
}

/// The recorded demo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitDemoBody {
    /// The controls it evidences.
    pub controls: Vec<String>,
    /// The host.
    pub host: String,
    /// The application.
    pub application: String,
    /// The approved time box, in seconds.
    pub duration_seconds: u64,
    /// The steps, in order.
    pub steps: Vec<DemoRecord>,
}

/// The demo evidence record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitDemoEvidence {
    /// The record.
    pub body: JitDemoBody,
    /// The SHA-256 of the body's JSON.
    pub body_sha256: Sha256Hex,
}

impl JitDemoEvidence {
    /// Whether the digest matches the body.
    #[must_use]
    pub fn verify(&self) -> bool {
        serde_json::to_vec(&self.body)
            .is_ok_and(|b| Sha256Hex::from_bytes(Sha256::digest(b).into()) == self.body_sha256)
    }
}
