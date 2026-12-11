//! Memory-protection bypass rules (#108).
//!
//! A bypass turns one or more features off for matching processes until it
//! expires. It goes through the exception register (E09): it needs a
//! justification, an approver who is not the requester, and an expiry no
//! later than 365 days out. Self-approval (E11) can never create one.

use core::fmt;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::plan::ImageRef;
use super::{ImageMatcher, MemoryFeature};
use crate::exceptions::{
    ExceptionKind, ExceptionRecord, ExceptionStatus, MAX_REVIEW_HORIZON_SECS, RiskLevel,
};
use crate::model::Timestamp;

/// Longest bypass the event-triage action may create: 30 days.
pub const MAX_TRIAGE_BYPASS_SECS: i64 = 30 * 86_400;

/// Who asked for a bypass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassOrigin {
    /// An administrator in the console or API.
    Administrator,
    /// The "bypass memory protection" action on a triaged event.
    EventTriage,
    /// An end user's self-approval (E11). Always rejected.
    SelfApproval,
}

/// A per-process, per-feature bypass (#108).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBypass {
    /// Stable ID; also the exception register's object reference.
    pub id: String,
    /// The processes it applies to.
    pub process: ImageMatcher,
    /// The features it turns off.
    pub features: BTreeSet<MemoryFeature>,
    /// Whether it also applies to descendants of a matching process.
    #[serde(default)]
    pub include_children: bool,
    /// For `force_relocate_images` only: the libraries it applies to. Empty
    /// applies to the whole process.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub libraries: Vec<ImageMatcher>,
    /// Why it is needed.
    pub justification: String,
    /// Who asked for it.
    pub requested_by: String,
    /// Who approved it. Must include someone other than the requester.
    pub approved_by: Vec<String>,
    /// Where the request came from.
    pub origin: BypassOrigin,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it stops applying.
    pub expires_at: Timestamp,
}

/// Why a bypass was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BypassError {
    /// The ID is empty.
    EmptyId,
    /// No features are listed.
    NoFeatures,
    /// The justification is empty.
    MissingJustification,
    /// The process matcher is malformed.
    InvalidMatcher(&'static str),
    /// Self-approval can never bypass memory protection (E11).
    SelfApprovalForbidden,
    /// No approver other than the requester.
    ApprovalRequired,
    /// The expiry is not after creation, or is more than 365 days out.
    InvalidExpiry,
    /// A triage bypass is longer than 30 days.
    TriageTooLong,
    /// A triage bypass names the process only by location.
    TriageNeedsIdentity,
    /// `libraries` is set but the bypass is not only for `force_relocate_images`.
    LibrariesNeedRelocationOnly,
    /// `kill_on_ban` is not bypassed per process; use `never_kill`.
    KillOnBanNotBypassable,
}

impl fmt::Display for BypassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyId => f.write_str("bypass ID must not be empty"),
            Self::NoFeatures => f.write_str("a bypass must name at least one feature"),
            Self::MissingJustification => f.write_str("a bypass needs a justification"),
            Self::InvalidMatcher(m) => write!(f, "invalid process matcher: {m}"),
            Self::SelfApprovalForbidden => {
                f.write_str("self-approval can never bypass memory protection (E11)")
            }
            Self::ApprovalRequired => {
                f.write_str("a bypass needs an approver other than the requester")
            }
            Self::InvalidExpiry => {
                f.write_str("a bypass must expire after creation and within 365 days")
            }
            Self::TriageTooLong => f.write_str("a triage bypass may last at most 30 days"),
            Self::TriageNeedsIdentity => {
                f.write_str("a triage bypass must name the process by hash or publisher")
            }
            Self::LibrariesNeedRelocationOnly => {
                f.write_str("`libraries` is only valid on a `force_relocate_images`-only bypass")
            }
            Self::KillOnBanNotBypassable => {
                f.write_str("`kill_on_ban` is not bypassed per process; use `never_kill`")
            }
        }
    }
}

impl std::error::Error for BypassError {}

impl MemoryBypass {
    /// Checks every rule above.
    ///
    /// # Errors
    ///
    /// Returns the first rule the bypass breaks.
    pub fn validate(&self) -> Result<(), BypassError> {
        if self.origin == BypassOrigin::SelfApproval {
            return Err(BypassError::SelfApprovalForbidden);
        }
        if self.id.trim().is_empty() {
            return Err(BypassError::EmptyId);
        }
        if self.features.is_empty() {
            return Err(BypassError::NoFeatures);
        }
        if self.features.contains(&MemoryFeature::KillOnBan) {
            return Err(BypassError::KillOnBanNotBypassable);
        }
        if self.justification.trim().is_empty() {
            return Err(BypassError::MissingJustification);
        }
        self.process
            .validate()
            .map_err(BypassError::InvalidMatcher)?;
        for lib in &self.libraries {
            lib.validate().map_err(BypassError::InvalidMatcher)?;
        }
        if !self.libraries.is_empty()
            && self
                .features
                .iter()
                .any(|f| *f != MemoryFeature::ForceRelocateImages)
        {
            return Err(BypassError::LibrariesNeedRelocationOnly);
        }
        let requester = self.requested_by.trim();
        let independent = self
            .approved_by
            .iter()
            .map(|a| a.trim())
            .any(|a| !a.is_empty() && !a.eq_ignore_ascii_case(requester));
        if !independent {
            return Err(BypassError::ApprovalRequired);
        }
        let span = self.expires_at.0.saturating_sub(self.created_at.0);
        if span <= 0 || span > MAX_REVIEW_HORIZON_SECS {
            return Err(BypassError::InvalidExpiry);
        }
        if self.origin == BypassOrigin::EventTriage {
            if span > MAX_TRIAGE_BYPASS_SECS {
                return Err(BypassError::TriageTooLong);
            }
            if self.process.is_location_only() {
                return Err(BypassError::TriageNeedsIdentity);
            }
        }
        Ok(())
    }

    /// Whether the bypass is in force at `now`: valid and not expired.
    #[must_use]
    pub fn is_active_at(&self, now: Timestamp) -> bool {
        now.0 >= self.created_at.0 && now.0 < self.expires_at.0 && self.validate().is_ok()
    }

    /// Whether the bypass turns `feature` off for the whole of `process`,
    /// whose ancestors (nearest first) are `ancestors`, at `now`. A
    /// library-scoped bypass never applies to the whole process.
    #[must_use]
    pub fn covers_process(
        &self,
        feature: MemoryFeature,
        process: &ImageRef,
        ancestors: &[ImageRef],
        now: Timestamp,
    ) -> bool {
        self.libraries.is_empty()
            && self.features.contains(&feature)
            && self.is_active_at(now)
            && self.matches_lineage(process, ancestors)
    }

    /// Whether the bypass exempts `library` from forced relocation in
    /// `process` at `now`.
    #[must_use]
    pub fn covers_library(
        &self,
        process: &ImageRef,
        ancestors: &[ImageRef],
        library: &ImageRef,
        now: Timestamp,
    ) -> bool {
        self.features.contains(&MemoryFeature::ForceRelocateImages)
            && self.is_active_at(now)
            && self.matches_lineage(process, ancestors)
            && (self.libraries.is_empty() || self.libraries.iter().any(|m| m.matches(library)))
    }

    /// Whether the bypass has a library scope, so the process keeps forced
    /// relocation but some libraries are exempt.
    #[must_use]
    pub fn is_library_scoped(&self) -> bool {
        !self.libraries.is_empty()
    }

    fn matches_lineage(&self, process: &ImageRef, ancestors: &[ImageRef]) -> bool {
        self.process.matches(process)
            || (self.include_children && ancestors.iter().any(|a| self.process.matches(a)))
    }

    /// The exception register entry for this bypass. Memory-protection
    /// bypasses are always high risk, so the register requires an approver.
    #[must_use]
    pub fn to_exception_record(&self, register_id: impl Into<String>) -> ExceptionRecord {
        let features: Vec<&str> = self.features.iter().map(|f| f.as_str()).collect();
        let mut scope = format!("{}: {}", self.process_label(), features.join(", "));
        if self.include_children {
            scope.push_str(" (and children)");
        }
        ExceptionRecord {
            id: register_id.into(),
            kind: ExceptionKind::MemoryProtectionBypass,
            object_ref: self.id.clone(),
            scope_summary: scope,
            affects_servers: false,
            justification: self.justification.clone(),
            compensating_controls: Vec::new(),
            risk_before: RiskLevel::High,
            risk_after: RiskLevel::High,
            caveats: None,
            owner: self.requested_by.clone(),
            approved_by: self.approved_by.clone(),
            approved_at: Some(self.created_at),
            created_at: self.created_at,
            expires_at: self.expires_at,
            next_review_at: self.expires_at,
            ticket_ref: None,
            status: ExceptionStatus::Active,
            last_used_at: None,
            lightweight: false,
        }
    }

    fn process_label(&self) -> String {
        match &self.process {
            ImageMatcher::FileName { name } => format!("name:{name}"),
            ImageMatcher::PathGlob { pattern } => format!("path:{pattern}"),
            ImageMatcher::Sha256 { digest } => format!("sha256:{}", digest.to_ascii_lowercase()),
            ImageMatcher::Publisher { subject, product } => match product {
                Some(p) => format!("publisher:{subject}/{p}"),
                None => format!("publisher:{subject}"),
            },
        }
    }
}

/// The "bypass memory protection" action from event triage (#108).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageBypassRequest {
    /// The event being triaged.
    pub event_id: String,
    /// The process to exempt, by hash or publisher.
    pub process: ImageMatcher,
    /// The feature that raised the event.
    pub feature: MemoryFeature,
    /// Whether descendants are also exempt.
    #[serde(default)]
    pub include_children: bool,
    /// Why.
    pub justification: String,
    /// The analyst taking the action.
    pub requested_by: String,
    /// Who approved it.
    pub approved_by: Vec<String>,
    /// How long it lasts, in seconds (at most 30 days).
    pub duration_secs: i64,
}

/// The audit-log record of a triage bypass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageBypassAudit {
    /// The event it came from.
    pub event_id: String,
    /// The bypass it created.
    pub bypass_id: String,
    /// The analyst.
    pub actor: String,
    /// The approvers.
    pub approved_by: Vec<String>,
    /// The feature turned off.
    pub feature: MemoryFeature,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it expires.
    pub expires_at: Timestamp,
}

impl TriageBypassRequest {
    /// Creates the scoped bypass and its audit record.
    ///
    /// # Errors
    ///
    /// Returns [`BypassError`] if the resulting bypass is invalid.
    pub fn into_bypass(
        self,
        bypass_id: impl Into<String>,
        now: Timestamp,
    ) -> Result<(MemoryBypass, TriageBypassAudit), BypassError> {
        let expires_at = Timestamp(now.0.saturating_add(self.duration_secs));
        let bypass = MemoryBypass {
            id: bypass_id.into(),
            process: self.process,
            features: BTreeSet::from([self.feature]),
            include_children: self.include_children,
            libraries: Vec::new(),
            justification: self.justification,
            requested_by: self.requested_by,
            approved_by: self.approved_by,
            origin: BypassOrigin::EventTriage,
            created_at: now,
            expires_at,
        };
        bypass.validate()?;
        let audit = TriageBypassAudit {
            event_id: self.event_id,
            bypass_id: bypass.id.clone(),
            actor: bypass.requested_by.clone(),
            approved_by: bypass.approved_by.clone(),
            feature: self.feature,
            created_at: now,
            expires_at,
        };
        Ok((bypass, audit))
    }
}
