//! Developer exemptions: Essential Eight risk trade-offs, exception register
//! model, policy-compiler activation gating, and E8 device outcome labelling
//! (#172).
//!
//! Every developer allowance is a deviation from strict application control and
//! must be documented, justified, compensated, reviewed at least annually
//! (ISM-1582), and surfaced in assessor evidence packs (E8-APG, ISM-0846,
//! ISM-1544, ISM-1392, ISM-1746).

#![forbid(unsafe_code)]

pub mod exceptions;
pub mod gating;
pub mod table;

#[cfg(test)]
mod tests;

pub use exceptions::{
    CompensatingControl, CompensatingControlType, DEFAULT_COMPENSATING_LIFETIME_DAYS,
    DevExceptionError, DevExceptionStatus, DeveloperException, ExceptionScope, LinkedObject,
    LinkedObjectKind, MAX_REVIEW_WINDOW_DAYS, MAX_REVIEW_WINDOW_SECS, RiskBand, RiskScore,
    SECS_PER_DAY, auto_create_draft,
};
pub use gating::{
    CompileDiagnostic, CompileDiagnosticCode, CompiledRuleOutcome, DeviceE8Outcome,
    DeviceOutcomeReport, DiagnosticSeverity, ExpiryEvent, GatedRule, GatedRuleInput, GatingResult,
    compile_with_exception_gating, evaluate_device_outcome,
};
pub use table::{
    DevExceptionCategory, DeveloperMechanism, ExpiryAction, RISK_TABLE, RiskEntry, lookup_risk,
    render_markdown_table, risk_table,
};
