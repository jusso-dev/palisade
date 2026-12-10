//! Office suite macro and document-borne script controls (#101).
//!
//! - [`runtime`]: the `office_macro` pseudo-type guard. It decides AMSI VBA /
//!   XLM scans from the office suite and builds `macro_execution` events.
//! - [`policy`]: the per-user applier for `scripts.office_macro_policy`. It
//!   writes the compiled policy values at logon and reports values another
//!   manager owns as `managed_elsewhere` instead of overwriting them.
//! - [`inventory`]: an RSoP-equivalent read of the effective macro settings
//!   (policy beats user preference), plus the Trusted Locations list.
//! - [`acl`]: Trusted Location write-permission checks (ISM-1487), reusing the
//!   descriptor evaluator and writability cache of `palisade_fileid::fsctx`.
//! - [`compliance`]: Essential Eight macro assessment per ISM control.

#![forbid(unsafe_code)]

pub mod acl;
pub mod compliance;
pub mod inventory;
pub mod policy;
pub mod runtime;

pub use acl::{LocationWritability, TrustedLocationAclCheck, TrustedLocationFinding};
pub use compliance::{
    DeviceMacroCompliance, E8Outcome, IsmAssessment, MACRO_ISM_CONTROLS, MacroComplianceInput,
    PalisadeMacroControls, PublisherStoreEntry, assess_device, assess_user,
};
pub use inventory::{
    EffectiveAppSettings, EffectiveDword, EffectiveMacroSettings, SettingSource, TrustedLocation,
    TrustedLocationScope, read_effective_settings,
};
pub use policy::{
    InMemoryOfficePolicyStore, OfficePolicyApplier, OfficePolicyReport, OfficePolicyStore,
    PolicyValueState, PolicyValueStatus, StoredValue,
};
pub use runtime::{
    DocumentResolver, MacroExecutionEvent, MacroScanRequest, NullDocumentResolver, OfficeMacroGuard,
};
