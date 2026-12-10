//! Trusted-application protection (#182): a preconfigured, tunable protection
//! layer for the applications most often used for initial access: office
//! suite applications, mail clients, browsers and PDF readers.
//!
//! - **Child-process validation.** `flexibility` validates immediate children:
//!   each must be allowed by the main execution policy and must not be an
//!   exploitable. `security` validates every descendant, which must also have
//!   a trusted publisher, owner-based trust, a trusted source origin or a
//!   trusted zone tag.
//! - **Executable content.** Protected applications cannot write portable
//!   executables, scripts or shortcuts to executables. Browsers may download;
//!   their downloads get a zone tag the execution policy honours.
//! - **Injection.** Handles a protected application opens to other processes
//!   lose `VM_WRITE | VM_OPERATION | CREATE_THREAD`; observed APC and
//!   thread-context injection is blocked.
//! - **DLL trust.** Every DLL loaded into a protected application must be
//!   OS-signed, publisher-trusted or allowlisted.
//!
//! With `evaluate_first`, the protection is decided before general allow
//! rules, so only an explicit [`TapException`] can relax it. Exceptions never
//! relax an exploitable unless they name it literally.
//!
//! Essential Eight: ISM-1667 (office suite child processes), ISM-1668
//! (executable content), ISM-1669 (injection) and ISM-1670 (PDF reader child
//! processes). The office-suite macro and add-in surface is reported only
//! ([`assess_macro_surface`]); it is not enforced here.

#![forbid(unsafe_code)]

mod evaluate;
mod model;
pub mod pack;

#[cfg(test)]
mod tests;

pub use evaluate::{
    AccessKind, ChildLaunch, ContentDirective, DescendantTrust, DllLoad, EXE_CONTENT_INSPECT_BYTES,
    ExeContentKind, FileWrite, INJECTION_PROCESS_ACCESS, LoadStage, MainPolicyDecision,
    PROCESS_CREATE_THREAD, PROCESS_VM_OPERATION, PROCESS_VM_WRITE, ProcessAccess,
    THREAD_SET_CONTEXT, TapDelivery, TapEvaluator, TapOutcome, TapReason, TapVerdict, is_pe,
};
pub use model::{
    AppCategory, DllAllowEntry, ExeContentAction, Exploitable, ImageIdentity,
    MAX_TAP_LINEAGE_DEPTH, ProtectedApp, PublisherProduct, SubjectMatch, TapControl, TapException,
    TapStrength, TrustedAddinFolder, TrustedAppProtection,
};
pub use pack::TAP_PACK_VERSION;

use serde::{Deserialize, Serialize};

/// Office-suite macro and add-in settings observed on a device (verify only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroSurfaceObservation {
    /// OLE package activation prompt policy (`PackagerPrompt`): `0` none, `1` prompt, `2` block.
    pub packager_prompt: Option<u32>,
    /// Macro setting (`VBAWarnings`): `1` enable all, `2` disable with notification,
    /// `3` disable except digitally signed, `4` disable all.
    pub vba_warnings: Option<u32>,
    /// Macros from the internet are blocked.
    pub block_internet_macros: Option<bool>,
    /// Trusted locations whose ACL lets standard users write.
    pub user_writable_trusted_locations: Vec<String>,
}

/// One finding of [`assess_macro_surface`], for compliance reporting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroSurfaceFinding {
    /// Stable code.
    pub code: &'static str,
    /// Whether the setting meets the hardened baseline.
    pub compliant: bool,
    /// Explanation.
    pub detail: String,
}

/// Reports the office-suite OLE package, macro and trusted-location settings
/// against a hardened baseline. Verify only: nothing is enforced.
#[must_use]
pub fn assess_macro_surface(obs: &MacroSurfaceObservation) -> Vec<MacroSurfaceFinding> {
    let unknown = |code, what: &str| MacroSurfaceFinding {
        code,
        compliant: false,
        detail: format!("{what} was not observed"),
    };
    let mut out = Vec::with_capacity(4);
    out.push(match obs.packager_prompt {
        Some(2) => MacroSurfaceFinding {
            code: "packager_prompt",
            compliant: true,
            detail: "OLE package activation is blocked".to_owned(),
        },
        Some(v) => MacroSurfaceFinding {
            code: "packager_prompt",
            compliant: false,
            detail: format!("OLE package activation policy is {v}; 2 (block) is expected"),
        },
        None => unknown("packager_prompt", "OLE package activation policy"),
    });
    out.push(match obs.vba_warnings {
        Some(v @ (3 | 4)) => MacroSurfaceFinding {
            code: "macro_settings",
            compliant: true,
            detail: format!("macro setting {v} allows only signed macros or none"),
        },
        Some(v) => MacroSurfaceFinding {
            code: "macro_settings",
            compliant: false,
            detail: format!("macro setting {v} allows unsigned macros"),
        },
        None => unknown("macro_settings", "Macro setting"),
    });
    out.push(match obs.block_internet_macros {
        Some(b) => MacroSurfaceFinding {
            code: "internet_macros",
            compliant: b,
            detail: if b {
                "macros from the internet are blocked".to_owned()
            } else {
                "macros from the internet are not blocked".to_owned()
            },
        },
        None => unknown("internet_macros", "Internet macro blocking"),
    });
    out.push(MacroSurfaceFinding {
        code: "trusted_location_acl",
        compliant: obs.user_writable_trusted_locations.is_empty(),
        detail: if obs.user_writable_trusted_locations.is_empty() {
            "no trusted location is writable by standard users".to_owned()
        } else {
            format!(
                "trusted locations writable by standard users: {}",
                obs.user_writable_trusted_locations.join(", ")
            )
        },
    });
    out
}
