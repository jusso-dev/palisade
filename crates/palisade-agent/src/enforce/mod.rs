//! User-mode Epic #8 enforcement evaluators and driver-absent fallback (#104–#107, #109, #113).
//!
//! - [`capabilities`]: runtime [`palisade_proto::driver::EnforcementCapabilities`]
//!   matrix, fail-safe/fail-secure state machine, Safe Mode policy, and coexistence
//!   interop table (#113).
//! - [`dll`]: host-scoped DLL/library rules, allow-inheritance, elevated-process
//!   hijack ACL guard, and search-order hijack audit detector (#104).
//! - [`packaged`]: MSIX/AppX packaged-app policy controls, framework inheritance,
//!   developer sideloading block, app execution alias checks, and `.appinstaller`
//!   URI evaluation (#106).
//! - [`com`]: COM CLSID / ActiveX rule evaluation, `HKLM` vs `HKCU` CLSID shadow
//!   detector, and `rundll32`/`regsvr32`/`control.exe` loader-proxy extractors (#107).
//! - [`dotnet`]: `.NET` reflective/dynamic assembly load policy evaluator, native
//!   event `3114` deduplication, and NGEN native-image cache detector (#109).
//! - [`containment_access`]: `containment.decision` events for the file,
//!   registry and process-access containment sections, and the driver-absent
//!   audit-only fallback (#174).

#![forbid(unsafe_code)]

pub mod capabilities;
pub mod com;
pub mod containment_access;
pub mod dll;
pub mod dotnet;
pub mod packaged;
