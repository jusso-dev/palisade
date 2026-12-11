//! User-mode Epic #8 enforcement evaluators and driver-absent fallback (#104–#107, #109, #111, #113).
//!
//! - [`ai_agent`]: AI-agent session attribution, discovery, the
//!   pre-execution hook protocol and the process-level check for the
//!   deny-by-default agent command policy (#102).
//! - [`callbacks`]: agent half of the kernel notification callbacks: the
//!   `ProcessCreate` decision, image-load, remote-thread, handle and
//!   registry findings, ring drop accounting, and the driver callback
//!   configuration (#111).
//! - [`child_process`]: `child_process` and `app_interaction` containment
//!   sections, brokered-launch attribution, decision cache and
//!   `containment.decision` events (#175).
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
//! - [`storage`]: storage, USB and removable device control: volume
//!   classification, per-volume verdict cache, device-install deny list and
//!   storage events (#178).
//! - [`containment_access`]: `containment.decision` events for the file,
//!   registry and process-access containment sections, and the driver-absent
//!   audit-only fallback (#174).
//! - [`memory`]: memory protection and exploit mitigations: per-image OS
//!   mitigation configuration, launch-time attributes, kill-on-ban with the
//!   never-kill guard, and runtime verdicts for driver observations (#108).
//! - [`web_control`]: web and URL control and browser governance: browser
//!   policy keys, the `require_extension` gate, native messaging with the
//!   browser extension, portable browsers and the extension scan (#184).

#![forbid(unsafe_code)]

pub mod ai_agent;
pub mod callbacks;
pub mod capabilities;
pub mod child_process;
pub mod com;
pub mod containment_access;
pub mod dll;
pub mod dotnet;
pub mod memory;
pub mod packaged;
pub mod storage;
pub mod web_control;
