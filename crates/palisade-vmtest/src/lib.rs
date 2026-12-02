//! Development-only Windows VM integration test harness (#26).
//!
//! This crate is never linked into any shipped Palisade binary. It provides:
//! - [`backend::VmBackend`] and hypervisor implementations (`QemuKvmBackend`,
//!   `HyperVBackend`, `VirtualizationBackend`, and `MockVmBackend`);
//! - [`image`] base-image provisioning (`autounattend.xml`, per-image random
//!   host-side credentials with redaction, `clean` snapshots, and image manifests);
//! - [`scenario`] YAML DSL parsing, JSON Schema validation (`schemas/vm/scenario.v1.json`),
//!   and template expansion;
//! - [`runner`] parallel scenario execution and structured evidence collection;
//! - [`matrix`] Essential Eight 16 file-type × user-writable location matrix runner;
//! - [`report`] JUnit XML, Markdown summary, and self-contained HTML matrix reports;
//! - [`guest_helper`] protocol and classification for the test-only `pal-guest-helper` binary.

#![forbid(unsafe_code)]

pub mod backend;
pub mod clock;
pub mod error;
pub mod guest_helper;
pub mod image;
pub mod matrix;
mod os_ids;
pub mod report;
pub mod runner;
pub mod scenario;
pub mod schema;
