#![doc = include_str!("../README.md")]
// ADR 0011: `unsafe` code only in platform FFI wrappers, which are on
// `unsafe-allowlist.txt`. The root cannot `forbid` it, since `forbid`
// cannot be relaxed, so it keeps the workspace's `deny`, and every other
// module forbids it at its own root.

pub mod admin;
pub mod approvals;
pub mod boot;
pub mod bootstrap;
pub mod brokered_access;
pub mod change_control;
pub mod cli;
pub mod clock;
pub mod comms;
pub mod config;
pub mod context_facts;
pub mod control;
pub mod credential;
pub mod dev_folders;
pub mod dev_mode;
pub mod dev_posture;
pub mod dev_subsystems;
pub mod devtrust;
pub mod elevation_broker;
pub mod elevation_cr;
pub mod elevation_jit;
pub mod elevation_prompts;
pub mod elevation_risk;
pub mod elevation_targets;
pub mod enforce;
pub mod enforcement;
pub mod ephemeral_trust;
pub mod eventlog;
pub mod facts;
#[cfg(windows)]
mod ffi;
pub mod health;
pub mod host;
pub mod image;
pub mod inventory;
#[cfg(any(windows, test))]
pub(crate) mod ipc;
pub mod learning;
pub mod lifecycle;
pub mod lineage;
pub mod logfile;
pub mod mode;
pub mod native;
pub mod netctl;
pub mod office;
pub mod origin;
pub mod os_eventlog;
pub mod override_session;
#[path = "ffi/passphrase.rs"]
mod passphrase;
pub mod perf;
pub mod pipeline;
pub mod platform;
pub mod policy_cache;
pub mod ppl;
pub mod privilege;
pub mod privilege_discovery;
pub mod probes;
pub mod profile;
pub mod ransomware;
pub mod scripts;
pub mod self_service;
#[cfg(windows)]
pub mod service;
pub mod session;
pub mod settings;
#[cfg(feature = "test-util")]
pub mod simulate;
pub mod subsystem;
pub mod supervisor;
pub mod sysctl;
pub mod tamper;
pub mod telemetry;
pub mod trust;
pub mod uac_consent;
pub mod update;
pub mod watchdog;
pub mod windows;
