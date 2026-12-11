#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod ai_agent;
pub mod analysis;
pub mod brokered_access;
pub mod build_trust;
pub mod bundle;
pub mod change_control;
pub mod child_process;
pub mod condition;
pub mod containment;
pub mod containment_access;
pub mod context;
pub mod credential;
pub mod decision;
pub mod demand;
pub mod dev_folders;
pub mod dev_mode;
pub mod dev_subsystems;
pub mod dev_templates;
pub mod devrisk;
pub mod devtrust;
pub mod dsl;
pub mod elevation;
pub mod elevation_hardening;
pub mod elevation_prompts;
pub mod elevation_risk;
pub mod elevation_rules;
pub mod elevation_targets;
pub mod engine;
pub mod ephemeral_trust;
pub mod evaluate;
pub mod exceptions;
pub mod facts;
pub mod gitops;
pub mod hashset;
pub mod hierarchy;
pub mod host_firewall;
pub mod interop;
pub mod learning;
pub mod lenient;
pub mod library;
pub mod lifecycle;
pub mod memory;
pub mod migrate;
pub mod mode;
pub mod model;
pub mod native;
pub mod netapp;
pub mod ops;
pub mod policy_sim;
pub mod precedence;
#[doc(hidden)]
pub mod reference;
pub mod schema;
pub mod scope;
pub mod scripts;
pub mod static_lint;
pub mod storage;
pub mod sysctl;
pub mod tap;
#[cfg(any(test, feature = "test-util"))]
pub mod test_util;
pub mod token_profiles;
pub mod trace;
pub mod trust;
pub mod uac_consent;
pub mod unknown;
pub mod validate;
pub mod web_control;

#[cfg(test)]
mod roundtrip_tests;
#[cfg(test)]
mod tests;
