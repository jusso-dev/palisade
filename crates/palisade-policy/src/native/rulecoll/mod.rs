//! OS-native legacy rule-collection policy IR, emitter, parser, merge simulator
//! and linter (#86).

#![forbid(unsafe_code)]

pub mod emit;
pub mod ir;
pub mod lint;
pub mod parse;

pub use emit::{emit_fragment, emit_xml};
pub use ir::{
    BaselineOptions, CollectionType, EnforcementMode, FileHashEntry, HashAlgorithm, RuleAction,
    RuleCollCompileReport, RuleCollError, RuleCollTranslateOptions, RuleCollection,
    RuleCollectionExtensions, RuleCollectionPolicy, RuleCollectionRule, RuleCondition,
    ServicesEnforcementMode, SystemAppsAllow, clearing_runbook, hardened_os_baseline,
    simulate_local_merge, simulate_merge, translate_to_rulecoll,
};
pub use lint::{RuleCollFinding, RuleCollSeverity, lint_rulecoll};
pub use parse::parse_xml;
