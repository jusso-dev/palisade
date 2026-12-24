//! OS-native code integrity policy IR, translator, XML emitter/parser,
//! pure-Rust `.cip` binary compiler/decompiler, multi-policy planner, PKCS#7
//! signing, blocklist ingestion, managed installer, and build-host adapter
//! (#80, #81, #82, #83, #84, #85, #87, #88).

#![forbid(unsafe_code)]

pub mod baseline;
pub mod bin;
pub mod blocklist;
pub mod build_host;
pub mod ir;
pub mod managed_installer;
pub mod multi;
pub mod signing;
pub mod translate;
pub mod xml;

pub use palisade_core::codeintegrity::{
    HEADER_FLAG_FROM_SUPPLEMENTALS, HEADER_FLAG_VALID, HvciOptions, INBOX_POLICY_GUIDS,
    LEGACY_ENTERPRISE_POLICY_TYPE_ID, LEGACY_POLICY_TYPE_GUIDS, MDM_RESERVED_GUIDS, OPTION_SPECS,
    OptionSpec, OptionStatus, PLATFORM_ID, RuleOption, VersionEx, decode_header_flags,
    header_flags_from_supplementals, is_inbox_policy_guid, is_mdm_reserved_guid,
    is_reserved_policy_guid, legacy_policy_type_name, options_to_header_flags,
    reserved_guid_reason,
};
