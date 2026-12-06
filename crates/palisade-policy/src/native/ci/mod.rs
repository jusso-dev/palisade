//! OS-native code integrity policy IR, translator, XML emitter/parser and
//! pure-Rust `.cip` binary compiler/decompiler (#80, #81, #82, #84).

#![forbid(unsafe_code)]

pub mod bin;
pub mod ir;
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
