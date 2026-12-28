//! Typed OS code integrity policy activation and refresh events (#90, #89).
//!
//! Decodes event IDs 3095, 3096, 3097, 3099, 3100, 3101, 3102, 3103, and 3105
//! from the code integrity operational log using the authoritative option table
//! in [`palisade_core::codeintegrity`].

#![forbid(unsafe_code)]

use palisade_core::Guid;
use palisade_core::codeintegrity::{
    RuleOption, decode_header_flags, header_flags_from_supplementals, ntstatus_name,
};
use serde::{Deserialize, Serialize};

use crate::events::Timestamp;
use crate::mapping::Record;

/// Classification of an OS code integrity policy activation or refresh event (#90).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationKind {
    /// 3095: policy cannot be refreshed dynamically; a reboot is required.
    RebootRequired,
    /// 3096: active policy is already up to date.
    AlreadyUpToDate,
    /// 3097: policy refresh failed.
    RefreshFailed,
    /// 3099: code integrity policy activated/loaded.
    PolicyLoaded,
    /// 3100: policy refreshed on disk but activation failed.
    ActivationFailed,
    /// 3101: policy refresh started (reports count of policies).
    RefreshStarted,
    /// 3102: policy refresh finished.
    RefreshFinished,
    /// 3103: policy refresh ignored/skipped.
    RefreshIgnored,
    /// 3105: refreshing a specific policy ID/GUID.
    RefreshingPolicy,
}

impl ActivationKind {
    /// Maps an OS code integrity event ID (`3095..=3105`) to its typed kind.
    #[must_use]
    pub const fn from_event_id(event_id: u32) -> Option<Self> {
        match event_id {
            3095 => Some(Self::RebootRequired),
            3096 => Some(Self::AlreadyUpToDate),
            3097 => Some(Self::RefreshFailed),
            3099 => Some(Self::PolicyLoaded),
            3100 => Some(Self::ActivationFailed),
            3101 => Some(Self::RefreshStarted),
            3102 => Some(Self::RefreshFinished),
            3103 => Some(Self::RefreshIgnored),
            3105 => Some(Self::RefreshingPolicy),
            _ => None,
        }
    }

    /// Returns the OS event ID for this activation kind.
    #[must_use]
    pub const fn event_id(self) -> u32 {
        match self {
            Self::RebootRequired => 3095,
            Self::AlreadyUpToDate => 3096,
            Self::RefreshFailed => 3097,
            Self::PolicyLoaded => 3099,
            Self::ActivationFailed => 3100,
            Self::RefreshStarted => 3101,
            Self::RefreshFinished => 3102,
            Self::RefreshIgnored => 3103,
            Self::RefreshingPolicy => 3105,
        }
    }
}

/// Typed code integrity policy activation / refresh record feeding deployment
/// reconciliation (#90, #89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyActivationEvent {
    /// Raw OS event ID (3095–3105).
    pub event_id: u32,
    /// Semantic event kind.
    pub kind: ActivationKind,
    /// Event creation timestamp (UTC).
    pub timestamp: Timestamp,
    /// `PolicyNameBuffer` / `PolicyName` if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name_buffer: Option<String>,
    /// `PolicyIdBuffer` / `PolicyID` if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id_buffer: Option<String>,
    /// `PolicyGUID` parsed into a canonical [`Guid`], if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_guid: Option<Guid>,
    /// `PolicyHash` hex string if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    /// Raw 32-bit `Options` bitfield (event 3099).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options_raw: Option<u32>,
    /// Decoded option set using the authoritative `#80` table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<RuleOption>,
    /// Whether `0x40000000` ("built from supplementals") is set on `options_raw`.
    #[serde(default)]
    pub from_supplementals: bool,
    /// Policy count (event 3101 `NumberOfPolicies`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_count: Option<u32>,
    /// Raw NTSTATUS code if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u32>,
    /// Symbolic NTSTATUS name if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_name: Option<String>,
}

impl PolicyActivationEvent {
    /// Decodes a [`Record`] if its `event_id` is one of the 9 policy activation
    /// events (`3095..=3105`).
    #[must_use]
    pub fn from_record(record: &Record) -> Option<Self> {
        let kind = ActivationKind::from_event_id(record.event_id)?;
        let policy_name_buffer =
            first_field(record, &["PolicyNameBuffer", "PolicyName"]).map(str::to_owned);
        let policy_id_buffer =
            first_field(record, &["PolicyIdBuffer", "PolicyID"]).map(str::to_owned);
        let policy_guid = first_field(record, &["PolicyGUID", "PolicyGuid"])
            .and_then(|s| Guid::parse_lenient(s).ok());
        let policy_hash = first_field(record, &["PolicyHash"]).map(str::to_owned);
        let options_raw = first_field(record, &["Options"]).and_then(parse_u32_any);
        let (options, from_supplementals) = match options_raw {
            Some(bits) => (
                decode_header_flags(bits),
                header_flags_from_supplementals(bits),
            ),
            None => (Vec::new(), false),
        };
        let policy_count = first_field(record, &["NumberOfPolicies"]).and_then(parse_u32_unsigned);
        let status_code = first_field(record, &["Status", "StatusCode"]).and_then(parse_u32_any);
        let status_name = status_code.and_then(ntstatus_name).map(str::to_owned);

        Some(Self {
            event_id: record.event_id,
            kind,
            timestamp: record.time_created,
            policy_name_buffer,
            policy_id_buffer,
            policy_guid,
            policy_hash,
            options_raw,
            options,
            from_supplementals,
            policy_count,
            status_code,
            status_name,
        })
    }

    /// Returns `true` if the decoded options include audit mode (option 3).
    #[must_use]
    pub fn is_audit(&self) -> bool {
        self.options.contains(&RuleOption::EnabledAuditMode)
    }

    /// Returns `true` if the decoded options include user-mode code integrity (option 0).
    #[must_use]
    pub fn is_user_mode(&self) -> bool {
        self.options.contains(&RuleOption::EnabledUmci)
    }
}

fn first_field<'a>(record: &'a Record, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .filter_map(|n| record.fields.get(*n))
        .map(|v| v.trim())
        .find(|v| !v.is_empty() && *v != "-")
}

fn parse_u32_unsigned(raw: &str) -> Option<u32> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        (!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u32::from_str_radix(hex, 16).ok())
            .flatten()
    } else if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse::<u32>().ok()
    } else {
        None
    }
}

fn parse_u32_any(raw: &str) -> Option<u32> {
    if let Some(v) = parse_u32_unsigned(raw) {
        Some(v)
    } else if let Some(digits) = raw.strip_prefix('-')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        raw.parse::<i32>().ok().map(i32::cast_unsigned)
    } else if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        u32::from_str_radix(raw, 16).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use palisade_core::codeintegrity::{HEADER_FLAG_FROM_SUPPLEMENTALS, options_to_header_flags};

    use super::*;

    fn make_record(event_id: u32, fields: &[(&str, &str)]) -> Record {
        Record {
            event_id,
            time_created: Timestamp::parse_utc("2026-11-24T03:15:22.000000Z").unwrap(),
            record_id: Some(1),
            channel: Some("X-Windows-CodeIntegrity/Operational".into()),
            activity_id: None,
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn decodes_3099_with_exact_deployed_options() {
        let mut expected = BTreeSet::new();
        expected.insert(RuleOption::EnabledUmci);
        expected.insert(RuleOption::EnabledAuditMode);
        expected.insert(RuleOption::EnabledUnsignedPolicy);
        expected.insert(RuleOption::EnabledAllowSupplementalPolicies);
        let raw_bits = options_to_header_flags(&expected) | HEADER_FLAG_FROM_SUPPLEMENTALS;
        let hex_str = format!("0x{raw_bits:08X}");

        let rec = make_record(
            3099,
            &[
                ("Options", &hex_str),
                ("PolicyNameBuffer", "Palisade Base"),
                ("PolicyIdBuffer", "2026.12.01"),
                ("PolicyGUID", "{A244370E-44C9-4C06-B551-F6016E563076}"),
            ],
        );
        let act = PolicyActivationEvent::from_record(&rec).unwrap();
        assert_eq!(act.kind, ActivationKind::PolicyLoaded);
        assert!(act.is_audit());
        assert!(act.is_user_mode());
        assert!(act.from_supplementals);
        let decoded: BTreeSet<RuleOption> = act.options.into_iter().collect();
        assert_eq!(decoded, expected);
        assert_eq!(act.policy_name_buffer.as_deref(), Some("Palisade Base"));
        assert_eq!(act.policy_id_buffer.as_deref(), Some("2026.12.01"));
        assert_eq!(
            act.policy_guid,
            Some(Guid::parse_const("{A244370E-44C9-4C06-B551-F6016E563076}"))
        );
    }

    #[test]
    fn decodes_all_activation_event_ids() {
        for id in [3095, 3096, 3097, 3099, 3100, 3101, 3102, 3103, 3105] {
            let rec = make_record(id, &[("NumberOfPolicies", "3"), ("Status", "0xC0E90003")]);
            let act = PolicyActivationEvent::from_record(&rec).unwrap();
            assert_eq!(act.event_id, id);
            assert_eq!(act.kind.event_id(), id);
            assert_eq!(
                act.status_name.as_deref(),
                Some("STATUS_SYSTEM_INTEGRITY_INVALID_POLICY")
            );
        }
        assert!(PolicyActivationEvent::from_record(&make_record(3076, &[])).is_none());
    }

    #[test]
    fn rejects_signed_plus_and_negative_policy_counts_while_keeping_signed_ntstatus() {
        let rec = make_record(
            3101,
            &[
                ("NumberOfPolicies", "-1"),
                ("Options", "0x+1"),
                ("Status", "-1058471933"),
            ],
        );
        let act = PolicyActivationEvent::from_record(&rec).unwrap();
        assert_eq!(act.policy_count, None);
        assert_eq!(act.options_raw, None);
        assert_eq!(act.status_code, Some(0xC0E9_0003));
        assert_eq!(
            act.status_name.as_deref(),
            Some("STATUS_SYSTEM_INTEGRITY_INVALID_POLICY")
        );

        let plus_count = make_record(3101, &[("NumberOfPolicies", "+3"), ("Status", "+0")]);
        let act_plus = PolicyActivationEvent::from_record(&plus_count).unwrap();
        assert_eq!(act_plus.policy_count, None);
        assert_eq!(act_plus.status_code, None);
    }
}
