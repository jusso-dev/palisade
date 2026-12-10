//! Security audit subcategory probes (#210, ISM-1509, ISM-1650, ISM-1889).
//!
//! Each probe reads one subcategory of the system audit policy with
//! `AuditQuerySystemPolicy` (through [`AuditSubcategoryReader`], so tests
//! use a mock) and checks it audits what assessors require.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io;

use palisade_proto::events::ProbeStatus;
use serde_json::json;

use super::{ComplianceProbe, ProbeContext, ProbeResult};

/// What a subcategory audits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditFlags {
    /// Successful events are audited.
    pub success: bool,
    /// Failed events are audited.
    pub failure: bool,
}

impl AuditFlags {
    fn label(self) -> &'static str {
        match (self.success, self.failure) {
            (true, true) => "success_and_failure",
            (true, false) => "success",
            (false, true) => "failure",
            (false, false) => "no_auditing",
        }
    }
}

/// Reads the system audit policy.
pub trait AuditSubcategoryReader: Send + Sync {
    /// What the subcategory `guid` (lowercase, without braces) audits.
    ///
    /// # Errors
    ///
    /// An I/O error if the policy cannot be read, or `Unsupported` off
    /// Windows.
    fn subcategory(&self, guid: &str) -> io::Result<AuditFlags>;
}

/// The audit policy, read with `AuditQuerySystemPolicy`.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsAuditSubcategoryReader;

#[cfg(windows)]
impl AuditSubcategoryReader for WindowsAuditSubcategoryReader {
    fn subcategory(&self, guid: &str) -> io::Result<AuditFlags> {
        use windows_sys::Win32::Security::Authentication::Identity::{
            POLICY_AUDIT_EVENT_FAILURE, POLICY_AUDIT_EVENT_SUCCESS,
        };
        let parsed = palisade_core::guid::Guid::parse_lenient(guid)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad subcategory GUID"))?;
        let raw = u128::from_be_bytes(*parsed.as_bytes());
        let flags = crate::ffi::eventlog::query_audit_subcategory(
            &windows_sys::core::GUID::from_u128(raw),
        )?;
        Ok(AuditFlags {
            success: flags & POLICY_AUDIT_EVENT_SUCCESS.cast_unsigned() != 0,
            failure: flags & POLICY_AUDIT_EVENT_FAILURE.cast_unsigned() != 0,
        })
    }
}

/// A reader for hosts without an audit policy: every query is `Unsupported`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedAuditReader;

impl AuditSubcategoryReader for UnsupportedAuditReader {
    fn subcategory(&self, _guid: &str) -> io::Result<AuditFlags> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the audit policy is only readable on Windows",
        ))
    }
}

/// A fixed audit policy, for tests and the simulator. Subcategories not set
/// audit nothing.
#[derive(Clone, Debug, Default)]
pub struct MockAuditReader {
    flags: BTreeMap<String, AuditFlags>,
}

impl MockAuditReader {
    /// A policy that audits nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets what `guid` audits.
    pub fn set(&mut self, guid: &str, success: bool, failure: bool) {
        self.flags
            .insert(guid.to_ascii_lowercase(), AuditFlags { success, failure });
    }
}

impl AuditSubcategoryReader for MockAuditReader {
    fn subcategory(&self, guid: &str) -> io::Result<AuditFlags> {
        Ok(self
            .flags
            .get(&guid.to_ascii_lowercase())
            .copied()
            .unwrap_or_default())
    }
}

/// One audit subcategory and what it must audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditProbe {
    /// The stable ID.
    pub id: &'static str,
    /// The subcategory's name.
    pub name: &'static str,
    /// The subcategory GUID, lowercase, without braces.
    pub guid: &'static str,
    /// What it must audit at least.
    pub required: AuditFlags,
    /// The ISM controls it evidences.
    pub ism_ids: &'static [&'static str],
}

const BOTH: AuditFlags = AuditFlags {
    success: true,
    failure: true,
};
const SUCCESS: AuditFlags = AuditFlags {
    success: true,
    failure: false,
};
const LOGGING: &[&str] = &["ISM-1509", "ISM-1650"];

/// The subcategories assessors check.
pub const AUDIT_PROBES: [AuditProbe; 8] = [
    AuditProbe {
        id: "audit_process_creation",
        name: "Process Creation",
        guid: "0cce922b-69ae-11d9-bed3-505054503030",
        required: SUCCESS,
        ism_ids: &["ISM-1889"],
    },
    AuditProbe {
        id: "audit_sensitive_privilege_use",
        name: "Sensitive Privilege Use",
        guid: "0cce9228-69ae-11d9-bed3-505054503030",
        required: BOTH,
        ism_ids: LOGGING,
    },
    AuditProbe {
        id: "audit_logon",
        name: "Logon",
        guid: "0cce9215-69ae-11d9-bed3-505054503030",
        required: BOTH,
        ism_ids: LOGGING,
    },
    AuditProbe {
        id: "audit_other_logon_logoff",
        name: "Other Logon/Logoff Events",
        guid: "0cce921c-69ae-11d9-bed3-505054503030",
        required: BOTH,
        ism_ids: LOGGING,
    },
    AuditProbe {
        id: "audit_special_logon",
        name: "Special Logon",
        guid: "0cce921b-69ae-11d9-bed3-505054503030",
        required: BOTH,
        ism_ids: LOGGING,
    },
    AuditProbe {
        id: "audit_user_account_management",
        name: "User Account Management",
        guid: "0cce9235-69ae-11d9-bed3-505054503030",
        required: BOTH,
        ism_ids: LOGGING,
    },
    AuditProbe {
        id: "audit_computer_account_management",
        name: "Computer Account Management",
        guid: "0cce9236-69ae-11d9-bed3-505054503030",
        required: BOTH,
        ism_ids: LOGGING,
    },
    AuditProbe {
        id: "audit_security_group_management",
        name: "Security Group Management",
        guid: "0cce9237-69ae-11d9-bed3-505054503030",
        required: BOTH,
        ism_ids: LOGGING,
    },
];

/// The built-in audit probes.
#[must_use]
pub fn catalogue() -> Vec<AuditProbe> {
    AUDIT_PROBES.to_vec()
}

impl ComplianceProbe for AuditProbe {
    fn id(&self) -> &str {
        self.id
    }

    fn collect(&self, ctx: &ProbeContext<'_>) -> Vec<ProbeResult> {
        let mut result = ProbeResult {
            id: self.id.to_owned(),
            description: format!(
                "The \"{}\" audit subcategory audits {}.",
                self.name,
                if self.required.failure {
                    "success and failure"
                } else {
                    "success"
                }
            ),
            ism_ids: self.ism_ids.iter().map(|s| (*s).to_owned()).collect(),
            status: ProbeStatus::Fail,
            observed: serde_json::Map::new(),
            expected: json!(self.required.label()),
            source: format!("AuditQuerySystemPolicy {{{}}}", self.guid),
            user_sid: None,
            note: None,
        };
        match ctx.audit.subcategory(self.guid) {
            Ok(flags) => {
                result
                    .observed
                    .insert(self.name.to_owned(), json!(flags.label()));
                let ok = (flags.success || !self.required.success)
                    && (flags.failure || !self.required.failure);
                result.status = if ok {
                    ProbeStatus::Pass
                } else {
                    ProbeStatus::Fail
                };
            }
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                result.status = ProbeStatus::NotApplicable;
                result.note = Some(format!("{e}."));
            }
            Err(e) => {
                result.status = ProbeStatus::Error;
                result.note = Some(format!("Could not read the audit policy: {e}."));
            }
        }
        vec![result]
    }
}
