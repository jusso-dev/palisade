//! The UAC compliance check (#155, E17 evidence).
//!
//! Consent replacement needs UAC on: with `EnableLUA` off every
//! administrator runs with the full token and there is no elevation request
//! to decide. When the elevation module is enabled the agent checks:
//!
//! - `EnableLUA` is 1 (a missing value means the OS default, on);
//! - `ConsentPromptBehaviorUser` is what the policy needs. With
//!   `block_over_the_shoulder_native_credentials` on, standard users must
//!   not be able to type an administrator's password into the native
//!   prompt, so the only accepted value is 0 (deny automatically); off, the
//!   OS prompts (1 or 3) are accepted too.
//!
//! A change to `EnableLUA` takes effect only after a restart. The agent
//! records the value it saw when it started ([`UacHealthInput::boot_enable_lua`]);
//! a different value now, or a value the agent has just written, means
//! the device is "pending reboot".

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_policy::uac_consent::UacPolicy;
use serde_json::{Value, json};

use crate::profile::os_ids::UAC_POLICY_SYSTEM;

/// The value that turns UAC on.
pub const ENABLE_LUA: &str = "EnableLUA";
/// What the native prompt does for standard users.
pub const CONSENT_PROMPT_BEHAVIOR_USER: &str = "ConsentPromptBehaviorUser";
/// The OS default of `ConsentPromptBehaviorUser` (prompt for credentials).
pub const CONSENT_USER_DEFAULT: u32 = 3;
/// `ConsentPromptBehaviorUser`: deny elevation requests automatically.
pub const CONSENT_USER_AUTO_DENY: u32 = 0;

/// How the device compares with what the policy needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UacCompliance {
    /// Everything as required.
    Compliant,
    /// UAC is on, but a setting has drifted from what the policy needs.
    Drift,
    /// UAC is off (or cannot be read): consent replacement cannot work.
    NonCompliant,
}

impl UacCompliance {
    /// A stable name for events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::Drift => "drift",
            Self::NonCompliant => "non_compliant",
        }
    }
}

/// One checked setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacFinding {
    /// The registry value name.
    pub setting: &'static str,
    /// The value read (`None` when missing or not a DWORD).
    pub actual: Option<u32>,
    /// The values accepted.
    pub expected: Vec<u32>,
    /// The value the agent would write to fix it.
    pub remediation: u32,
    /// Whether the setting is as required.
    pub ok: bool,
}

/// What the check knows besides the registry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UacHealthInput {
    /// `EnableLUA` as the agent read it when it started after the last
    /// boot, if recorded.
    pub boot_enable_lua: Option<u32>,
    /// The agent wrote `EnableLUA` since the last boot.
    pub enable_lua_written: bool,
}

/// The result of the check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacHealthReport {
    /// The overall state.
    pub compliance: UacCompliance,
    /// Each setting checked.
    pub findings: Vec<UacFinding>,
    /// A change to `EnableLUA` waits for a restart.
    pub pending_reboot: bool,
    /// A registry read failed; the state is unknown and reported as
    /// non-compliant.
    pub read_error: Option<String>,
}

/// Reads a DWORD; a value of another type reads as `None`.
fn dword(registry: &dyn Registry, name: &str) -> Result<Option<u32>, String> {
    match registry.value(Hive::LocalMachine, UAC_POLICY_SYSTEM, name) {
        Ok(Some(RegistryValue::Dword(n))) => Ok(Some(n)),
        Ok(_) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// The `ConsentPromptBehaviorUser` values `policy` accepts.
#[must_use]
pub fn accepted_consent_user(policy: &UacPolicy) -> Vec<u32> {
    if policy.block_over_the_shoulder_native_credentials {
        vec![CONSENT_USER_AUTO_DENY]
    } else {
        vec![CONSENT_USER_AUTO_DENY, 1, CONSENT_USER_DEFAULT]
    }
}

/// Checks UAC against `policy`.
#[must_use]
pub fn check(
    registry: &dyn Registry,
    policy: &UacPolicy,
    input: UacHealthInput,
) -> UacHealthReport {
    let read = dword(registry, ENABLE_LUA)
        .and_then(|lua| dword(registry, CONSENT_PROMPT_BEHAVIOR_USER).map(|cpu| (lua, cpu)));
    let (lua, cpu) = match read {
        Ok(values) => values,
        Err(e) => {
            return UacHealthReport {
                compliance: UacCompliance::NonCompliant,
                findings: Vec::new(),
                pending_reboot: false,
                read_error: Some(e),
            };
        }
    };
    // A missing `EnableLUA` is the OS default: on.
    let lua_effective = lua.unwrap_or(1);
    let cpu_effective = cpu.unwrap_or(CONSENT_USER_DEFAULT);
    let accepted = accepted_consent_user(policy);
    let findings = vec![
        UacFinding {
            setting: ENABLE_LUA,
            actual: lua,
            ok: lua_effective == 1,
            expected: vec![1],
            remediation: 1,
        },
        UacFinding {
            setting: CONSENT_PROMPT_BEHAVIOR_USER,
            actual: cpu,
            ok: accepted.contains(&cpu_effective),
            expected: accepted,
            remediation: CONSENT_USER_AUTO_DENY,
        },
    ];
    let compliance = if !findings[0].ok {
        UacCompliance::NonCompliant
    } else if !findings[1].ok {
        UacCompliance::Drift
    } else {
        UacCompliance::Compliant
    };
    let pending_reboot = input.enable_lua_written
        || input
            .boot_enable_lua
            .is_some_and(|b| b.min(1) != lua_effective.min(1));
    UacHealthReport {
        compliance,
        findings,
        pending_reboot,
        read_error: None,
    }
}

impl UacHealthReport {
    /// The registry writes that would make the device compliant.
    #[must_use]
    pub fn remediation(&self) -> Vec<(&'static str, u32)> {
        self.findings
            .iter()
            .filter(|f| !f.ok)
            .map(|f| (f.setting, f.remediation))
            .collect()
    }

    /// The E17 evidence record.
    #[must_use]
    pub fn evidence(&self) -> Value {
        let findings: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                json!({
                    "setting": f.setting,
                    "actual": f.actual,
                    "expected": f.expected,
                    "ok": f.ok,
                })
            })
            .collect();
        json!({
            "check": "uac_consent",
            "compliance": self.compliance.as_str(),
            "pending_reboot": self.pending_reboot,
            "findings": findings,
            "read_error": self.read_error,
        })
    }
}

/// Writes the UAC settings. On Windows, the agent's registry writer.
pub trait UacSettingsWriter {
    /// Sets a DWORD under the UAC policy key.
    ///
    /// # Errors
    ///
    /// The OS error, as text.
    fn set_dword(&mut self, name: &str, value: u32) -> Result<(), String>;
}

/// Applies `report`'s remediation and returns the updated input: writing
/// `EnableLUA` marks the device pending reboot.
///
/// # Errors
///
/// The first write that failed; earlier writes stay applied.
pub fn enforce(
    writer: &mut dyn UacSettingsWriter,
    report: &UacHealthReport,
    mut input: UacHealthInput,
) -> Result<UacHealthInput, String> {
    for (name, value) in report.remediation() {
        writer.set_dword(name, value)?;
        if name == ENABLE_LUA {
            input.enable_lua_written = true;
        }
    }
    Ok(input)
}
