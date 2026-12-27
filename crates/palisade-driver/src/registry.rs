//! Optional registry callback plumbing (`CmRegisterCallbackEx`, #111).
//!
//! This issue delivers the mechanism and agent-key protection only. E14
//! containment rules and E18 tamper protection build on [`classify`] and
//! [`decide`]:
//!
//! - **Agent keys** (the agent's settings key and the agent and driver
//!   service keys): a write by a caller without [`PROCESS_TAG_TRUSTED`] is
//!   denied, unless a break-glass window is open (E09).
//! - **Image-file-execution-options keys** (debugger redirection abuse):
//!   writes are reported, never blocked here.

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{
    PROCESS_TAG_TRUSTED, REGISTRY_FLAG_BLOCKED, REGISTRY_FLAG_BREAK_GLASS, RegistryAccessMsg,
    RegistryOperation,
};

use crate::text::{contains_ignore_ascii_case, starts_with_ignore_ascii_case};

/// Kernel paths of the keys agent-key protection covers.
pub const AGENT_KEY_PREFIXES: &[&str] = &[
    r"\REGISTRY\MACHINE\SOFTWARE\Palisade",
    r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\PalisadeAgent",
    r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\PalisadeDriver",
];

/// Path fragment that identifies an image-file-execution-options key.
pub const IFEO_FRAGMENT: &str = r"\Windows NT\CurrentVersion\Image File Execution Options";

/// Which protected area a key belongs to.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryTarget {
    /// Not covered.
    Other = 0,
    /// An agent settings or service key.
    AgentKey = 1,
    /// An image-file-execution-options key.
    ImageExecutionOptions = 2,
}

fn is_under(path: &str, prefix: &str) -> bool {
    starts_with_ignore_ascii_case(path, prefix)
        && matches!(path.as_bytes().get(prefix.len()), None | Some(b'\\'))
}

fn is_control_set_service_key(path: &str) -> bool {
    const PREFIX: &str = r"\REGISTRY\MACHINE\SYSTEM\ControlSet";
    if !starts_with_ignore_ascii_case(path, PREFIX) {
        return false;
    }
    let Some(rest) = path.get(PREFIX.len()..) else {
        return false;
    };
    let Some(sep) = rest.find('\\') else {
        return false;
    };
    let Some(digits) = rest.get(..sep) else {
        return false;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(tail) = rest.get(sep..) else {
        return false;
    };
    is_under(tail, r"\Services\PalisadeAgent") || is_under(tail, r"\Services\PalisadeDriver")
}

/// Joins an optional root registry key path with `complete_name` (as supplied
/// by `REG_CREATE_KEY_INFORMATION`). If `complete_name` starts with `\` or
/// `root_path` is empty, `complete_name` is used directly.
#[must_use]
pub fn join_registry_path<const N: usize>(
    root_path: &str,
    complete_name: &str,
) -> crate::text::Utf8Buf<N> {
    let mut out = crate::text::Utf8Buf::new();
    if root_path.is_empty() || complete_name.starts_with('\\') {
        let _ = out.push_str(complete_name);
        return out;
    }
    let _ = out.push_str(root_path);
    if !complete_name.is_empty() {
        if !root_path.ends_with('\\') {
            let _ = out.push_str("\\");
        }
        let _ = out.push_str(complete_name);
    }
    out
}

/// Classifies a kernel key path (`\REGISTRY\MACHINE\...`).
#[must_use]
pub fn classify(key_path: &str) -> RegistryTarget {
    if AGENT_KEY_PREFIXES.iter().any(|p| is_under(key_path, p))
        || is_control_set_service_key(key_path)
    {
        RegistryTarget::AgentKey
    } else if contains_ignore_ascii_case(key_path, IFEO_FRAGMENT) {
        RegistryTarget::ImageExecutionOptions
    } else {
        RegistryTarget::Other
    }
}

/// What the registry pre-operation callback does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryVerdict {
    /// Let the operation through silently.
    Allow,
    /// Let it through and record it.
    Report,
    /// Fail it with `STATUS_ACCESS_DENIED` and record it.
    Deny,
}

/// Decides one write operation on `target`.
#[must_use]
pub fn decide(
    target: RegistryTarget,
    caller_pid: u32,
    caller_tags: u32,
    protection_enabled: bool,
    break_glass_active: bool,
) -> RegistryVerdict {
    // The System process and kernel-mode callers are not blocked.
    if caller_pid <= 4 {
        return RegistryVerdict::Allow;
    }
    match target {
        RegistryTarget::Other => RegistryVerdict::Allow,
        RegistryTarget::ImageExecutionOptions => RegistryVerdict::Report,
        RegistryTarget::AgentKey => {
            if !protection_enabled || caller_tags & PROCESS_TAG_TRUSTED != 0 {
                RegistryVerdict::Allow
            } else if break_glass_active {
                RegistryVerdict::Report
            } else {
                RegistryVerdict::Deny
            }
        }
    }
}

/// One registry write, as the pre-operation callback saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryWrite<'a> {
    /// Calling process.
    pub caller_pid: u32,
    /// Caller start key (`0` when unknown).
    pub caller_start_key: u64,
    /// The operation.
    pub operation: RegistryOperation,
    /// Kernel key path.
    pub key_path: &'a str,
    /// Value name for value operations (empty otherwise).
    pub value_name: &'a str,
}

/// Builds the record for a reported or denied operation.
#[must_use]
pub fn record(
    write: &RegistryWrite<'_>,
    target: RegistryTarget,
    verdict: RegistryVerdict,
    break_glass_active: bool,
) -> RegistryAccessMsg {
    let mut msg = RegistryAccessMsg::new(0, write.caller_pid, write.operation);
    msg.caller_start_key = write.caller_start_key;
    msg.target = target as u32;
    if verdict == RegistryVerdict::Deny {
        msg.flags |= REGISTRY_FLAG_BLOCKED;
    }
    if break_glass_active && target == RegistryTarget::AgentKey {
        msg.flags |= REGISTRY_FLAG_BREAK_GLASS;
    }
    msg.set_key_path_truncating(write.key_path);
    msg.set_value_name_truncating(write.value_name);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_is_case_insensitive_and_component_exact() {
        assert_eq!(
            classify(r"\Registry\Machine\Software\Palisade\Agent"),
            RegistryTarget::AgentKey
        );
        assert_eq!(
            classify(r"\REGISTRY\MACHINE\SOFTWARE\Palisade"),
            RegistryTarget::AgentKey
        );
        assert_eq!(
            classify(r"\REGISTRY\MACHINE\SOFTWARE\PalisadeOther"),
            RegistryTarget::Other
        );
        assert_eq!(
            classify(
                r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\PalisadeAgent\Parameters"
            ),
            RegistryTarget::AgentKey
        );
        assert_eq!(
            classify(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\PalisadeDriver"),
            RegistryTarget::AgentKey
        );
        assert_eq!(
            classify(r"\Registry\Machine\System\ControlSet002\Services\PalisadeAgent\Parameters"),
            RegistryTarget::AgentKey
        );
        assert_eq!(
            classify(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\PalisadeDriverExtra"),
            RegistryTarget::Other
        );
        assert_eq!(
            classify(r"\REGISTRY\MACHINE\SYSTEM\ControlSetFoo\Services\PalisadeDriver"),
            RegistryTarget::Other
        );
        let joined: crate::text::Utf8Buf<128> = join_registry_path(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services",
            "PalisadeDriver",
        );
        assert_eq!(classify(joined.as_str()), RegistryTarget::AgentKey);
        let abs: crate::text::Utf8Buf<128> = join_registry_path(
            r"\REGISTRY\MACHINE\SOFTWARE\Other",
            r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent",
        );
        assert_eq!(classify(abs.as_str()), RegistryTarget::AgentKey);
        assert_eq!(
            classify(
                r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe"
            ),
            RegistryTarget::ImageExecutionOptions
        );
        assert_eq!(
            classify(r"\REGISTRY\USER\S-1-5-21\Software"),
            RegistryTarget::Other
        );
    }

    #[test]
    fn agent_keys_are_denied_to_untrusted_callers() {
        let t = RegistryTarget::AgentKey;
        assert_eq!(decide(t, 1200, 0, true, false), RegistryVerdict::Deny);
        assert_eq!(
            decide(t, 1200, PROCESS_TAG_TRUSTED, true, false),
            RegistryVerdict::Allow
        );
        assert_eq!(decide(t, 1200, 0, true, true), RegistryVerdict::Report);
        assert_eq!(decide(t, 1200, 0, false, false), RegistryVerdict::Allow);
        assert_eq!(decide(t, 4, 0, true, false), RegistryVerdict::Allow);
        assert_eq!(
            decide(RegistryTarget::ImageExecutionOptions, 1200, 0, true, false),
            RegistryVerdict::Report
        );
        let write = RegistryWrite {
            caller_pid: 1200,
            caller_start_key: 7,
            operation: RegistryOperation::SetValue,
            key_path: r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent",
            value_name: "Mode",
        };
        let rec = record(&write, t, RegistryVerdict::Deny, false);
        assert_ne!(rec.flags & REGISTRY_FLAG_BLOCKED, 0);
        assert_eq!(rec.target, RegistryTarget::AgentKey as u32);
        assert_eq!(rec.value_name_str(), Some("Mode"));
    }
}
