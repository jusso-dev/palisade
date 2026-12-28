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
    MAX_ABI_PATH_BYTES, PROCESS_TAG_TRUSTED, REGISTRY_FLAG_BLOCKED, REGISTRY_FLAG_BREAK_GLASS,
    RegistryAccessMsg, RegistryOperation,
};

use crate::text::{Utf8Buf, contains_ignore_ascii_case, starts_with_ignore_ascii_case};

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

fn push_collapsed<const N: usize>(out: &mut Utf8Buf<N>, s: &str, prev_sep: &mut bool) {
    let mut encoded = [0u8; 4];
    for c in s.chars() {
        if c == '\\' {
            if !*prev_sep {
                if !out.push_str("\\") {
                    break;
                }
                *prev_sep = true;
            }
        } else {
            if !out.push_str(c.encode_utf8(&mut encoded)) {
                break;
            }
            *prev_sep = false;
        }
    }
}

fn normalize_registry_utf16_inner<const N: usize>(
    units: impl IntoIterator<Item = u16>,
    strip_leading_sep: bool,
) -> Utf8Buf<N> {
    let mut out = Utf8Buf::new();
    let mut pending_sep = false;
    let mut seen_non_sep = false;
    let mut encoded = [0u8; 4];
    for decoded in char::decode_utf16(units) {
        let c = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
        if c == '\\' {
            if !strip_leading_sep || seen_non_sep {
                pending_sep = true;
            }
        } else {
            if pending_sep {
                if !out.push_str("\\") {
                    break;
                }
                pending_sep = false;
            }
            seen_non_sep = true;
            if !out.push_str(c.encode_utf8(&mut encoded)) {
                break;
            }
        }
    }
    out
}

/// Decodes a UTF-16 kernel registry path directly into a fixed-capacity UTF-8
/// buffer while collapsing consecutive `\` separators and trimming trailing
/// `\` separators before truncation can occur.
#[must_use]
pub fn normalize_registry_utf16<const N: usize>(
    units: impl IntoIterator<Item = u16>,
) -> Utf8Buf<N> {
    normalize_registry_utf16_inner(units, false)
}

/// Decodes a UTF-16 relative registry name (such as `REG_RENAME_KEY_INFORMATION::NewName`)
/// while stripping leading `\` separators, collapsing consecutive `\` separators,
/// and trimming trailing `\` separators before truncation can occur.
#[must_use]
pub fn normalize_registry_relative_utf16<const N: usize>(
    units: impl IntoIterator<Item = u16>,
) -> Utf8Buf<N> {
    normalize_registry_utf16_inner(units, true)
}

/// Normalises a kernel registry path without allocating: collapses consecutive
/// `\` separators into a single `\` and trims trailing `\` separators.
#[must_use]
pub fn normalize_registry_path<const N: usize>(path: &str) -> Utf8Buf<N> {
    let mut out = Utf8Buf::new();
    let mut prev_sep = false;
    push_collapsed(&mut out, path.trim_end_matches('\\'), &mut prev_sep);
    out
}

/// Joins an optional root registry key path with `complete_name` (as supplied
/// by `REG_CREATE_KEY_INFORMATION`), collapsing consecutive `\` separators and
/// trimming trailing `\` separators. If `complete_name` starts with `\` or
/// `root_path` is empty, `complete_name` is normalised directly.
#[must_use]
pub fn join_registry_path<const N: usize>(root_path: &str, complete_name: &str) -> Utf8Buf<N> {
    if root_path.is_empty() || complete_name.starts_with('\\') {
        return normalize_registry_path(complete_name);
    }
    let complete_trimmed = complete_name.trim_end_matches('\\');
    if complete_trimmed.is_empty() {
        return normalize_registry_path(root_path);
    }
    let mut out = Utf8Buf::new();
    let mut prev_sep = false;
    push_collapsed(&mut out, root_path, &mut prev_sep);
    if !prev_sep {
        let _ = out.push_str("\\");
        prev_sep = true;
    }
    push_collapsed(&mut out, complete_trimmed, &mut prev_sep);
    out
}

/// Builds the destination kernel key path for a `RegNtPreRenameKey` operation
/// by replacing the last component of `source_key_path` with `new_name`.
#[must_use]
pub fn rename_destination_path<const N: usize>(
    source_key_path: &str,
    new_name: &str,
) -> Utf8Buf<N> {
    let norm_src: Utf8Buf<N> = normalize_registry_path(source_key_path);
    let rel = new_name.trim_start_matches('\\');
    if rel.is_empty() {
        return norm_src;
    }
    let parent = match norm_src.as_str().rfind('\\') {
        Some(sep) => norm_src.as_str().get(..sep).unwrap_or(""),
        None => "",
    };
    if parent.is_empty() {
        return normalize_registry_path(rel);
    }
    join_registry_path(parent, rel)
}

fn is_control_set_ancestor(path: &str) -> bool {
    const PREFIX: &str = r"\REGISTRY\MACHINE\SYSTEM\ControlSet";
    if !starts_with_ignore_ascii_case(path, PREFIX) {
        return false;
    }
    let Some(rest) = path.get(PREFIX.len()..) else {
        return false;
    };
    match rest.find('\\') {
        None => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        Some(sep) => {
            let Some(digits) = rest.get(..sep) else {
                return false;
            };
            let Some(tail) = rest.get(sep..) else {
                return false;
            };
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && tail.eq_ignore_ascii_case(r"\Services")
        }
    }
}

/// Returns `true` when `key_path` is a strict ancestor of any protected agent
/// or driver registry key (e.g. `\REGISTRY\MACHINE\SOFTWARE` or
/// `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services`), where a whole-subtree
/// restore, replace, unload, or rename would overwrite or detach protected keys.
#[must_use]
pub fn is_ancestor_of_protected_key(key_path: &str) -> bool {
    let norm: Utf8Buf<MAX_ABI_PATH_BYTES> = normalize_registry_path(key_path);
    let path = norm.as_str();
    if path.is_empty() {
        return false;
    }
    AGENT_KEY_PREFIXES.iter().any(|prefix| {
        starts_with_ignore_ascii_case(prefix, path)
            && matches!(prefix.as_bytes().get(path.len()), Some(b'\\'))
    }) || is_control_set_ancestor(path)
}

/// Classifies a kernel key path (`\REGISTRY\MACHINE\...`) after collapsing
/// consecutive `\` separators and trimming trailing `\` separators.
#[must_use]
pub fn classify(key_path: &str) -> RegistryTarget {
    let norm: Utf8Buf<MAX_ABI_PATH_BYTES> = normalize_registry_path(key_path);
    let path = norm.as_str();
    if AGENT_KEY_PREFIXES.iter().any(|p| is_under(path, p)) || is_control_set_service_key(path) {
        RegistryTarget::AgentKey
    } else if contains_ignore_ascii_case(path, IFEO_FRAGMENT) {
        RegistryTarget::ImageExecutionOptions
    } else {
        RegistryTarget::Other
    }
}

/// Classifies a kernel key path for whole-subtree operations (`RestoreKey`,
/// `ReplaceKey`, `UnLoadKey`, `RenameKey`), treating ancestors of protected
/// keys as [`RegistryTarget::AgentKey`].
#[must_use]
pub fn classify_subtree_op(key_path: &str) -> RegistryTarget {
    if is_ancestor_of_protected_key(key_path) {
        RegistryTarget::AgentKey
    } else {
        classify(key_path)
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

    #[test]
    fn duplicate_and_trailing_backslashes_are_normalised_before_classification() {
        assert_eq!(
            normalize_registry_path::<128>(r"\\REGISTRY\\MACHINE\\SOFTWARE\\Palisade\\Agent\\\")
                .as_str(),
            r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent"
        );
        assert_eq!(
            classify(r"\REGISTRY\MACHINE\SOFTWARE\\Palisade\Agent"),
            RegistryTarget::AgentKey
        );
        assert_eq!(
            classify(
                r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\\PalisadeDriver\\Parameters\"
            ),
            RegistryTarget::AgentKey
        );
        let joined: Utf8Buf<128> = join_registry_path(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\",
            r"Services\\PalisadeDriver\\Parameters\",
        );
        assert_eq!(
            joined.as_str(),
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\PalisadeDriver\Parameters"
        );
        assert_eq!(classify(joined.as_str()), RegistryTarget::AgentKey);
        assert_eq!(
            classify(
                r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe"
            ),
            RegistryTarget::ImageExecutionOptions
        );
    }

    #[test]
    fn ancestors_of_protected_keys_and_rename_destinations_are_detected() {
        for ancestor in [
            r"\REGISTRY",
            r"\REGISTRY\MACHINE",
            r"\REGISTRY\MACHINE\SOFTWARE",
            r"\REGISTRY\MACHINE\SOFTWARE\\",
            r"\REGISTRY\MACHINE\SYSTEM",
            r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet",
            r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services",
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001",
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services",
            r"\REGISTRY\MACHINE\SYSTEM\\ControlSet002\\Services\",
        ] {
            assert!(is_ancestor_of_protected_key(ancestor), "{ancestor}");
            assert_eq!(
                classify_subtree_op(ancestor),
                RegistryTarget::AgentKey,
                "{ancestor}"
            );
        }
        for non_ancestor in [
            "",
            r"\",
            r"\REGISTRY\MACHINE\SOFT",
            r"\REGISTRY\MACHINE\SOFTWARE\Other",
            r"\REGISTRY\MACHINE\SOFTWARE\Palisade",
            r"\REGISTRY\MACHINE\SYSTEM\ControlSetFoo\Services",
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control",
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Other",
            r"\REGISTRY\USER\S-1-5-21",
        ] {
            assert!(
                !is_ancestor_of_protected_key(non_ancestor),
                "{non_ancestor}"
            );
        }
        let dest: Utf8Buf<128> =
            rename_destination_path(r"\REGISTRY\MACHINE\SOFTWARE\TempKey", "Palisade");
        assert_eq!(dest.as_str(), r"\REGISTRY\MACHINE\SOFTWARE\Palisade");
        assert_eq!(classify(dest.as_str()), RegistryTarget::AgentKey);

        let dest_svc: Utf8Buf<128> = rename_destination_path(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\TmpSvc\",
            r"\PalisadeDriver\",
        );
        assert_eq!(
            dest_svc.as_str(),
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\PalisadeDriver"
        );
        assert_eq!(classify(dest_svc.as_str()), RegistryTarget::AgentKey);
    }

    #[test]
    fn streaming_utf16_normalizer_defeats_overlong_backslash_padding() {
        // >MAX_ABI_PATH_BYTES consecutive backslashes before a protected tail must
        // collapse while decoding UTF-16 so the tail is never truncated away.
        let mut padded = std::string::String::from(r"\REGISTRY\MACHINE\SOFTWARE\");
        for _ in 0..(MAX_ABI_PATH_BYTES + 128) {
            padded.push('\\');
        }
        padded.push_str(r"Palisade\Agent\\\");
        let norm: Utf8Buf<MAX_ABI_PATH_BYTES> = normalize_registry_utf16(padded.encode_utf16());
        assert!(!norm.truncated());
        assert_eq!(norm.as_str(), r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent");
        assert_eq!(classify(norm.as_str()), RegistryTarget::AgentKey);

        // Relative CreateKeyEx CompleteName padded with >512 backslashes.
        let mut padded_rel = std::string::String::from("Services");
        for _ in 0..(MAX_ABI_PATH_BYTES + 64) {
            padded_rel.push('\\');
        }
        padded_rel.push_str(r"PalisadeDriver\\Parameters\");
        let rel_norm: Utf8Buf<MAX_ABI_PATH_BYTES> =
            normalize_registry_utf16(padded_rel.encode_utf16());
        let joined: Utf8Buf<MAX_ABI_PATH_BYTES> =
            join_registry_path(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001", rel_norm.as_str());
        assert_eq!(
            joined.as_str(),
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\PalisadeDriver\Parameters"
        );
        assert_eq!(classify(joined.as_str()), RegistryTarget::AgentKey);

        // RenameKey NewName padded with >512 leading backslashes.
        let mut padded_new_name = std::string::String::new();
        for _ in 0..(MAX_ABI_PATH_BYTES + 128) {
            padded_new_name.push('\\');
        }
        padded_new_name.push_str(r"Palisade\\\");
        let new_name: Utf8Buf<MAX_ABI_PATH_BYTES> =
            normalize_registry_relative_utf16(padded_new_name.encode_utf16());
        assert!(!new_name.truncated());
        assert_eq!(new_name.as_str(), "Palisade");
        let dest: Utf8Buf<MAX_ABI_PATH_BYTES> =
            rename_destination_path(r"\REGISTRY\MACHINE\SOFTWARE\TempKey", new_name.as_str());
        assert_eq!(dest.as_str(), r"\REGISTRY\MACHINE\SOFTWARE\Palisade");
        assert_eq!(classify(dest.as_str()), RegistryTarget::AgentKey);

        // Pure backslashes normalise to empty.
        let slashes = "\\".repeat(MAX_ABI_PATH_BYTES + 32);
        let empty: Utf8Buf<MAX_ABI_PATH_BYTES> = normalize_registry_utf16(slashes.encode_utf16());
        assert_eq!(empty.as_str(), "");
    }
}
