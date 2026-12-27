//! The `process_access` section of a containment profile (#174).
//!
//! It decides the rights a contained process may hold on a handle to
//! another process (or one of its threads), the way an object-manager
//! pre-operation callback does on `PsProcessType` and `PsThreadType`:
//!
//! - `allow`: the open is not changed.
//! - `deny`: every listed right is removed, and so is anything beyond the
//!   query-limited and synchronise rights the callback cannot fail an open
//!   for. The caller gets a handle it can do nothing harmful with.
//! - `strip`: only the listed rights are removed from the requested mask,
//!   which is less disruptive than a failure.
//!
//! The first matching rule wins (rules are short and ordered by the
//! author). With `deny_injection` set, a contained process is also denied
//! `vm_write`, `vm_operation` and `create_thread` on every process that is
//! not its descendant, after the rules.
//!
//! The access-right bits are the documented process and thread access
//! masks, so [`AccessDecision::granted_access`] can be applied to the
//! callback's `DesiredAccess` as it is.

use palisade_core::Mode;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::env::Environment;
use super::glob::{Glob, fold};
use super::safety;
use super::{AccessDecision, Actor, MatchedBy, Section, Verdict, critical_exempt};

/// One access right on a process or thread handle.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ProcessRight {
    /// `PROCESS_TERMINATE` / `THREAD_TERMINATE`.
    Terminate,
    /// `PROCESS_VM_READ`.
    VmRead,
    /// `PROCESS_VM_WRITE`.
    VmWrite,
    /// `PROCESS_VM_OPERATION`.
    VmOperation,
    /// `PROCESS_CREATE_THREAD`.
    CreateThread,
    /// `PROCESS_CREATE_PROCESS` (parent spoofing and handle inheritance).
    CreateProcess,
    /// `PROCESS_DUP_HANDLE`.
    DupHandle,
    /// `PROCESS_SUSPEND_RESUME` / `THREAD_SUSPEND_RESUME`.
    SuspendResume,
    /// `PROCESS_SET_INFORMATION` / `THREAD_SET_INFORMATION` and
    /// `THREAD_SET_CONTEXT`.
    SetInfo,
    /// `WRITE_DAC` / `WRITE_OWNER` (ACL or ownership modification).
    WriteSecurity,
    /// `PROCESS_QUERY_LIMITED_INFORMATION`. Listing it in a `deny` rule
    /// keeps it: it is the right a denied open is left with.
    QueryLimitedOk,
}

/// Process access-mask bits.
pub mod mask {
    /// `PROCESS_TERMINATE`.
    pub const PROCESS_TERMINATE: u32 = 0x0001;
    /// `PROCESS_CREATE_THREAD`.
    pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
    /// `PROCESS_VM_OPERATION`.
    pub const PROCESS_VM_OPERATION: u32 = 0x0008;
    /// `PROCESS_VM_READ`.
    pub const PROCESS_VM_READ: u32 = 0x0010;
    /// `PROCESS_VM_WRITE`.
    pub const PROCESS_VM_WRITE: u32 = 0x0020;
    /// `PROCESS_DUP_HANDLE`.
    pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
    /// `PROCESS_CREATE_PROCESS` (parent spoofing).
    pub const PROCESS_CREATE_PROCESS: u32 = 0x0080;
    /// `PROCESS_SET_QUOTA`.
    pub const PROCESS_SET_QUOTA: u32 = 0x0100;
    /// `PROCESS_SET_INFORMATION`.
    pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
    /// `PROCESS_QUERY_INFORMATION`.
    pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    /// `PROCESS_SUSPEND_RESUME`.
    pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    /// `PROCESS_QUERY_LIMITED_INFORMATION`.
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    /// `THREAD_TERMINATE`.
    pub const THREAD_TERMINATE: u32 = 0x0001;
    /// `THREAD_SUSPEND_RESUME`.
    pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;
    /// `THREAD_ALERT`.
    pub const THREAD_ALERT: u32 = 0x0004;
    /// `THREAD_GET_CONTEXT`.
    pub const THREAD_GET_CONTEXT: u32 = 0x0008;
    /// `THREAD_SET_CONTEXT`.
    pub const THREAD_SET_CONTEXT: u32 = 0x0010;
    /// `THREAD_SET_INFORMATION`.
    pub const THREAD_SET_INFORMATION: u32 = 0x0020;
    /// `THREAD_QUERY_INFORMATION`.
    pub const THREAD_QUERY_INFORMATION: u32 = 0x0040;
    /// `THREAD_SET_THREAD_TOKEN`.
    pub const THREAD_SET_THREAD_TOKEN: u32 = 0x0080;
    /// `THREAD_IMPERSONATE`.
    pub const THREAD_IMPERSONATE: u32 = 0x0100;
    /// `THREAD_DIRECT_IMPERSONATION`.
    pub const THREAD_DIRECT_IMPERSONATION: u32 = 0x0200;
    /// `THREAD_QUERY_LIMITED_INFORMATION`.
    pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
    /// `DELETE`.
    pub const DELETE: u32 = 0x0001_0000;
    /// `READ_CONTROL`.
    pub const READ_CONTROL: u32 = 0x0002_0000;
    /// `WRITE_DAC`.
    pub const WRITE_DAC: u32 = 0x0004_0000;
    /// `WRITE_OWNER`.
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    /// `SYNCHRONIZE`.
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    /// `MAXIMUM_ALLOWED` (delivered unexpanded to object callbacks).
    pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    /// `GENERIC_ALL`.
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    /// `GENERIC_EXECUTE`.
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    /// `GENERIC_WRITE`.
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// `GENERIC_READ`.
    pub const GENERIC_READ: u32 = 0x8000_0000;
    /// `PsProcessType` mapping for `GENERIC_READ`.
    pub const PROCESS_GENERIC_READ: u32 =
        READ_CONTROL | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
    /// `PsProcessType` mapping for `GENERIC_WRITE`.
    pub const PROCESS_GENERIC_WRITE: u32 = READ_CONTROL
        | PROCESS_TERMINATE
        | PROCESS_CREATE_THREAD
        | PROCESS_VM_OPERATION
        | PROCESS_VM_WRITE
        | PROCESS_DUP_HANDLE
        | PROCESS_CREATE_PROCESS
        | PROCESS_SET_QUOTA
        | PROCESS_SET_INFORMATION
        | PROCESS_SUSPEND_RESUME;
    /// `PsProcessType` mapping for `GENERIC_EXECUTE`.
    pub const PROCESS_GENERIC_EXECUTE: u32 =
        READ_CONTROL | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
    /// `PROCESS_ALL_ACCESS` (`PsProcessType` mapping for `GENERIC_ALL`).
    pub const PROCESS_ALL_ACCESS: u32 =
        DELETE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE | 0xFFFF;
    /// `PsThreadType` mapping for `GENERIC_READ`.
    pub const THREAD_GENERIC_READ: u32 =
        READ_CONTROL | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION;
    /// `PsThreadType` mapping for `GENERIC_WRITE`.
    pub const THREAD_GENERIC_WRITE: u32 = READ_CONTROL
        | THREAD_TERMINATE
        | THREAD_SUSPEND_RESUME
        | THREAD_ALERT
        | THREAD_SET_CONTEXT
        | THREAD_SET_INFORMATION;
    /// `PsThreadType` mapping for `GENERIC_EXECUTE`.
    pub const THREAD_GENERIC_EXECUTE: u32 =
        READ_CONTROL | SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION;
    /// `THREAD_ALL_ACCESS` (`PsThreadType` mapping for `GENERIC_ALL`).
    pub const THREAD_ALL_ACCESS: u32 =
        DELETE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE | 0xFFFF;
    /// What a denied process open keeps.
    pub const PROCESS_DENIED_KEEPS: u32 =
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL;
    /// What a denied thread open keeps.
    pub const THREAD_DENIED_KEEPS: u32 =
        THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL;
}

/// Expands `GENERIC_*` bits to their `PsProcessType` or `PsThreadType`
/// specific and standard masks (mirroring `RtlMapGenericMask`) and clears the
/// generic bits.
#[must_use]
pub const fn expand_generic(access: u32, thread: bool) -> u32 {
    use mask::*;
    let mut out = access & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
    if thread {
        if access & GENERIC_READ != 0 {
            out |= THREAD_GENERIC_READ;
        }
        if access & GENERIC_WRITE != 0 {
            out |= THREAD_GENERIC_WRITE;
        }
        if access & GENERIC_EXECUTE != 0 {
            out |= THREAD_GENERIC_EXECUTE;
        }
        if access & GENERIC_ALL != 0 {
            out |= THREAD_ALL_ACCESS;
        }
    } else {
        if access & GENERIC_READ != 0 {
            out |= PROCESS_GENERIC_READ;
        }
        if access & GENERIC_WRITE != 0 {
            out |= PROCESS_GENERIC_WRITE;
        }
        if access & GENERIC_EXECUTE != 0 {
            out |= PROCESS_GENERIC_EXECUTE;
        }
        if access & GENERIC_ALL != 0 {
            out |= PROCESS_ALL_ACCESS;
        }
    }
    out
}

impl ProcessRight {
    /// The process-handle bits of the right.
    #[must_use]
    pub const fn process_bits(self) -> u32 {
        use mask::*;
        match self {
            Self::Terminate => PROCESS_TERMINATE,
            Self::VmRead => PROCESS_VM_READ,
            Self::VmWrite => PROCESS_VM_WRITE,
            Self::VmOperation => PROCESS_VM_OPERATION,
            Self::CreateThread => PROCESS_CREATE_THREAD,
            Self::CreateProcess => PROCESS_CREATE_PROCESS,
            Self::DupHandle => PROCESS_DUP_HANDLE,
            Self::SuspendResume => PROCESS_SUSPEND_RESUME,
            Self::SetInfo => PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA,
            Self::WriteSecurity => WRITE_DAC | WRITE_OWNER,
            Self::QueryLimitedOk => 0,
        }
    }

    /// The thread-handle bits of the right.
    #[must_use]
    pub const fn thread_bits(self) -> u32 {
        use mask::*;
        match self {
            Self::Terminate => THREAD_TERMINATE,
            Self::SuspendResume => THREAD_SUSPEND_RESUME,
            Self::SetInfo => {
                THREAD_SET_INFORMATION
                    | THREAD_SET_CONTEXT
                    | THREAD_SET_THREAD_TOKEN
                    | THREAD_IMPERSONATE
                    | THREAD_DIRECT_IMPERSONATION
            }
            // Writing a thread's context is how code is run in it.
            Self::CreateThread | Self::VmWrite => THREAD_SET_CONTEXT,
            Self::WriteSecurity => WRITE_DAC | WRITE_OWNER,
            Self::VmRead
            | Self::VmOperation
            | Self::CreateProcess
            | Self::DupHandle
            | Self::QueryLimitedOk => 0,
        }
    }

    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terminate => "terminate",
            Self::VmRead => "vm_read",
            Self::VmWrite => "vm_write",
            Self::VmOperation => "vm_operation",
            Self::CreateThread => "create_thread",
            Self::CreateProcess => "create_process",
            Self::DupHandle => "dup_handle",
            Self::SuspendResume => "suspend_resume",
            Self::SetInfo => "set_info",
            Self::WriteSecurity => "write_security",
            Self::QueryLimitedOk => "query_limited_ok",
        }
    }

    /// Every right.
    pub const ALL: [Self; 11] = [
        Self::Terminate,
        Self::VmRead,
        Self::VmWrite,
        Self::VmOperation,
        Self::CreateThread,
        Self::CreateProcess,
        Self::DupHandle,
        Self::SuspendResume,
        Self::SetInfo,
        Self::WriteSecurity,
        Self::QueryLimitedOk,
    ];
}

/// The bits of `rights` on a process (or thread) handle.
#[must_use]
pub fn rights_mask(rights: &[ProcessRight], thread: bool) -> u32 {
    rights.iter().fold(0, |m, r| {
        m | if thread {
            r.thread_bits()
        } else {
            r.process_bits()
        }
    })
}

/// The rights a requested mask asks for (for reports), expanding `GENERIC_*`
/// and treating `MAXIMUM_ALLOWED` as requesting every right.
#[must_use]
pub fn rights_in(access: u32, thread: bool) -> Vec<ProcessRight> {
    let expanded = expand_generic(access, thread);
    let max_allowed = expanded & mask::MAXIMUM_ALLOWED != 0;
    ProcessRight::ALL
        .into_iter()
        .filter(|r| {
            let bits = if thread {
                r.thread_bits()
            } else {
                r.process_bits()
            };
            bits != 0 && (max_allowed || expanded & bits != 0)
        })
        .collect()
}

/// A built-in group of target processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetGroup {
    /// The local security authority.
    Lsass,
    /// The Palisade agent and its watchdog.
    PalisadeAgent,
    /// Web browsers.
    Browsers,
    /// Office-suite applications.
    Office,
    /// Security tools: the OS anti-malware service, and Palisade.
    SecurityTools,
}

impl TargetGroup {
    /// The image names (lower case) in the group.
    #[must_use]
    pub const fn images(self) -> &'static [&'static str] {
        match self {
            Self::Lsass => &["lsass.exe"],
            Self::PalisadeAgent => safety::AGENT_IMAGES,
            Self::Browsers => &[
                "chrome.exe",
                "msedge.exe",
                "firefox.exe",
                "brave.exe",
                "opera.exe",
                "iexplore.exe",
            ],
            Self::Office => &[
                "winword.exe",
                "excel.exe",
                "powerpnt.exe",
                "outlook.exe",
                "msaccess.exe",
                "mspub.exe",
                "onenote.exe",
                "visio.exe",
            ],
            Self::SecurityTools => &[
                "msmpeng.exe",
                "nissrv.exe",
                "mpcmdrun.exe",
                "securityhealthservice.exe",
                "palisade-agent.exe",
                "palisade-watchdog.exe",
            ],
        }
    }

    /// Whether the group needs the image to be in the system directory
    /// or the agent's reported path to count (so a renamed copy elsewhere
    /// is not protected as the real one, and is not exempt either).
    const fn is_os_or_agent(self) -> bool {
        matches!(self, Self::Lsass | Self::PalisadeAgent)
    }
}

/// Which processes a rule targets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetMatch {
    /// Every process.
    Any,
    /// A built-in group.
    Group(TargetGroup),
    /// Image path or bare image-name patterns.
    Image(Vec<String>),
}

impl TargetMatch {
    fn matches(&self, image: &str, env: &Environment) -> bool {
        let folded = fold(image);
        let name = folded
            .rsplit('\\')
            .next()
            .unwrap_or(&folded)
            .to_ascii_lowercase();
        match self {
            Self::Any => true,
            Self::Group(g) if g.is_os_or_agent() => {
                matches!(
                    (g, safety::critical_image(image, env)),
                    (
                        TargetGroup::Lsass,
                        Some(safety::CriticalProcess::Os("lsass.exe"))
                    ) | (
                        TargetGroup::PalisadeAgent,
                        Some(safety::CriticalProcess::Agent(_))
                    )
                )
            }
            Self::Group(g) => g.images().contains(&name.as_str()),
            Self::Image(patterns) => patterns.iter().any(|p| {
                let p = fold(p);
                if p.contains('\\') {
                    Glob::new(&p).matches(&folded)
                } else {
                    Glob::new(&p).matches(&fold(&name))
                }
            }),
        }
    }
}

/// What a rule does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// The open is unchanged.
    Allow,
    /// The open keeps only query-limited and synchronise rights.
    Deny,
    /// The listed rights are removed.
    Strip,
}

/// One process-access rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessAccessRule {
    /// What the rule does.
    pub action: RuleAction,
    /// The target processes.
    pub target_process_match: TargetMatch,
    /// The rights the rule is about. A rule applies only when the open asks
    /// for one of them (or for none listed, an `allow`).
    pub rights: Vec<ProcessRight>,
    /// Whether the rule also covers handles to the target's threads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_threads: bool,
}

/// The `process_access` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessAccessSection {
    /// The rules, first match wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ProcessAccessRule>,
    /// Deny `vm_write`, `vm_operation` and `create_thread` on every
    /// process that is not a descendant of the contained process.
    #[serde(default = "yes")]
    pub deny_injection: bool,
}

const fn yes() -> bool {
    true
}

impl Default for ProcessAccessSection {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            deny_injection: true,
        }
    }
}

/// The rights `deny_injection` removes.
pub const INJECTION_RIGHTS: [ProcessRight; 5] = [
    ProcessRight::VmWrite,
    ProcessRight::VmOperation,
    ProcessRight::CreateThread,
    ProcessRight::CreateProcess,
    ProcessRight::WriteSecurity,
];

/// One handle open to decide.
#[derive(Clone, Debug)]
pub struct ProcessAccessRequest {
    /// The contained process opening the handle.
    pub actor: Actor,
    /// The target process's image path.
    pub target_image: String,
    /// The target process's ID.
    pub target_pid: u32,
    /// The target is the actor or one of its descendants (from #173's
    /// process lineage).
    pub target_is_descendant: bool,
    /// The handle is to a thread, not a process.
    pub thread: bool,
    /// The requested access mask.
    pub desired_access: u32,
}

impl ProcessAccessSection {
    /// Decides `req` in enforce mode.
    #[must_use]
    pub fn evaluate(&self, req: &ProcessAccessRequest, env: &Environment) -> AccessDecision {
        let token = if req.thread {
            "open_thread"
        } else {
            "open_process"
        };
        let requested: Vec<String> = rights_in(req.desired_access, req.thread)
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect();
        let resource = req.target_image.clone();
        if req.actor.is_critical(env) {
            return critical_exempt(
                Section::ProcessAccess,
                token,
                resource,
                requested,
                Some(req.desired_access),
            );
        }
        let mut d = AccessDecision {
            section: Section::ProcessAccess,
            operation: token.to_owned(),
            resource,
            secondary: Some(req.target_pid.to_string()),
            requested,
            denied: None,
            requested_access: Some(req.desired_access),
            granted_access: None,
            verdict: Verdict::Allow,
            matched: MatchedBy::Default,
            mode: Mode::Enforce,
        };
        // A process may always open itself.
        if req.target_pid != 0 && req.target_pid == req.actor.pid {
            return d;
        }
        let keeps = if req.thread {
            mask::THREAD_DENIED_KEEPS
        } else {
            mask::PROCESS_DENIED_KEEPS
        };
        let expanded = expand_generic(req.desired_access, req.thread);
        let mut granted = expanded;
        let mut allowed_bits = 0u32;
        let mut all_allowed = false;
        let mut decided = false;
        for (i, rule) in self.rules.iter().enumerate() {
            if req.thread && !rule.include_threads {
                continue;
            }
            if !rule.target_process_match.matches(&req.target_image, env) {
                continue;
            }
            let any_right = rule.rights.is_empty();
            let bits = rights_mask(&rule.rights, req.thread);
            match rule.action {
                RuleAction::Allow => {
                    if any_right {
                        allowed_bits = u32::MAX;
                        all_allowed = true;
                        d.matched = MatchedBy::Exception(i);
                        decided = true;
                    } else {
                        let has_max = granted & mask::MAXIMUM_ALLOWED != 0;
                        let matches_rule = (bits != 0 && (has_max || expanded & bits != 0))
                            || (rule.rights.contains(&ProcessRight::QueryLimitedOk)
                                && (has_max || expanded & keeps != 0));
                        if matches_rule {
                            allowed_bits |= bits;
                            if expanded & !(allowed_bits | keeps) == 0 {
                                d.matched = MatchedBy::Exception(i);
                                decided = true;
                            }
                        }
                    }
                }
                RuleAction::Deny => {
                    let unallowed = granted & !allowed_bits;
                    let deny_bits = bits & !allowed_bits;
                    let has_max = unallowed & mask::MAXIMUM_ALLOWED != 0;
                    if unallowed & !keeps != 0
                        && (any_right
                            || (deny_bits != 0 && (has_max || unallowed & deny_bits != 0)))
                    {
                        granted &= keeps;
                        d.matched = MatchedBy::Exception(i);
                        d.verdict = Verdict::Deny;
                        decided = true;
                    }
                }
                RuleAction::Strip => {
                    let strip_bits = bits & !allowed_bits;
                    let has_max = granted & mask::MAXIMUM_ALLOWED != 0;
                    if strip_bits != 0 && (has_max || granted & strip_bits != 0) {
                        granted &= !(strip_bits | mask::MAXIMUM_ALLOWED);
                        d.matched = MatchedBy::Exception(i);
                        d.verdict = Verdict::Strip;
                        decided = true;
                    }
                }
            }
            if decided {
                break;
            }
        }
        if self.deny_injection && !req.target_is_descendant && !all_allowed {
            let bits = rights_mask(&INJECTION_RIGHTS, req.thread) & !allowed_bits;
            let has_max = granted & mask::MAXIMUM_ALLOWED != 0;
            if bits != 0 && (has_max || granted & bits != 0) {
                granted &= !(bits | mask::MAXIMUM_ALLOWED);
                if d.verdict == Verdict::Allow {
                    d.verdict = Verdict::Strip;
                    d.matched = MatchedBy::DenyInjection;
                }
            }
        }
        if d.verdict.restricts() {
            d.granted_access = Some(granted);
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::mask::*;
    use super::*;

    fn env() -> Environment {
        let mut env = Environment::for_user("a", "S-1-5-21-1-2-3-1001");
        env.agent_images = vec![r"C:\Program Files\Palisade\palisade-agent.exe".to_owned()];
        env
    }

    fn open(target: &str, access: u32) -> ProcessAccessRequest {
        ProcessAccessRequest {
            actor: Actor {
                pid: 100,
                ..Actor::new(r"C:\Program Files\Suite\winword.exe")
            },
            target_image: target.to_owned(),
            target_pid: 200,
            target_is_descendant: false,
            thread: false,
            desired_access: access,
        }
    }

    #[test]
    fn deny_injection_strips_by_default() {
        let s = ProcessAccessSection::default();
        let d = s.evaluate(
            &open(
                r"C:\Windows\explorer.exe",
                PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Strip);
        assert_eq!(d.matched, MatchedBy::DenyInjection);
        assert_eq!(d.granted_access, Some(PROCESS_QUERY_INFORMATION));
        // Its own children are fair game.
        let mut r = open(r"C:\Windows\splwow64.exe", PROCESS_VM_WRITE);
        r.target_is_descendant = true;
        assert_eq!(s.evaluate(&r, &env()).verdict, Verdict::Allow);
        // Itself too.
        let mut r = open(r"C:\Program Files\Suite\winword.exe", PROCESS_VM_WRITE);
        r.target_pid = 100;
        assert_eq!(s.evaluate(&r, &env()).verdict, Verdict::Allow);
        // Turned off.
        let s = ProcessAccessSection {
            deny_injection: false,
            ..ProcessAccessSection::default()
        };
        assert_eq!(
            s.evaluate(&open(r"C:\Windows\explorer.exe", PROCESS_VM_WRITE), &env())
                .verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn thread_context_is_injection() {
        let s = ProcessAccessSection::default();
        let mut r = open(
            r"C:\Windows\explorer.exe",
            THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
        );
        r.thread = true;
        let d = s.evaluate(&r, &env());
        assert_eq!(d.verdict, Verdict::Strip);
        assert_eq!(d.granted_access, Some(THREAD_SUSPEND_RESUME));
    }

    #[test]
    fn deny_rule_leaves_query_limited() {
        let s = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Deny,
                target_process_match: TargetMatch::Group(TargetGroup::Lsass),
                rights: vec![ProcessRight::VmRead],
                include_threads: false,
            }],
            deny_injection: false,
        };
        let d = s.evaluate(
            &open(
                r"C:\Windows\System32\lsass.exe",
                PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Deny);
        assert_eq!(d.matched, MatchedBy::Exception(0));
        assert_eq!(d.granted_access, Some(PROCESS_QUERY_LIMITED_INFORMATION));
        // A fake lsass is not in the group.
        let d = s.evaluate(&open(r"C:\Users\a\lsass.exe", PROCESS_VM_READ), &env());
        assert_eq!(d.verdict, Verdict::Allow);
        // An open that only asks for what a deny keeps is unchanged.
        let d = s.evaluate(
            &open(
                r"C:\Windows\System32\lsass.exe",
                PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn strip_rule_and_first_match() {
        let s = ProcessAccessSection {
            rules: vec![
                ProcessAccessRule {
                    action: RuleAction::Strip,
                    target_process_match: TargetMatch::Group(TargetGroup::Browsers),
                    rights: vec![ProcessRight::VmRead, ProcessRight::Terminate],
                    include_threads: false,
                },
                ProcessAccessRule {
                    action: RuleAction::Deny,
                    target_process_match: TargetMatch::Any,
                    rights: vec![],
                    include_threads: false,
                },
            ],
            deny_injection: false,
        };
        let d = s.evaluate(
            &open(
                r"C:\Apps\Browser\chrome.exe",
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(
            (d.verdict, d.matched.clone()),
            (Verdict::Strip, MatchedBy::Exception(0))
        );
        assert_eq!(d.granted_access, Some(PROCESS_QUERY_INFORMATION));
        let d = s.evaluate(&open(r"C:\Apps\x.exe", PROCESS_QUERY_INFORMATION), &env());
        assert_eq!(
            (d.verdict, d.matched),
            (Verdict::Deny, MatchedBy::Exception(1))
        );
    }

    #[test]
    fn allow_rule_overrides_deny_injection() {
        let s = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Image(vec!["helper.exe".to_owned()]),
                rights: vec![ProcessRight::VmWrite],
                include_threads: true,
            }],
            deny_injection: true,
        };
        let d = s.evaluate(&open(r"C:\Apps\helper.exe", PROCESS_VM_WRITE), &env());
        assert_eq!(
            (d.verdict, d.matched),
            (Verdict::Allow, MatchedBy::Exception(0))
        );
    }

    #[test]
    fn thread_rules_need_include_threads() {
        let s = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Strip,
                target_process_match: TargetMatch::Any,
                rights: vec![ProcessRight::Terminate],
                include_threads: false,
            }],
            deny_injection: false,
        };
        let mut r = open(r"C:\x.exe", THREAD_TERMINATE);
        r.thread = true;
        assert_eq!(s.evaluate(&r, &env()).verdict, Verdict::Allow);
    }

    #[test]
    fn agent_group_by_reported_path() {
        let m = TargetMatch::Group(TargetGroup::PalisadeAgent);
        assert!(m.matches(r"C:\Program Files\Palisade\palisade-agent.exe", &env()));
        assert!(!m.matches(r"C:\Temp\palisade-agent.exe", &env()));
        let m = TargetMatch::Group(TargetGroup::SecurityTools);
        assert!(m.matches(r"C:\ProgramData\AV\Platform\MsMpEng.exe", &env()));
    }

    #[test]
    fn mask_round_trip() {
        assert_eq!(
            rights_in(PROCESS_VM_WRITE | PROCESS_TERMINATE, false),
            vec![ProcessRight::Terminate, ProcessRight::VmWrite]
        );
        assert_eq!(
            rights_mask(&INJECTION_RIGHTS, false),
            PROCESS_VM_WRITE
                | PROCESS_VM_OPERATION
                | PROCESS_CREATE_THREAD
                | PROCESS_CREATE_PROCESS
                | WRITE_DAC
                | WRITE_OWNER
        );
        assert_eq!(
            rights_mask(&INJECTION_RIGHTS, true),
            THREAD_SET_CONTEXT | WRITE_DAC | WRITE_OWNER
        );
    }

    #[test]
    fn allow_rule_only_exempts_listed_rights_and_never_widens_zero_bit_lists() {
        // 1. Allow [VmRead] must NOT exempt unlisted injection rights from deny_injection.
        let s = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Image(vec!["helper.exe".to_owned()]),
                rights: vec![ProcessRight::VmRead],
                include_threads: true,
            }],
            deny_injection: true,
        };
        let d = s.evaluate(
            &open(
                r"C:\Apps\helper.exe",
                PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD | PROCESS_TERMINATE,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Strip);
        assert_eq!(d.matched, MatchedBy::DenyInjection);
        assert_eq!(d.granted_access, Some(PROCESS_VM_READ | PROCESS_TERMINATE));

        // 2. Allow [VmRead] followed by Deny [Terminate] / Strip [Terminate] still enforces later rules
        //    on unlisted rights while preserving allowed VmRead against Strip.
        let s_deny = ProcessAccessSection {
            rules: vec![
                ProcessAccessRule {
                    action: RuleAction::Allow,
                    target_process_match: TargetMatch::Any,
                    rights: vec![ProcessRight::VmRead],
                    include_threads: false,
                },
                ProcessAccessRule {
                    action: RuleAction::Deny,
                    target_process_match: TargetMatch::Any,
                    rights: vec![ProcessRight::Terminate],
                    include_threads: false,
                },
            ],
            deny_injection: true,
        };
        let d = s_deny.evaluate(
            &open(
                r"C:\Apps\helper.exe",
                PROCESS_VM_READ | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Deny);
        assert_eq!(d.matched, MatchedBy::Exception(1));
        assert_eq!(d.granted_access, Some(PROCESS_QUERY_LIMITED_INFORMATION));

        let s_strip = ProcessAccessSection {
            rules: vec![
                ProcessAccessRule {
                    action: RuleAction::Allow,
                    target_process_match: TargetMatch::Any,
                    rights: vec![ProcessRight::VmRead],
                    include_threads: false,
                },
                ProcessAccessRule {
                    action: RuleAction::Strip,
                    target_process_match: TargetMatch::Any,
                    rights: vec![ProcessRight::VmRead, ProcessRight::Terminate],
                    include_threads: false,
                },
            ],
            deny_injection: true,
        };
        let d = s_strip.evaluate(
            &open(
                r"C:\Apps\helper.exe",
                PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_TERMINATE,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Strip);
        assert_eq!(d.matched, MatchedBy::Exception(1));
        assert_eq!(d.granted_access, Some(PROCESS_VM_READ));

        // 3. Allow [VmWrite] exempts VmWrite from deny_injection but still strips CreateThread.
        let s_partial_inj = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Any,
                rights: vec![ProcessRight::VmWrite],
                include_threads: false,
            }],
            deny_injection: true,
        };
        let d = s_partial_inj.evaluate(
            &open(
                r"C:\Apps\helper.exe",
                PROCESS_VM_WRITE | PROCESS_CREATE_THREAD,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Strip);
        assert_eq!(d.matched, MatchedBy::DenyInjection);
        assert_eq!(d.granted_access, Some(PROCESS_VM_WRITE));

        // 4. Multiple Allow rules compose cleanly when together covering all requested bits.
        let s_multi_allow = ProcessAccessSection {
            rules: vec![
                ProcessAccessRule {
                    action: RuleAction::Allow,
                    target_process_match: TargetMatch::Any,
                    rights: vec![ProcessRight::VmRead],
                    include_threads: false,
                },
                ProcessAccessRule {
                    action: RuleAction::Allow,
                    target_process_match: TargetMatch::Any,
                    rights: vec![ProcessRight::VmWrite],
                    include_threads: false,
                },
            ],
            deny_injection: true,
        };
        let d = s_multi_allow.evaluate(
            &open(
                r"C:\Apps\helper.exe",
                PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Allow);
        assert_eq!(d.matched, MatchedBy::Exception(1));

        // 5. Explicit empty `rights: vec![]` Allow remains an intentional wildcard.
        let s_wild_allow = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Image(vec!["debugger.exe".to_owned()]),
                rights: Vec::new(),
                include_threads: true,
            }],
            deny_injection: true,
        };
        let d = s_wild_allow.evaluate(
            &open(
                r"C:\Apps\debugger.exe",
                PROCESS_VM_WRITE | PROCESS_CREATE_THREAD | PROCESS_TERMINATE,
            ),
            &env(),
        );
        assert_eq!(d.verdict, Verdict::Allow);
        assert_eq!(d.matched, MatchedBy::Exception(0));

        // 6. Non-empty `rights` mapping to `bits == 0` (QueryLimitedOk, or VmRead on thread)
        //    must NOT act as an ALL_ACCESS wildcard for Allow or Deny.
        let s_qlo_allow = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Any,
                rights: vec![ProcessRight::QueryLimitedOk],
                include_threads: false,
            }],
            deny_injection: true,
        };
        let d_qlo_only = s_qlo_allow.evaluate(
            &open(r"C:\Apps\helper.exe", PROCESS_QUERY_LIMITED_INFORMATION),
            &env(),
        );
        assert_eq!(d_qlo_only.verdict, Verdict::Allow);
        assert_eq!(d_qlo_only.matched, MatchedBy::Exception(0));

        let d_qlo_inj = s_qlo_allow.evaluate(
            &open(
                r"C:\Apps\helper.exe",
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_WRITE,
            ),
            &env(),
        );
        assert_eq!(d_qlo_inj.verdict, Verdict::Strip);
        assert_eq!(d_qlo_inj.matched, MatchedBy::DenyInjection);
        assert_eq!(
            d_qlo_inj.granted_access,
            Some(PROCESS_QUERY_LIMITED_INFORMATION)
        );

        let mut thread_req = open(r"C:\Apps\helper.exe", THREAD_SET_CONTEXT);
        thread_req.thread = true;
        let d_thread_allow = s.evaluate(&thread_req, &env());
        assert_eq!(d_thread_allow.verdict, Verdict::Strip);
        assert_eq!(d_thread_allow.matched, MatchedBy::DenyInjection);
        assert_eq!(d_thread_allow.granted_access, Some(0));

        let s_thread_deny = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Deny,
                target_process_match: TargetMatch::Any,
                rights: vec![ProcessRight::VmRead],
                include_threads: true,
            }],
            deny_injection: false,
        };
        let mut thread_term = open(r"C:\Apps\helper.exe", THREAD_TERMINATE);
        thread_term.thread = true;
        assert_eq!(
            s_thread_deny.evaluate(&thread_term, &env()).verdict,
            Verdict::Allow
        );

        let s_qlo_deny = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Deny,
                target_process_match: TargetMatch::Any,
                rights: vec![ProcessRight::QueryLimitedOk],
                include_threads: false,
            }],
            deny_injection: false,
        };
        assert_eq!(
            s_qlo_deny
                .evaluate(&open(r"C:\Apps\helper.exe", PROCESS_TERMINATE), &env())
                .verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn generic_maximum_allowed_create_process_and_write_security_cannot_bypass() {
        let s_default = ProcessAccessSection::default();

        // 1. GENERIC_ALL / GENERIC_WRITE expand and have injection bits + generic bit removed.
        for generic in [GENERIC_ALL, GENERIC_WRITE] {
            let d = s_default.evaluate(&open(r"C:\Windows\explorer.exe", generic), &env());
            assert_eq!(d.verdict, Verdict::Strip);
            assert_eq!(d.matched, MatchedBy::DenyInjection);
            let granted = d.granted_access.unwrap();
            assert_eq!(granted & generic, 0);
            assert_eq!(granted & rights_mask(&INJECTION_RIGHTS, false), 0);
            assert!(!d.requested.is_empty());
        }

        // GENERIC_EXECUTE expands to query-limited + synchronize + read-control (no injection).
        let d_exec = s_default.evaluate(&open(r"C:\Windows\explorer.exe", GENERIC_EXECUTE), &env());
        assert_eq!(d_exec.verdict, Verdict::Allow);

        // GENERIC_READ on LSASS hits Deny [VmRead] and strips VmRead + GENERIC_READ.
        let s_lsass = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Deny,
                target_process_match: TargetMatch::Group(TargetGroup::Lsass),
                rights: vec![ProcessRight::VmRead],
                include_threads: false,
            }],
            deny_injection: false,
        };
        let d_read = s_lsass.evaluate(
            &open(r"C:\Windows\System32\lsass.exe", GENERIC_READ),
            &env(),
        );
        assert_eq!(d_read.verdict, Verdict::Deny);
        assert_eq!(d_read.matched, MatchedBy::Exception(0));
        assert_eq!(d_read.granted_access, Some(READ_CONTROL));
        assert!(d_read.requested.contains(&"vm_read".to_owned()));

        // 2. MAXIMUM_ALLOWED triggers Deny [VmRead], Strip [VmRead], and deny_injection,
        //    always stripping MAXIMUM_ALLOWED and populating requested telemetry.
        let d_max_deny = s_lsass.evaluate(
            &open(
                r"C:\Windows\System32\lsass.exe",
                MAXIMUM_ALLOWED | PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(d_max_deny.verdict, Verdict::Deny);
        assert_eq!(
            d_max_deny.granted_access,
            Some(PROCESS_QUERY_LIMITED_INFORMATION)
        );
        assert!(d_max_deny.requested.contains(&"vm_read".to_owned()));
        assert!(d_max_deny.requested.contains(&"create_process".to_owned()));
        assert!(d_max_deny.requested.contains(&"write_security".to_owned()));

        let s_strip = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Strip,
                target_process_match: TargetMatch::Group(TargetGroup::Browsers),
                rights: vec![ProcessRight::VmRead],
                include_threads: false,
            }],
            deny_injection: false,
        };
        let d_max_strip = s_strip.evaluate(
            &open(
                r"C:\Apps\chrome.exe",
                MAXIMUM_ALLOWED | PROCESS_QUERY_INFORMATION,
            ),
            &env(),
        );
        assert_eq!(d_max_strip.verdict, Verdict::Strip);
        assert_eq!(d_max_strip.matched, MatchedBy::Exception(0));
        assert_eq!(d_max_strip.granted_access, Some(PROCESS_QUERY_INFORMATION));

        let d_max_inj =
            s_default.evaluate(&open(r"C:\Windows\explorer.exe", MAXIMUM_ALLOWED), &env());
        assert_eq!(d_max_inj.verdict, Verdict::Strip);
        assert_eq!(d_max_inj.matched, MatchedBy::DenyInjection);
        assert_eq!(d_max_inj.granted_access, Some(0));

        // Allow [VmRead] does NOT short-circuit MAXIMUM_ALLOWED against deny_injection or later Deny.
        let s_partial_max = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Any,
                rights: vec![ProcessRight::VmRead],
                include_threads: false,
            }],
            deny_injection: true,
        };
        let d_partial =
            s_partial_max.evaluate(&open(r"C:\Windows\explorer.exe", MAXIMUM_ALLOWED), &env());
        assert_eq!(d_partial.verdict, Verdict::Strip);
        assert_eq!(d_partial.matched, MatchedBy::DenyInjection);
        assert_eq!(d_partial.granted_access, Some(0));

        // Explicit wildcard Allow [] still permits MAXIMUM_ALLOWED.
        let s_wild = ProcessAccessSection {
            rules: vec![ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Any,
                rights: Vec::new(),
                include_threads: true,
            }],
            deny_injection: true,
        };
        assert_eq!(
            s_wild
                .evaluate(&open(r"C:\Windows\explorer.exe", MAXIMUM_ALLOWED), &env())
                .verdict,
            Verdict::Allow
        );

        // 3. PROCESS_CREATE_PROCESS and WRITE_DAC/WRITE_OWNER are stripped by deny_injection.
        for bit in [PROCESS_CREATE_PROCESS, WRITE_DAC, WRITE_OWNER] {
            let d = s_default.evaluate(
                &open(
                    r"C:\Windows\explorer.exe",
                    bit | PROCESS_QUERY_LIMITED_INFORMATION,
                ),
                &env(),
            );
            assert_eq!(d.verdict, Verdict::Strip, "bit 0x{bit:x}");
            assert_eq!(d.matched, MatchedBy::DenyInjection);
            assert_eq!(d.granted_access, Some(PROCESS_QUERY_LIMITED_INFORMATION));
        }

        // 4. Thread GENERIC_* expansion and WRITE_DAC/WRITE_OWNER / MAXIMUM_ALLOWED handling.
        assert_eq!(expand_generic(GENERIC_READ, true), THREAD_GENERIC_READ);
        assert_eq!(
            expand_generic(GENERIC_EXECUTE, true),
            THREAD_GENERIC_EXECUTE
        );
        for access in [
            GENERIC_ALL,
            GENERIC_WRITE,
            WRITE_DAC,
            WRITE_OWNER,
            MAXIMUM_ALLOWED,
        ] {
            let mut r = open(r"C:\Windows\explorer.exe", access);
            r.thread = true;
            let d = s_default.evaluate(&r, &env());
            assert_eq!(d.verdict, Verdict::Strip, "thread access 0x{access:x}");
            assert_eq!(d.matched, MatchedBy::DenyInjection);
            let granted = d.granted_access.unwrap();
            assert_eq!(
                granted & (THREAD_SET_CONTEXT | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED),
                0
            );
        }
    }
}
