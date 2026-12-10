//! Object (handle) callback decisions: access-right stripping for protected
//! processes and the generic memory access rules (#111, E14, E18).
//!
//! [`evaluate`] is the whole decision for one `OB_OPERATION_HANDLE_CREATE`
//! or `OB_OPERATION_HANDLE_DUPLICATE` pre-operation on a process or thread
//! object:
//!
//! 1. Kernel handles are never touched.
//! 2. A process is never protected from itself: a handle whose caller is
//!    the target process keeps every right it asked for.
//! 3. While a break-glass maintenance window is open (E09), nothing is
//!    stripped; protected-target opens are still reported.
//! 4. The built-in rule: a caller without [`PROCESS_TAG_TRUSTED`] opening a
//!    target tagged [`PROCESS_TAG_PROTECTED`] or
//!    [`PROCESS_TAG_POLICY_PROTECTED`] loses the rights in
//!    [`access::PROTECTED_PROCESS_STRIP_MASK`] (process objects) or
//!    [`access::PROTECTED_THREAD_STRIP_MASK`] (thread objects).
//! 5. The generic rules, in order: each matching `strip` rule removes its
//!    rights, each matching `report` rule records them.

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{
    ABI_VERSION, HANDLE_FLAG_BREAK_GLASS, HANDLE_FLAG_DUPLICATE, HANDLE_FLAG_REPORT_ONLY,
    HANDLE_FLAG_THREAD_OBJECT, HandleAccessMsg, MemoryAccessAction, MemoryAccessRule,
    PROCESS_TAG_POLICY_PROTECTED, PROCESS_TAG_PROTECTED, PROCESS_TAG_TRUSTED, RULE_OBJECT_PROCESS,
    RULE_OBJECT_THREAD, access,
};

/// `rule_index` of the built-in self-protection rule in a [`HandleAccessMsg`].
pub const BUILTIN_RULE_INDEX: u32 = u32::MAX;

/// One side of a handle operation, as the context table knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Party {
    /// Process ID.
    pub pid: u32,
    /// Process start key (`0` when the process has no context entry).
    pub start_key: u64,
    /// `PROCESS_TAG_*` bits (`0` when unknown).
    pub tags: u32,
    /// Primary image file ID, when known.
    pub image_file_id: Option<[u8; 16]>,
}

impl Party {
    /// A process the context table does not know.
    #[must_use]
    pub const fn unknown(pid: u32) -> Self {
        Self {
            pid,
            start_key: 0,
            tags: 0,
            image_file_id: None,
        }
    }
}

/// A handle pre-operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleRequest {
    /// The process opening or duplicating the handle.
    pub caller: Party,
    /// The process the object is (or, for a thread, belongs to).
    pub target: Party,
    /// Whether the object is a thread.
    pub thread_object: bool,
    /// Whether the operation is a duplication.
    pub duplicate: bool,
    /// Whether the handle is a kernel handle (`KernelHandle` flag).
    pub kernel_handle: bool,
    /// Requested access mask.
    pub desired_access: u32,
}

/// What [`evaluate`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleDecision {
    /// The access mask to grant.
    pub granted_access: u32,
    /// Rights removed.
    pub stripped_access: u32,
    /// Rights that matched only `report` rules.
    pub reported_access: u32,
    /// The first rule that stripped or reported, [`BUILTIN_RULE_INDEX`] for the built-in rule.
    pub rule_index: Option<u32>,
    /// Whether a break-glass window suspended stripping.
    pub break_glass: bool,
}

impl HandleDecision {
    const fn unchanged(desired: u32) -> Self {
        Self {
            granted_access: desired,
            stripped_access: 0,
            reported_access: 0,
            rule_index: None,
            break_glass: false,
        }
    }

    /// Whether the operation should be recorded.
    #[must_use]
    pub const fn is_notable(&self) -> bool {
        self.rule_index.is_some()
    }
}

fn is_protected(tags: u32) -> bool {
    tags & (PROCESS_TAG_PROTECTED | PROCESS_TAG_POLICY_PROTECTED) != 0
}

/// Decides one handle pre-operation. See the module docs for the order.
#[must_use]
pub fn evaluate(
    req: &HandleRequest,
    rules: &[MemoryAccessRule],
    break_glass_active: bool,
) -> HandleDecision {
    let desired = req.desired_access;
    if req.kernel_handle || req.caller.pid == req.target.pid {
        return HandleDecision::unchanged(desired);
    }
    let mut strip = 0;
    let mut report = 0;
    let mut first_rule = None;

    if is_protected(req.target.tags) && req.caller.tags & PROCESS_TAG_TRUSTED == 0 {
        let mask = if req.thread_object {
            access::PROTECTED_THREAD_STRIP_MASK
        } else {
            access::PROTECTED_PROCESS_STRIP_MASK
        };
        if desired & mask != 0 {
            strip |= desired & mask;
            first_rule = Some(BUILTIN_RULE_INDEX);
        }
    }

    let object_bit = if req.thread_object {
        RULE_OBJECT_THREAD
    } else {
        RULE_OBJECT_PROCESS
    };
    for (index, rule) in rules.iter().enumerate() {
        let hit = desired & rule.rights_mask;
        if rule.objects & object_bit == 0
            || hit == 0
            || !rule
                .source
                .matches(req.caller.tags, req.caller.image_file_id.as_ref())
            || !rule
                .target
                .matches(req.target.tags, req.target.image_file_id.as_ref())
        {
            continue;
        }
        match MemoryAccessAction::from_raw(rule.action) {
            Some(MemoryAccessAction::Strip) => strip |= hit,
            Some(MemoryAccessAction::Report) => report |= hit,
            None => continue,
        }
        if first_rule.is_none() {
            first_rule = u32::try_from(index).ok();
        }
    }

    if break_glass_active && first_rule.is_some() {
        return HandleDecision {
            granted_access: desired,
            stripped_access: 0,
            reported_access: strip | report,
            rule_index: first_rule,
            break_glass: true,
        };
    }
    HandleDecision {
        granted_access: desired & !strip,
        stripped_access: strip,
        reported_access: report & !strip,
        rule_index: first_rule,
        break_glass: false,
    }
}

/// Builds the `handle_access_stripped` record for a notable decision.
#[must_use]
pub fn record(req: &HandleRequest, decision: &HandleDecision, suppressed: u32) -> HandleAccessMsg {
    let mut flags = 0;
    if req.duplicate {
        flags |= HANDLE_FLAG_DUPLICATE;
    }
    if req.thread_object {
        flags |= HANDLE_FLAG_THREAD_OBJECT;
    }
    if decision.break_glass {
        flags |= HANDLE_FLAG_BREAK_GLASS;
    }
    if decision.stripped_access == 0 {
        flags |= HANDLE_FLAG_REPORT_ONLY;
    }
    HandleAccessMsg {
        abi_version: ABI_VERSION,
        flags,
        sequence: 0,
        caller_pid: req.caller.pid,
        target_pid: req.target.pid,
        desired_access: req.desired_access,
        granted_access: decision.granted_access,
        stripped_access: if decision.stripped_access == 0 {
            decision.reported_access
        } else {
            decision.stripped_access
        },
        suppressed,
        caller_start_key: req.caller.start_key,
        target_start_key: req.target.start_key,
        rule_index: decision.rule_index.unwrap_or(BUILTIN_RULE_INDEX),
        reserved: 0,
    }
}

/// Fixed-window rate limiter for `handle_access_stripped` records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimiter {
    window_ms: u64,
    per_window: u32,
    window_start_ms: u64,
    emitted: u32,
    suppressed: u32,
}

impl RateLimiter {
    /// A limiter admitting `per_window` records per `window_ms`.
    #[must_use]
    pub const fn new(window_ms: u32, per_window: u32) -> Self {
        Self {
            window_ms: if window_ms == 0 { 1 } else { window_ms as u64 },
            per_window,
            window_start_ms: 0,
            emitted: 0,
            suppressed: 0,
        }
    }

    /// Admits one record at `now_ms`. Returns the number of records
    /// suppressed since the last admitted one, or `None` when this one is
    /// suppressed too.
    pub fn admit(&mut self, now_ms: u64) -> Option<u32> {
        if now_ms.saturating_sub(self.window_start_ms) >= self.window_ms
            || now_ms < self.window_start_ms
        {
            self.window_start_ms = now_ms;
            self.emitted = 0;
        }
        if self.emitted < self.per_window {
            self.emitted += 1;
            Some(core::mem::take(&mut self.suppressed))
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::driver_abi::ProcessSelector;

    const AGENT: Party = Party {
        pid: 900,
        start_key: 90,
        tags: PROCESS_TAG_PROTECTED | PROCESS_TAG_TRUSTED,
        image_file_id: Some([9; 16]),
    };
    const ADMIN_SHELL: Party = Party {
        pid: 1200,
        start_key: 120,
        tags: 0,
        image_file_id: Some([1; 16]),
    };
    const ALL_ACCESS: u32 = 0x001F_FFFF;

    fn open(caller: Party, target: Party, desired: u32) -> HandleRequest {
        HandleRequest {
            caller,
            target,
            thread_object: false,
            duplicate: false,
            kernel_handle: false,
            desired_access: desired,
        }
    }

    #[test]
    fn untrusted_caller_loses_terminate_and_write_rights() {
        let d = evaluate(&open(ADMIN_SHELL, AGENT, ALL_ACCESS), &[], false);
        assert_eq!(d.stripped_access, access::PROTECTED_PROCESS_STRIP_MASK);
        assert_eq!(d.granted_access & access::PROCESS_TERMINATE, 0);
        assert_ne!(
            d.granted_access & access::PROCESS_QUERY_LIMITED_INFORMATION,
            0
        );
        assert_eq!(d.rule_index, Some(BUILTIN_RULE_INDEX));
        // A query-only open is not notable.
        let q = evaluate(
            &open(
                ADMIN_SHELL,
                AGENT,
                access::PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            &[],
            false,
        );
        assert!(!q.is_notable());
    }

    #[test]
    fn thread_objects_use_the_thread_mask() {
        let mut req = open(ADMIN_SHELL, AGENT, ALL_ACCESS);
        req.thread_object = true;
        req.duplicate = true;
        let d = evaluate(&req, &[], false);
        assert_eq!(d.stripped_access, access::PROTECTED_THREAD_STRIP_MASK);
        let rec = record(&req, &d, 3);
        assert_ne!(rec.flags & HANDLE_FLAG_THREAD_OBJECT, 0);
        assert_ne!(rec.flags & HANDLE_FLAG_DUPLICATE, 0);
        assert_eq!(rec.suppressed, 3);
    }

    #[test]
    fn self_trusted_and_kernel_handles_are_untouched() {
        // Never protected from itself.
        let d = evaluate(&open(AGENT, AGENT, ALL_ACCESS), &[], false);
        assert_eq!(d.granted_access, ALL_ACCESS);
        // A trusted caller (the tray talking to the agent) keeps its rights.
        let tray = Party {
            pid: 950,
            tags: PROCESS_TAG_TRUSTED | PROCESS_TAG_PROTECTED,
            ..AGENT
        };
        assert_eq!(
            evaluate(&open(tray, AGENT, ALL_ACCESS), &[], false).granted_access,
            ALL_ACCESS
        );
        let mut kernel = open(ADMIN_SHELL, AGENT, ALL_ACCESS);
        kernel.kernel_handle = true;
        assert_eq!(evaluate(&kernel, &[], false).granted_access, ALL_ACCESS);
    }

    #[test]
    fn break_glass_suspends_stripping_but_still_reports() {
        let d = evaluate(&open(ADMIN_SHELL, AGENT, ALL_ACCESS), &[], true);
        assert_eq!(d.granted_access, ALL_ACCESS);
        assert!(d.break_glass);
        assert_eq!(d.reported_access, access::PROTECTED_PROCESS_STRIP_MASK);
        let rec = record(&open(ADMIN_SHELL, AGENT, ALL_ACCESS), &d, 0);
        assert_ne!(rec.flags & HANDLE_FLAG_BREAK_GLASS, 0);
        assert_ne!(rec.flags & HANDLE_FLAG_REPORT_ONLY, 0);
    }

    #[test]
    fn generic_rules_strip_and_report_in_order() {
        let browser = Party {
            pid: 3000,
            start_key: 300,
            tags: PROCESS_TAG_POLICY_PROTECTED,
            image_file_id: Some([3; 16]),
        };
        let rules = [
            MemoryAccessRule {
                source: ProcessSelector::not_tags(PROCESS_TAG_TRUSTED),
                target: ProcessSelector::image([3; 16]),
                objects: RULE_OBJECT_PROCESS,
                rights_mask: access::PROCESS_VM_READ,
                action: MemoryAccessAction::Report as u32,
                reserved: 0,
            },
            MemoryAccessRule {
                source: ProcessSelector::ANY,
                target: ProcessSelector::image([3; 16]),
                objects: RULE_OBJECT_THREAD,
                rights_mask: access::THREAD_SET_CONTEXT,
                action: MemoryAccessAction::Strip as u32,
                reserved: 0,
            },
        ];
        let d = evaluate(
            &open(
                ADMIN_SHELL,
                browser,
                access::PROCESS_VM_READ | access::PROCESS_VM_WRITE,
            ),
            &rules,
            false,
        );
        // Built-in (policy-protected) strips VM_WRITE, rule 0 reports VM_READ.
        assert_eq!(d.stripped_access, access::PROCESS_VM_WRITE);
        assert_eq!(d.reported_access, access::PROCESS_VM_READ);
        assert_eq!(d.rule_index, Some(BUILTIN_RULE_INDEX));

        // A report-only match on an unprotected target.
        let plain = Party { tags: 0, ..browser };
        let d = evaluate(
            &open(ADMIN_SHELL, plain, access::PROCESS_VM_READ),
            &rules,
            false,
        );
        assert_eq!(d.granted_access, access::PROCESS_VM_READ);
        assert_eq!(d.rule_index, Some(0));
        let rec = record(&open(ADMIN_SHELL, plain, access::PROCESS_VM_READ), &d, 0);
        assert_ne!(rec.flags & HANDLE_FLAG_REPORT_ONLY, 0);
        assert_eq!(rec.stripped_access, access::PROCESS_VM_READ);

        // The thread rule only applies to thread objects, and never to the process itself.
        let mut t = open(ADMIN_SHELL, plain, access::THREAD_SET_CONTEXT);
        t.thread_object = true;
        assert_eq!(
            evaluate(&t, &rules, false).stripped_access,
            access::THREAD_SET_CONTEXT
        );
        t.caller = plain;
        assert_eq!(evaluate(&t, &rules, false).stripped_access, 0);
    }

    #[test]
    fn rate_limiter_counts_suppressed_records() {
        let mut rl = RateLimiter::new(1_000, 2);
        assert_eq!(rl.admit(10), Some(0));
        assert_eq!(rl.admit(20), Some(0));
        assert_eq!(rl.admit(30), None);
        assert_eq!(rl.admit(40), None);
        assert_eq!(rl.admit(1_500), Some(2));
        // A clock that goes backwards starts a new window.
        assert_eq!(rl.admit(5), Some(0));
        let mut zero = RateLimiter::new(0, 0);
        assert_eq!(zero.admit(1), None);
    }
}
