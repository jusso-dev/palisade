//! Child-process and application-interaction control (#175).
//!
//! Two containment sections (#14, #173):
//!
//! - `child_process`: which processes a contained application may
//!   launch. A list mode (`allow_all_except` or `deny_all_except`) and
//!   priority-ordered entries, each `allow`, `audit`, `deny` or the opt-in
//!   `deny_and_kill_parent`, matching the child image, its command line,
//!   the user, and the parent at `immediate` or `any_descendant` depth.
//! - `app_interaction`: which applications it may start, open with
//!   `PROCESS_TERMINATE`, `PROCESS_VM_*` or `PROCESS_CREATE_THREAD`, or
//!   send input to (`SendInput`, cross-process `PostMessage`), with the
//!   same entries.
//!
//! On top of the policy's entries sits a versioned library of attack-chain
//! rules ([`library`]), each individually off, audited or enforced.
//!
//! Command lines are normalised ([`normalize`]) on top of
//! [`crate::context::cmdline`], the parser the command-line criteria
//! (#329, #99) use, so the two never disagree on how a line splits.
//!
//! The agent (`palisade-agent::enforce::child_process`) computes verdicts
//! from these decisions and builds their events. It is not yet connected to
//! the driver's process-creation callback or the kernel process ETW
//! provider, so nothing is blocked or reported live until that follow-up
//! work lands.
//!
//! ```
//! use palisade_policy::child_process::{
//!     ChildProcessPolicy, ChildProcessSection, ImageFacts, LaunchRequest,
//! };
//!
//! let policy = ChildProcessPolicy::compile(&ChildProcessSection::default()).unwrap();
//! let d = policy.evaluate(&LaunchRequest {
//!     parent: ImageFacts::from_path(r"C:\Program Files\Office\WINWORD.EXE"),
//!     child: ImageFacts::from_path(r"C:\Windows\System32\cmd.exe"),
//!     command_line: Some("cmd.exe /c whoami".to_owned()),
//!     ..LaunchRequest::default()
//! });
//! assert!(d.blocks());
//! ```

#![forbid(unsafe_code)]

pub mod evaluate;
pub mod library;
pub mod lint;
pub mod matcher;
pub mod model;
pub mod normalize;

pub use evaluate::{
    AppInteractionPolicy, BrokerKind, BrokeredRequester, ChildProcessPolicy, Decision, Effect,
    InteractionRequest, LaunchRequest, OpenProcessDecision, OpenProcessRequest, RuleSource,
    UNREAD_SHELL_SEGMENT,
};
pub use library::{LIBRARY_VERSION, LibraryRule, library_rule, library_rules};
pub use lint::{LintCode, LintWarning, lint_app_interaction, lint_child_process};
pub use matcher::{CompileError, ImageFacts};
pub use model::{
    AppInteractionSection, ChildProcessSection, CmdlineMatch, ControlEntry, Depth, EntryAction,
    ImageMatch, InteractionOp, LibrarySelection, ListMode, RuleState, UserMatch,
};
pub use normalize::LaunchCommandLine;

#[cfg(test)]
mod tests;
