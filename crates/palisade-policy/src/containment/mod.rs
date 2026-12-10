//! Application containment profiles (#173): what an *allowed* process,
//! and the processes it starts, may do once running.
//!
//! Allowlisting decides whether code may start. A containment profile
//! limits what it does next: which files and registry keys it may touch,
//! which processes it may open or start, which windows it may drive, which
//! network destinations and devices it may use.
//!
//! # The model
//!
//! A [`ContainmentProfile`] has a [`ContainmentMode`] (`off`, `audit`,
//! `enforce`) and up to one [`Section`] per [`SectionKind`]. A section's
//! effective mode is the stricter of its own and the profile's, unless it
//! sets `section_mode_override`. A section has a default [`Stance`]
//! (`allow_all_except` or `deny_all_except`) and an **ordered** list of
//! [`Exception`]s: the first that matches the resource and covers the
//! operation decides. The `clipboard` section is reserved: accepted, with a
//! `section_future` warning, and never enforced.
//!
//! A profile is either **attached** (named by an `allow_contained` rule's
//! `profile_id`, or the unknown policy's `restrict_profile`) or
//! **standalone**, with its own [`Target`] and optional scope conditions
//! (users and groups, devices, network location, session type, time).
//! [`Inherit`] says how far down the process tree it reaches
//! (`descendants` by default); an allowing `child_process` exception with
//! `break_inheritance` lets one child start without it, and that is
//! audited. A [`ProfileSchedule`] limits when it applies, in the
//! endpoint's time zone or a fixed one, and `expires_at` turns it off.
//!
//! # Evaluation
//!
//! [`ProfileSet::compile`] validates and compiles profiles into one index
//! per section: a component trie for file, registry and image paths, a
//! binary trie per address family and a reversed-label trie for network
//! destinations, so evaluating an operation is linear in the length of
//! the resource rather than in the number of exceptions.
//! [`ProfileSet::decide`] asks every profile containing the process, and
//! combines their verdicts by the tenant's [`CombinePrecedence`]:
//! `deny_wins` (the default: an enforced deny, then an audited one, wins)
//! or `most_specific_wins` (the matching exception with the most literal
//! characters or prefix bits wins; a tie goes to the deny). The
//! [`ContainmentDecision`] keeps every verdict, so the trace shows which
//! profile and section decided. [`ProfileSet::upsert`] replaces one
//! profile when an exception edit arrives as a delta, refusing a version
//! that is not newer.
//!
//! A schedule read without a known time zone, or a malformed one, reads
//! as active, and an unknown fact in a standalone profile's conditions
//! reads as a match: containment fails closed.
//!
//! # What needs the driver
//!
//! | Section | With the driver (E08) | Without it |
//! |---|---|---|
//! | `file`, `registry` | enforce | audit only, from the kernel file and registry trace providers |
//! | `process_access`, `child_process` | enforce | audit only |
//! | `app_interaction`, `device` | enforce | audit only |
//! | `network_app` | enforce (#176) | enforce, through the OS filtering platform (#176) |
//! | `clipboard` | reserved | reserved |
//!
//! The agent keeps each process's profiles in its lineage table
//! (`palisade_agent::lineage`), which follows the process tree, parent
//! spoofing and brokered launches.

pub mod autopop;
pub mod compile;
pub mod events;
pub mod model;
pub mod pattern;
pub mod templates;
pub mod validate;

pub use compile::{
    Applied, CompiledProfile, ContainmentDecision, Outcome, ProfileSet, ProfileSetError, Request,
    Resource, SectionVerdict, TargetFacts, When,
};
pub use model::{
    Attachment, CombinePrecedence, ContainmentMode, ContainmentProfile, ContainmentSettings,
    Effect, Exception, FileOrigin, Inherit, NetworkClass, NetworkDestination, NetworkPattern,
    Operation, PortRange, ProfileSchedule, ResourceKind, ResourcePattern, ScheduleZone, Section,
    SectionKind, Stance, Target, UnknownLineageStance,
};
pub use pattern::{PathVar, PathVars, classify};
pub use validate::{ProfileIssue, Severity, has_errors, validate};

#[cfg(test)]
mod tests;
