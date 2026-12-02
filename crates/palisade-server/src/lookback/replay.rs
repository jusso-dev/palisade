//! Recorded decision events as simulator inputs (#71).
//!
//! [`snapshot`] turns one canonical decision event (`exec.decision`,
//! `library.decision` and the other file decisions) into the
//! [`palisade_policy::trace::simulate::FactsSnapshot`] that
//! `palisade_policy::trace::simulate` replays. The implementation lives in
//! [`palisade_proto::events::replay`] so both the server lookback engine and
//! `pal policy test` use the exact same enriched extraction logic.
//!
//! # Fail closed
//!
//! - **Signers.** An event's signer list says nothing about a file with no
//!   signature (an empty list is left out of the event), and each signer's
//!   `chain_valid` / `verification_error` may be missing. Verified signers
//!   (`chain_valid: true` with no verification error) become `valid` or
//!   `catalog_signed`; explicit verification failures become `expired`,
//!   `revoked`, `digest_mismatch` or `untrusted_root`. Signers with neither
//!   result leave the list unknown, so a publisher allow never applies on a
//!   guess.
//! - **User and device groups.** Group lists are passed through only when
//!   every entry is a SID or directory object ID. Display-name lists remain
//!   unknown so `not_member_of` never falsely matches, and rules relying on
//!   missing group SIDs are flagged as `unsimulatable`.
//! - **Path variables.** When `file.path_normalised` contains `%VAR%` and
//!   `file.path` provides the concrete path, or when `event.labels` carries
//!   `var.<NAME>` / `path_var.<NAME>` bindings, those variables are passed
//!   into the simulator. Unbound `%VAR%` rules stay unknown (fail closed) and
//!   are flagged as `unsimulatable`.
//! - **Process and session context.** When recorded, `process.cmdline`,
//!   `process.integrity_level`, `user.session` (`TerminalSession`), and
//!   `user.session_id` are forwarded faithfully.
//! - **A volume** of type `virtual` has no policy volume kind, so the path
//!   is never trusted as an identity there.
//!
//! The device's recorded mode becomes the snapshot's device mode, so an
//! event recorded in `enforce` that the policy blocks is a block, not a
//! would-block. An event with no mode follows the policy's mode.

pub use palisade_proto::events::replay::{event_secs, is_replayable, snapshot};
