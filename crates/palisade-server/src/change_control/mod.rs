//! Change control on the server (#183): content versions, diffs and
//! change reconciliation.
//!
//! - [`versions`]: the `content_versions` table model, version pruning to
//!   a base, permissioned and audited base selection and deletion, and a
//!   hash-deduplicated, compressed [`versions::BlobStore`].
//! - [`diff`]: line-level unified diffs (with the previous version, the
//!   base, any two versions, or the same path on another host) and syntax
//!   hints for INI, XML, JSON and YAML.
//! - [`reconcile`](mod@reconcile): whether a FIM change is authorised by a maintenance
//!   window or change ticket, or unreconciled and so shown in the drift
//!   report (#212).

#![forbid(unsafe_code)]

pub mod diff;
pub mod reconcile;
pub mod versions;

#[cfg(test)]
mod tests;

pub use diff::{SyntaxHint, UnifiedDiff, unified};
pub use reconcile::{ChangeTicket, ObservedChange, Reconciliation, reconcile};
pub use versions::{
    BlobStore, ContentVersion, MemoryBlobs, NewVersion, VersionError, VersionStore,
};
