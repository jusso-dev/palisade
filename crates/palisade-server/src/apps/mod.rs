//! Applications (#72): files grouped into the applications administrators
//! approve, version and report on, and application capture.
//!
//! - [`evidence`]: what the server knows about each file, read from the
//!   file repository's stored identities (#64), devices' sightings and the
//!   execution and module-load events.
//! - [`model`]: [`Application`], its members and their roles.
//! - [`grouping`]: the heuristics, a pure function from evidence to
//!   applications, re-run as evidence arrives ([`regroup`]).
//! - [`edit`]: merge, split, move, rename, confirm and remove (sticky
//!   manual assignments the heuristics never undo), per-version views and
//!   the missing-dependency check.
//! - [`capture`]: the capture file every capture workflow (packaging
//!   machine, running process, folder or share) produces, its import as an
//!   application, and the rescan after patching with CSV export.
//! - [`store`]: [`ApplicationStore`], in memory or in Postgres (migration
//!   `0003_application.sql`, tenant-scoped with row-level security).
//!
//! Nothing here allows anything: applications are what rules and
//! recommendations (#74) refer to, and a rule only exists once an
//! administrator accepts one (#75).
//!
//! Not here yet: the admin API routes and their authorisation, the
//! agent-side capture sessions and `pal capture`, signed offline capture
//! files, catalogue matching (#78) and incremental regrouping of only the
//! affected components. See #72 for the follow-ups.

pub mod capture;
pub mod edit;
pub mod evidence;
#[cfg(test)]
pub(crate) mod fixture;
pub(crate) mod folder;
pub mod grouping;
pub(crate) mod install;
pub mod model;
pub mod store;

pub use evidence::{Evidence, FileFacts, FileKind, Sighting};
pub use grouping::{Grouping, Suggestion, group};
pub use model::{Application, Member, Role, Source, Status};
pub use store::{ApplicationStore, MemoryApplications, PgApplications, StoreError};

use palisade_proto::events::{TenantId, Uuid7};

/// Regroups `tenant`'s files from `evidence` and saves the result:
/// applications whose files changed are rewritten, and ones left with no
/// files are removed. Manual edits (pinned members, exclusions, names)
/// are kept. Returns the grouping, for its suggestions and ungrouped and
/// held files.
///
/// # Errors
///
/// [`StoreError`]; nothing is saved then.
pub async fn regroup<S: ApplicationStore>(
    store: &S,
    tenant: TenantId,
    evidence: &Evidence,
    new_id: &mut (dyn FnMut() -> Uuid7 + Send),
) -> Result<Grouping, StoreError> {
    let existing = store.list(tenant).await?;
    let grouping = group(evidence, &existing, new_id);
    let changed: Vec<Application> = grouping
        .applications
        .iter()
        .filter(|a| existing.iter().all(|e| e != *a))
        .cloned()
        .collect();
    store.save(tenant, &changed, &grouping.removed).await?;
    Ok(grouping)
}
