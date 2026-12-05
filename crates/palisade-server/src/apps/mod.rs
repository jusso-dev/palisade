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
//! - [`folder`]: folder/share boundary checks and local folder capture with
//!   optional recursive archive `deep_crawl` (ZIP, MSI, CAB, ISO, WIM).
//! - [`session`]: `capture_station` designation and live install-capture
//!   session orchestration reusing #70 learning windows.
//! - [`routes`]: `/dev/v1/apps/...` and scope-checked `/api/v1/apps/...` HTTP
//!   routes for application CRUD, merge/split/move/rename, missing-dependency
//!   inspection, capture import/rescan, and capture sessions.
//! - [`store`]: [`ApplicationStore`], in memory or in Postgres (migration
//!   `0003_application.sql`, tenant-scoped with row-level security).
//!
//! Nothing here allows anything: applications are what rules and
//! recommendations (#74) refer to, and a rule only exists once an
//! administrator accepts one (#75).
//!
//! Follow-ups beyond Milestone 1: signed offline capture envelopes and
//! persistent Postgres backing for capture baselines and live sessions.

pub mod capture;
pub mod edit;
pub mod evidence;
#[cfg(test)]
pub(crate) mod fixture;
pub mod folder;
pub mod grouping;
pub(crate) mod install;
pub mod model;
pub mod production;
pub mod routes;
pub mod session;
pub mod store;

pub use evidence::{Evidence, FileFacts, FileKind, Sighting};
pub use grouping::{
    Grouping, IncrementalGrouping, Suggestion, apply_catalogue_categories, group,
    group_incremental, group_with_catalogue,
};
pub use model::{Application, Member, Role, Source, Status, UNCATEGORISED};
pub use store::{ApplicationStore, MemoryApplications, PgApplications, StoreError};

use std::collections::BTreeSet;

use palisade_proto::events::{Sha256Hex, TenantId, Uuid7};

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
    regroup_with_catalogue(store, tenant, evidence, &[], new_id).await
}

/// Regroups `tenant`'s files using both heuristics and curated `catalogue`
/// definitions (shared runtimes and categories), saving changed applications.
///
/// # Errors
///
/// [`StoreError`]; nothing is saved then.
pub async fn regroup_with_catalogue<S: ApplicationStore>(
    store: &S,
    tenant: TenantId,
    evidence: &Evidence,
    catalogue: &[crate::catalogue::Entry],
    new_id: &mut (dyn FnMut() -> Uuid7 + Send),
) -> Result<Grouping, StoreError> {
    let existing = store.list(tenant).await?;
    let grouping = group_with_catalogue(evidence, &existing, catalogue, new_id);
    let changed: Vec<Application> = grouping
        .applications
        .iter()
        .filter(|a| existing.iter().all(|e| e != *a))
        .cloned()
        .collect();
    store.save(tenant, &changed, &grouping.removed).await?;
    Ok(grouping)
}

/// Incrementally regroups only the components of `tenant` affected by
/// `changed_files` and saves only modified or removed applications.
///
/// # Errors
///
/// [`StoreError`]; nothing is saved then.
pub async fn regroup_incremental<S: ApplicationStore>(
    store: &S,
    tenant: TenantId,
    evidence: &Evidence,
    changed_files: &BTreeSet<Sha256Hex>,
    catalogue: &[crate::catalogue::Entry],
    new_id: &mut (dyn FnMut() -> Uuid7 + Send),
) -> Result<IncrementalGrouping, StoreError> {
    let existing = store.list(tenant).await?;
    let result = group_incremental(evidence, &existing, changed_files, catalogue, new_id);
    let changed: Vec<Application> = result
        .grouping
        .applications
        .iter()
        .filter(|a| existing.iter().all(|e| e != *a))
        .cloned()
        .collect();
    store
        .save(tenant, &changed, &result.grouping.removed)
        .await?;
    Ok(result)
}
