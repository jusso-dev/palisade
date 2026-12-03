//! Catalog lookup settings (#51): enablement, source scope, and excluded paths.

#![forbid(unsafe_code)]

use super::store::CatalogSource;
use crate::fsctx::NormalizedPath;

/// Which catalog sources a lookup queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CatalogScope {
    /// The OS catalog store only.
    System,
    /// The OS catalog store and the driver store.
    SystemAndDriverStore,
    /// System, driver store, and policy-delivered catalogs (default).
    #[default]
    All,
}

impl CatalogScope {
    /// The sources this scope covers.
    #[must_use]
    pub const fn sources(self) -> &'static [CatalogSource] {
        match self {
            Self::System => &[CatalogSource::System],
            Self::SystemAndDriverStore => &[CatalogSource::System, CatalogSource::DriverStore],
            Self::All => &[
                CatalogSource::System,
                CatalogSource::DriverStore,
                CatalogSource::Policy,
            ],
        }
    }
}

/// Policy-controlled catalog lookup settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSettings {
    /// Whether catalog lookups run at all (default `true`).
    pub catalog_lookup_enabled: bool,
    /// Which catalog sources a lookup uses (default [`CatalogScope::All`]).
    pub catalog_scope: CatalogScope,
    /// Normalised path prefixes skipped and reported as [`LookupSkipped::PathExcluded`].
    pub skip_catalog_for_paths: Vec<NormalizedPath>,
}

impl Default for CatalogSettings {
    fn default() -> Self {
        Self {
            catalog_lookup_enabled: true,
            catalog_scope: CatalogScope::All,
            skip_catalog_for_paths: Vec::new(),
        }
    }
}

/// Why a catalog lookup did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookupSkipped {
    /// [`CatalogSettings::catalog_lookup_enabled`] is false.
    Disabled,
    /// The file is under the [`CatalogSettings::skip_catalog_for_paths`] entry at this index.
    PathExcluded(usize),
}

/// Outcome of a lookup governed by [`CatalogSettings`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogLookup<T> {
    /// The lookup ran.
    Done(T),
    /// The lookup did not run; the file is judged without catalogs.
    Skipped(LookupSkipped),
    /// The index is still building and found no match; policy must treat this as unknown.
    Indeterminate,
}

impl<T> CatalogLookup<T> {
    /// Returns the inner result if the lookup ran.
    pub fn done(self) -> Option<T> {
        match self {
            Self::Done(t) => Some(t),
            _ => None,
        }
    }
}

impl CatalogSettings {
    /// Returns why a lookup at `path` would be skipped, if at all.
    #[must_use]
    pub fn skip_reason(&self, path: Option<&NormalizedPath>) -> Option<LookupSkipped> {
        if !self.catalog_lookup_enabled {
            return Some(LookupSkipped::Disabled);
        }
        let path = path?;
        self.skip_catalog_for_paths
            .iter()
            .position(|p| path.starts_with(p))
            .map(LookupSkipped::PathExcluded)
    }

    pub(crate) fn gate<T>(
        &self,
        path: Option<&NormalizedPath>,
        lookup: impl FnOnce() -> T,
    ) -> CatalogLookup<T> {
        match self.skip_reason(path) {
            Some(why) => CatalogLookup::Skipped(why),
            None => CatalogLookup::Done(lookup()),
        }
    }
}
