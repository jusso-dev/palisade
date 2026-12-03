//! Storage seam for [`LearningWindow`]s and their generated
//! [`LearningReport`]s (#70).
//!
//! Every operation is tenant-scoped: a caller in tenant A can never read,
//! list, end, or retrieve the report of a window belonging to tenant B.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use palisade_proto::events::{TenantId, Timestamp, Uuid7};

use super::{LearningReport, LearningWindow, WindowStatus};

/// Failure returned by a [`LearningStore`] operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// A window with the same ID already exists.
    Conflict(String),
    /// The requested window does not exist in the caller's tenant.
    NotFound,
    /// The window is already closed.
    AlreadyEnded,
    /// The backing store failed.
    Backend(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(msg) => write!(f, "learning window conflict: {msg}"),
            Self::NotFound => f.write_str("learning window not found"),
            Self::AlreadyEnded => f.write_str("learning window is already ended"),
            Self::Backend(msg) => write!(f, "learning store error: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Storage interface for server-side [`LearningWindow`]s and end-of-window
/// [`LearningReport`]s (#70).
pub trait LearningStore: Send + Sync + fmt::Debug {
    /// Persists a newly created [`LearningWindow`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] if `window.id` already exists.
    fn create(&self, window: LearningWindow) -> Result<LearningWindow, StoreError>;

    /// Reads one [`LearningWindow`] belonging to `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if the window does not exist or belongs
    /// to another tenant.
    fn get(&self, tenant: TenantId, id: Uuid7) -> Result<LearningWindow, StoreError>;

    /// Lists all [`LearningWindow`]s belonging to `tenant`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] if the store fails.
    fn list(
        &self,
        tenant: TenantId,
        status: Option<WindowStatus>,
        group_id: Option<Uuid7>,
    ) -> Result<Vec<LearningWindow>, StoreError>;

    /// Marks the window `Ended` at `ended_at` by `ended_by` and stores its
    /// final [`LearningReport`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if not found in `tenant`, or
    /// [`StoreError::AlreadyEnded`] if already ended.
    fn end_window(
        &self,
        tenant: TenantId,
        id: Uuid7,
        ended_at: Timestamp,
        ended_by: String,
        report: LearningReport,
    ) -> Result<LearningWindow, StoreError>;

    /// Reads the stored end-of-window [`LearningReport`] for `id` in `tenant`,
    /// if the window has ended and a report was persisted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if the window does not exist in
    /// `tenant`.
    fn get_report(&self, tenant: TenantId, id: Uuid7)
    -> Result<Option<LearningReport>, StoreError>;
}

#[derive(Clone, Debug)]
struct StoredEntry {
    window: LearningWindow,
    report: Option<LearningReport>,
}

/// Thread-safe in-memory [`LearningStore`] for development and tests.
#[derive(Debug, Default)]
pub struct MemoryLearningStore {
    entries: Mutex<BTreeMap<Uuid7, StoredEntry>>,
}

impl MemoryLearningStore {
    /// Creates an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl LearningStore for MemoryLearningStore {
    fn create(&self, window: LearningWindow) -> Result<LearningWindow, StoreError> {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.contains_key(&window.id) {
            return Err(StoreError::Conflict(format!(
                "window `{}` already exists",
                window.id
            )));
        }
        guard.insert(
            window.id,
            StoredEntry {
                window: window.clone(),
                report: None,
            },
        );
        Ok(window)
    }

    fn get(&self, tenant: TenantId, id: Uuid7) -> Result<LearningWindow, StoreError> {
        let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get(&id)
            .filter(|e| e.window.tenant_id == tenant)
            .map(|e| e.window.clone())
            .ok_or(StoreError::NotFound)
    }

    fn list(
        &self,
        tenant: TenantId,
        status: Option<WindowStatus>,
        group_id: Option<Uuid7>,
    ) -> Result<Vec<LearningWindow>, StoreError> {
        let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<LearningWindow> = guard
            .values()
            .filter(|e| e.window.tenant_id == tenant)
            .filter(|e| status.is_none_or(|s| e.window.status == s))
            .filter(|e| group_id.is_none_or(|g| e.window.scope.group_id() == Some(g)))
            .map(|e| e.window.clone())
            .collect();
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(out)
    }

    fn end_window(
        &self,
        tenant: TenantId,
        id: Uuid7,
        ended_at: Timestamp,
        ended_by: String,
        mut report: LearningReport,
    ) -> Result<LearningWindow, StoreError> {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .get_mut(&id)
            .filter(|e| e.window.tenant_id == tenant)
            .ok_or(StoreError::NotFound)?;
        if entry.window.status == WindowStatus::Ended {
            return Err(StoreError::AlreadyEnded);
        }
        entry.window.status = WindowStatus::Ended;
        entry.window.ended_at = Some(ended_at);
        entry.window.ended_by = Some(ended_by);
        report.status = WindowStatus::Ended;
        entry.report = Some(report);
        Ok(entry.window.clone())
    }

    fn get_report(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> Result<Option<LearningReport>, StoreError> {
        let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .get(&id)
            .filter(|e| e.window.tenant_id == tenant)
            .ok_or(StoreError::NotFound)?;
        Ok(entry.report.clone())
    }
}
