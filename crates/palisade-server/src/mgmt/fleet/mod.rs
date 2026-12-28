//! Connects the console to enrolled devices (docs/architecture/console-fleet.md).
//!
//! - `mirror`: console groups are the groups that devices enrol into.
//! - `computers`: the console's computers are the enrolled devices.
//! - `publish`: a change to groups, policies or deployments publishes the
//!   signed bundles it implies, in its own transaction.
//! - [`events`]: the console searches the events that agents uploaded.
//! - `files`: the console lists the files that agents found.
//! - [`routes`]: enrolment codes and actions on devices.
//! - `controller`: moves deployments along as devices report.
//! - `retention`: deletes events, approvals, and stale inventory past their retention.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use palisade_proto::events::{TenantId, Uuid7};
use sqlx::types::Uuid;

use super::MgmtState;
use crate::db::{DbError, TenantScope, TenantTx};
use crate::enrol::EnrolService;

pub(super) mod computers;
mod controller;
pub mod events;
pub(crate) mod files;
pub(super) mod mirror;
pub(crate) mod publish;
pub(crate) mod retention;
pub mod routes;

/// How old the console's copy of the devices may be.
const FRESH_FOR: Duration = Duration::from_secs(2);

/// The enrolment service as the console uses it.
#[derive(Debug)]
pub struct FleetLink {
    pub(super) service: Arc<EnrolService>,
    /// The address that agents enrol at.
    server_url: String,
    refreshed: tokio::sync::Mutex<Option<Instant>>,
    window: tokio::sync::Mutex<events::Window>,
    /// Groups whose policy could not be published, with what was tried.
    failed: Mutex<BTreeMap<String, [u8; 32]>>,
}

impl FleetLink {
    fn failed_before(&self, group: &str, digest: [u8; 32]) -> bool {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(group)
            == Some(&digest)
    }

    fn failed(&self, group: &str, digest: [u8; 32]) {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(group.to_owned(), digest);
    }

    /// Reads the devices again if the copy is older than [`FRESH_FOR`].
    pub(super) async fn refresh(&self, state: &MgmtState, force: bool) -> Result<(), DbError> {
        let Some(pg) = self.service.postgres() else {
            return Ok(());
        };
        let mut refreshed = self.refreshed.lock().await;
        if !force && refreshed.is_some_and(|at| at.elapsed() < FRESH_FOR) {
            return Ok(());
        }
        let tenants: BTreeSet<Uuid> = state
            .tenants
            .list_all()
            .iter()
            .filter_map(|t| t.id.parse().ok())
            .collect();
        let mut tx = pg.db().tenant_tx(&TenantScope::new(tenants)?).await?;
        let computers = computers::read(&mut tx, &self.service, self.service.now()).await?;
        tx.commit().await?;
        state.groups.set_enrolled(computers);
        *refreshed = Some(Instant::now());
        Ok(())
    }

    /// Publishes what the console's state implies. See [`publish::publish`].
    pub(super) async fn publish(
        &self,
        state: &MgmtState,
        tx: &mut TenantTx,
        strict: bool,
    ) -> Result<Vec<(TenantId, Uuid7)>, publish::PublishError> {
        publish::publish(state, self, tx, strict).await
    }

    /// Tells connected devices of `groups` to fetch their policy.
    pub(super) fn nudge(&self, groups: Vec<(TenantId, Uuid7)>) {
        for (tenant, group) in groups {
            self.service.nudge_policy(tenant, group);
        }
    }

    /// The address that agents enrol at.
    pub(crate) fn server_url(&self) -> &str {
        &self.server_url
    }

    /// The pin of the root CA that agents check.
    pub(crate) fn ca_pin(&self) -> String {
        let root = self.service.authority().root_key().spki_sha256();
        format!("sha256/{root}")
    }

    /// Whether a policy signing key is loaded, without which no policy
    /// reaches a device.
    pub(super) fn can_publish(&self) -> bool {
        self.service.authority().can_sign_policy()
    }
}

impl MgmtState {
    /// Connects the console to the devices that `service` enrols at
    /// `server_url`. Needs [`MgmtState::attach_persistence`] first.
    ///
    /// # Errors
    ///
    /// If the database cannot be read or written.
    pub async fn attach_fleet(
        &self,
        service: Arc<EnrolService>,
        server_url: String,
    ) -> Result<(), DbError> {
        if service.postgres().is_none() || self.persistence.is_none() {
            return Ok(());
        }
        let link = Arc::new(FleetLink {
            service,
            server_url,
            refreshed: tokio::sync::Mutex::new(None),
            window: tokio::sync::Mutex::default(),
            failed: Mutex::default(),
        });
        link.refresh(self, true).await?;
        // Alerting, SIEM streams and OTLP see each event as it arrives.
        let sink = self.clone();
        link.service.set_event_sink(Arc::new(move |tenant, event| {
            sink.agent_event(&tenant.0.to_string(), event);
        }));
        if self.fleet.set(link).is_err() {
            return Err(DbError("the console is already connected".to_owned()));
        }
        self.sync_fleet(async { Ok(()) }).await
    }
}
