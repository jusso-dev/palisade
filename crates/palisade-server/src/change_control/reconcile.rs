//! Change reconciliation (#183): is a FIM change authorised?
//!
//! A change is **authorised** when it happened inside an active E09
//! `update` or `install` window that carries a change ticket
//! ([`palisade_policy::exceptions::reconcile_change`]), or when it matches an
//! open change ticket registered with the server (#203) for the host and a
//! path prefix. An administrator can also annotate a change with a ticket
//! reference by hand. Everything else is **unreconciled** and appears in
//! the drift report (#212).

use palisade_policy::change_control::{normalise_path, within};
use palisade_policy::exceptions::{ActiveWindowInstance, ChangeEvent, reconcile_change};
use palisade_policy::model::Timestamp;
use serde::Serialize;

/// An open change ticket (#203).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeTicket {
    /// The ticket reference.
    pub reference: String,
    /// The hosts it covers; empty for every host.
    pub hosts: Vec<String>,
    /// The paths it covers (folders include everything below); empty for
    /// every path.
    pub paths: Vec<String>,
    /// When it opens, in UTC seconds.
    pub opens_at: i64,
    /// When it closes, in UTC seconds.
    pub closes_at: i64,
}

impl ChangeTicket {
    fn covers(&self, host: &str, path: &str, at: i64) -> bool {
        let path = normalise_path(path);
        (self.opens_at..self.closes_at).contains(&at)
            && (self.hosts.is_empty() || self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)))
            && (self.paths.is_empty()
                || self
                    .paths
                    .iter()
                    .any(|p| within(&path, &normalise_path(p), true)))
    }
}

/// One FIM change to reconcile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedChange {
    /// The host.
    pub host: String,
    /// The path or key.
    pub path: String,
    /// When, in UTC seconds.
    pub at: i64,
    /// The acting user's SID, if known.
    pub user_sid: Option<String>,
    /// A ticket reference an administrator annotated the change with.
    pub annotation: Option<String>,
}

/// How a change was reconciled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum Reconciliation {
    /// Inside an authorising maintenance window.
    AuthorisedWindow {
        /// The window.
        window_id: String,
        /// Its ticket.
        ticket_ref: String,
    },
    /// Covered by an open change ticket.
    AuthorisedTicket {
        /// The ticket.
        ticket_ref: String,
    },
    /// Annotated by an administrator.
    Annotated {
        /// The ticket reference.
        ticket_ref: String,
    },
    /// Not authorised: shown in the drift report.
    Unreconciled {
        /// Why (`outside_change_window` or `window_missing_ticket`).
        reason: &'static str,
    },
}

impl Reconciliation {
    /// Whether the change is reconciled.
    #[must_use]
    pub const fn is_reconciled(&self) -> bool {
        !matches!(self, Self::Unreconciled { .. })
    }
}

/// Reconciles `change` against the host's maintenance windows and the open
/// change tickets.
#[must_use]
pub fn reconcile(
    change: &ObservedChange,
    windows: &[ActiveWindowInstance],
    tickets: &[ChangeTicket],
) -> Reconciliation {
    if let Some(t) = change
        .annotation
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        return Reconciliation::Annotated {
            ticket_ref: t.to_owned(),
        };
    }
    let event = ChangeEvent {
        occurred_at: Timestamp(change.at),
        path: change.path.clone(),
        user_sid: change.user_sid.clone(),
        ticket_ref: None,
    };
    let auth = reconcile_change(&event, windows);
    if auth.authorised_change
        && let (Some(window_id), Some(ticket_ref)) = (auth.window_id, auth.ticket_ref)
    {
        return Reconciliation::AuthorisedWindow {
            window_id,
            ticket_ref,
        };
    }
    if let Some(t) = tickets
        .iter()
        .find(|t| t.covers(&change.host, &change.path, change.at))
    {
        return Reconciliation::AuthorisedTicket {
            ticket_ref: t.reference.clone(),
        };
    }
    Reconciliation::Unreconciled {
        reason: auth.reason,
    }
}
