//! Privileged account hygiene from the directory feed (#204): mail, expiry,
//! inactivity (ISM-1648) and revalidation (ISM-1647).

use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};

use super::{DirectoryAccount, DirectorySnapshot, RapConfig, RapSnapshot, days_between, same_name};
use crate::compliance::{ControlResult, Outcome};

/// Whether an account is privileged: `adminCount=1`, or a member of a
/// configured privileged group.
#[must_use]
pub fn is_privileged(account: &DirectoryAccount, config: &RapConfig) -> bool {
    account.admin_count
        || account
            .groups
            .iter()
            .any(|g| config.privileged_groups.iter().any(|p| same_name(p, g)))
}

/// A hygiene problem with a privileged account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountFlag {
    /// It has a mailbox or `mail` attribute (ISM-1175 indicator).
    HasMail,
    /// It never expires.
    NoExpiry,
    /// It has not logged on for more than the inactivity threshold
    /// (ISM-1648).
    Inactive,
    /// It has never logged on and is older than the inactivity threshold.
    NeverLoggedOn,
    /// Its privilege was not revalidated in the period (ISM-1647).
    NotRevalidated,
    /// It is a service account that may log on interactively.
    InteractiveServiceAccount,
}

impl AccountFlag {
    /// The display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::HasMail => "has mail",
            Self::NoExpiry => "no expiry",
            Self::Inactive => "inactive",
            Self::NeverLoggedOn => "never logged on",
            Self::NotRevalidated => "not revalidated",
            Self::InteractiveServiceAccount => "interactive service account",
        }
    }
}

/// One privileged account's hygiene row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRow {
    /// The account.
    pub account: String,
    /// Whether it is enabled.
    pub enabled: bool,
    /// The effective last logon: the later of replicated and observed.
    pub last_logon: Option<Timestamp>,
    /// Days since the effective last logon.
    pub days_since_logon: Option<u64>,
    /// Whether the inactivity result rests on the replicated value alone and
    /// falls inside its imprecision band.
    pub logon_imprecise: bool,
    /// When privilege was last revalidated.
    pub last_revalidated: Option<Timestamp>,
    /// Whether it is a credential lure, excluded from findings.
    pub is_lure: bool,
    /// Its flags; empty for lures.
    pub flags: Vec<AccountFlag>,
}

fn effective_last_logon(a: &DirectoryAccount) -> Option<Timestamp> {
    a.last_logon_timestamp.max(a.last_logon_observed)
}

fn row(a: &DirectoryAccount, now: Timestamp, config: &RapConfig) -> AccountRow {
    let last_logon = effective_last_logon(a);
    let days_since_logon = last_logon.map(|t| days_between(t, now));
    let threshold = u64::from(config.inactivity_days);
    let replicated_only = a
        .last_logon_observed
        .is_none_or(|o| a.last_logon_timestamp.is_some_and(|r| r > o));
    let logon_imprecise = replicated_only
        && days_since_logon.is_some_and(|d| {
            d > threshold && d <= threshold + u64::from(config.replication_lag_days)
        });
    let mut flags = Vec::new();
    if !a.is_lure {
        if a.has_mailbox || a.mail.is_some() {
            flags.push(AccountFlag::HasMail);
        }
        if a.account_expires.is_none() {
            flags.push(AccountFlag::NoExpiry);
        }
        match days_since_logon {
            Some(d) if d > threshold => flags.push(AccountFlag::Inactive),
            Some(_) => {}
            None => {
                if a.created_at
                    .is_none_or(|c| days_between(c, now) > threshold)
                {
                    flags.push(AccountFlag::NeverLoggedOn);
                }
            }
        }
        if !revalidated(a, now, config) {
            flags.push(AccountFlag::NotRevalidated);
        }
        if a.is_service && a.interactive_logon_allowed {
            flags.push(AccountFlag::InteractiveServiceAccount);
        }
    }
    AccountRow {
        account: a.sam_account_name.clone(),
        enabled: a.enabled,
        last_logon,
        days_since_logon,
        logon_imprecise,
        last_revalidated: a.last_revalidated,
        is_lure: a.is_lure,
        flags,
    }
}

fn revalidated(a: &DirectoryAccount, now: Timestamp, config: &RapConfig) -> bool {
    let period = u64::from(config.revalidation_days);
    match a.last_revalidated {
        Some(t) => days_between(t, now) <= period,
        // A new account is not due yet.
        None => a.created_at.is_some_and(|c| days_between(c, now) <= period),
    }
}

/// The privileged account hygiene rows, ordered by account name. Lures are
/// included, labelled and unflagged.
#[must_use]
pub fn account_rows(snapshot: &RapSnapshot, config: &RapConfig) -> Vec<AccountRow> {
    let Some(dir) = &snapshot.directory else {
        return Vec::new();
    };
    let mut rows: Vec<AccountRow> = dir
        .accounts
        .iter()
        .filter(|a| is_privileged(a, config))
        .map(|a| row(a, snapshot.now, config))
        .collect();
    rows.sort_by(|a, b| a.account.cmp(&b.account));
    rows
}

fn directory_or_no_visibility<'a>(
    r: &mut ControlResult,
    snapshot: &'a RapSnapshot,
) -> Option<&'a DirectorySnapshot> {
    if snapshot.directory.is_none() {
        r.degrade(Outcome::NoVisibility, "the directory is not synced");
    }
    snapshot.directory.as_ref()
}

fn note_lures(r: &mut ControlResult, rows: &[AccountRow]) {
    let lures: Vec<&str> = rows
        .iter()
        .filter(|x| x.is_lure)
        .map(|x| x.account.as_str())
        .collect();
    if !lures.is_empty() {
        r.note(format!(
            "credential-lure accounts excluded: {}",
            lures.join(", ")
        ));
    }
}

/// ISM-1175: privileged accounts cannot reach email (or the internet). A
/// privileged account with a mailbox or `mail` attribute fails it. Internet
/// access is not observable here.
#[must_use]
pub fn evaluate_privileged_mail(snapshot: &RapSnapshot, config: &RapConfig) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1175"],
        "Privileged accounts are prevented from accessing email and the internet",
    );
    if directory_or_no_visibility(&mut r, snapshot).is_none() {
        return r;
    }
    let rows = account_rows(snapshot, config);
    for x in rows.iter().filter(|x| x.enabled) {
        if x.flags.contains(&AccountFlag::HasMail) {
            r.fail(format!(
                "privileged account {} has a mailbox or mail attribute",
                x.account
            ));
        }
    }
    let no_expiry: Vec<&str> = rows
        .iter()
        .filter(|x| x.enabled && x.flags.contains(&AccountFlag::NoExpiry))
        .map(|x| x.account.as_str())
        .collect();
    if !no_expiry.is_empty() {
        r.note(format!(
            "privileged accounts with no expiry: {}",
            no_expiry.join(", ")
        ));
    }
    r.note("internet and web access by privileged accounts is not observable; attest it manually");
    note_lures(&mut r, &rows);
    r
}

/// ISM-1648: privileged access is disabled after 45 days of inactivity.
#[must_use]
pub fn evaluate_inactivity(snapshot: &RapSnapshot, config: &RapConfig) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1648"],
        "Privileged access is disabled after 45 days of inactivity",
    );
    if directory_or_no_visibility(&mut r, snapshot).is_none() {
        return r;
    }
    let rows = account_rows(snapshot, config);
    for x in rows.iter().filter(|x| x.enabled) {
        if x.flags.contains(&AccountFlag::Inactive) {
            let caveat = if x.logon_imprecise {
                format!(
                    " (replicated lastLogonTimestamp only; may lag by up to {} days)",
                    config.replication_lag_days
                )
            } else {
                String::new()
            };
            r.fail(format!(
                "privileged account {} is enabled but last logged on {} days ago{caveat}",
                x.account,
                x.days_since_logon.unwrap_or_default()
            ));
        } else if x.flags.contains(&AccountFlag::NeverLoggedOn) {
            r.fail(format!(
                "privileged account {} is enabled but has never logged on",
                x.account
            ));
        }
    }
    r.note(format!(
        "inactivity uses the later of the replicated lastLogonTimestamp (up to {} days imprecise) and domain controller 4624 logons, when ingested",
        config.replication_lag_days
    ));
    note_lures(&mut r, &rows);
    r
}

/// ISM-1647: privileged access is revalidated at least every 12 months,
/// evidenced by a `privileged_accounts` review campaign (#211).
#[must_use]
pub fn evaluate_revalidation(snapshot: &RapSnapshot, config: &RapConfig) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1647"],
        "Privileged access is revalidated at least every 12 months",
    );
    if directory_or_no_visibility(&mut r, snapshot).is_none() {
        return r;
    }
    let rows = account_rows(snapshot, config);
    for x in rows.iter().filter(|x| x.enabled) {
        if x.flags.contains(&AccountFlag::NotRevalidated) {
            match x.last_revalidated {
                Some(t) => r.fail(format!(
                    "privileged account {} was last revalidated {} days ago",
                    x.account,
                    days_between(t, snapshot.now)
                )),
                None => r.fail(format!(
                    "privileged account {} has never been revalidated",
                    x.account
                )),
            }
        }
    }
    note_lures(&mut r, &rows);
    r
}
