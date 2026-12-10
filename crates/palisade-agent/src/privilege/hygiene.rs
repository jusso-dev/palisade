//! Privileged-account hygiene evidence (#161): verification, not
//! enforcement. Palisade never rotates or vaults passwords; it checks that
//! the OS-native local administrator password solution is configured, and
//! reports per-account facts for ISM-1647, ISM-1648 and ISM-1685.
//!
//! The results are `compliance.probe.result` events, one per check, so
//! they reach the Essential Eight evidence export (E17) like every other
//! probe.

#![forbid(unsafe_code)]

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_policy::model::privilege::AdminHygieneSettings;
use palisade_proto::events::{
    Account, Description, Event, EventType, Identity, JsonValue, Name, Outcome, Probe, ProbeStatus,
    Timestamp, Token,
};

use super::principal::{ExpiredReview, Preserver};
use super::{LocalAccounts, LocalUser};

/// What the agent found about the OS-native password solution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PasswordSolution {
    /// Whether a policy configures it (the backup directory is set).
    pub configured: bool,
    /// The configured backup directory value, if readable.
    pub backup_directory: Option<u32>,
    /// Where the setting came from (`policy`, `local`), if found.
    pub source: Option<&'static str>,
}

/// Reads the OS-native local administrator password solution's policy
/// from the registry. `paths` are `(path, source)` pairs, highest priority
/// first (`super::windows::PASSWORD_SOLUTION_KEYS` on Windows).
#[must_use]
pub fn password_solution(
    registry: &dyn Registry,
    paths: &[(&str, &'static str)],
) -> PasswordSolution {
    for (path, source) in paths {
        if let Ok(Some(RegistryValue::Dword(v))) =
            registry.value(Hive::LocalMachine, path, "BackupDirectory")
        {
            return PasswordSolution {
                configured: v != 0,
                backup_directory: Some(v),
                source: Some(source),
            };
        }
    }
    PasswordSolution::default()
}

/// Facts about one local administrator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminFacts {
    /// The account.
    pub user: LocalUser,
    /// No sign-in for longer than `inactive_days` (ISM-1648).
    pub inactive: bool,
    /// Days since the last sign-in; `None` if never.
    pub days_since_logon: Option<i64>,
    /// Days since the password was set.
    pub password_age_days: Option<i64>,
    /// Whether this is the built-in Administrator.
    pub builtin: bool,
}

/// The whole hygiene report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HygieneReport {
    /// The password solution check.
    pub password_solution: PasswordSolution,
    /// The built-in administrator's password is older than allowed.
    pub builtin_password_too_old: Option<bool>,
    /// Facts about each enabled-or-not local user in `Administrators`.
    pub admins: Vec<AdminFacts>,
    /// Preserved principals whose review has expired (ISM-1647).
    pub expired_reviews: Vec<ExpiredReview>,
}

const DAY: i64 = 86_400;

/// Builds the report. `admin_sids` are the members of `Administrators`.
#[must_use]
pub fn report(
    accounts: &dyn LocalAccounts,
    settings: &AdminHygieneSettings,
    solution: PasswordSolution,
    admin_sids: &[String],
    preserver: Option<&Preserver<'_>>,
    now: i64,
) -> HygieneReport {
    let users = accounts.users().unwrap_or_default();
    let inactive_secs = i64::from(settings.inactive_days) * DAY;
    let mut admins = Vec::new();
    let mut builtin_too_old = None;
    for u in users {
        let builtin = preserver.is_some_and(|p| p.is_builtin_admin(&u.sid))
            || super::rid(&u.sid) == Some(super::BUILTIN_ADMIN_RID);
        if !builtin && !admin_sids.iter().any(|s| s.eq_ignore_ascii_case(&u.sid)) {
            continue;
        }
        let days_since_logon = u.last_logon.map(|t| (now - t).div_euclid(DAY));
        let password_age_days = u.password_last_set.map(|t| (now - t).div_euclid(DAY));
        // Never signed in counts from when the password was set.
        let reference = u.last_logon.or(u.password_last_set);
        let inactive = u.enabled && reference.is_none_or(|t| now - t > inactive_secs);
        if builtin && u.enabled {
            builtin_too_old = Some(
                password_age_days
                    .is_none_or(|d| d > i64::from(settings.builtin_admin_password_max_age_days)),
            );
        }
        admins.push(AdminFacts {
            user: u,
            inactive,
            days_since_logon,
            password_age_days,
            builtin,
        });
    }
    HygieneReport {
        password_solution: solution,
        builtin_password_too_old: builtin_too_old,
        admins,
        expired_reviews: preserver
            .map(Preserver::expired_reviews)
            .unwrap_or_default(),
    }
}

#[expect(clippy::too_many_arguments, reason = "one probe's fields")]
fn probe_event(
    id: &str,
    name: &str,
    control: &str,
    status: ProbeStatus,
    detail: &str,
    observed: serde_json::Value,
    account: Option<Account>,
    at: i64,
) -> Option<Event> {
    let ts = at
        .checked_mul(1_000_000)
        .and_then(Timestamp::from_unix_micros)?;
    let mut e = crate::pipeline::core::new_event(
        EventType::ComplianceProbeResult,
        Outcome::Info,
        "probe",
        "A privileged-account hygiene probe reported its result.",
        ts,
    )?;
    e.probe = Some(Probe {
        id: id.parse::<Token>().ok(),
        name: name.parse::<Name>().ok(),
        control: control.parse::<Name>().ok(),
        status: Some(status),
        observed: JsonValue::new(observed).ok(),
        detail: Description::new(detail).ok(),
        ..Probe::default()
    });
    if let Some(a) = account {
        e.identity = Some(Identity {
            member: Some(a),
            ..Identity::default()
        });
    }
    Some(e)
}

/// The report as `compliance.probe.result` events.
#[must_use]
pub fn events(report: &HygieneReport, settings: &AdminHygieneSettings, at: i64) -> Vec<Event> {
    let mut out = Vec::new();
    let pass = |ok: bool| {
        if ok {
            ProbeStatus::Pass
        } else {
            ProbeStatus::Fail
        }
    };
    let ps = &report.password_solution;
    out.extend(probe_event(
        "admin_password_solution",
        "Local administrator password solution configured",
        "ISM-1685",
        if settings.require_password_solution {
            pass(ps.configured)
        } else {
            ProbeStatus::NotApplicable
        },
        if ps.configured {
            "An OS-native local administrator password solution is configured."
        } else {
            "No OS-native local administrator password solution is configured."
        },
        serde_json::json!({
            "configured": ps.configured,
            "backup_directory": ps.backup_directory,
            "source": ps.source,
        }),
        None,
        at,
    ));
    if let Some(too_old) = report.builtin_password_too_old {
        out.extend(probe_event(
            "builtin_admin_password_age",
            "Built-in administrator password age",
            "ISM-1685",
            pass(!too_old),
            "The built-in administrator's password age against the policy's maximum.",
            serde_json::json!({ "max_days": settings.builtin_admin_password_max_age_days }),
            None,
            at,
        ));
    }
    for a in &report.admins {
        let account = Account {
            sid: a.user.sid.parse().ok(),
            name: a.user.name.parse().ok(),
            ..Account::default()
        };
        out.extend(probe_event(
            "admin_account_activity",
            "Local administrator activity",
            "ISM-1648",
            pass(!a.inactive),
            if a.inactive {
                "This local administrator has not signed in within the inactivity limit."
            } else {
                "This local administrator signed in within the inactivity limit."
            },
            serde_json::json!({
                "enabled": a.user.enabled,
                "inactive": a.inactive,
                "inactive_days_limit": settings.inactive_days,
                "days_since_logon": a.days_since_logon,
                "password_age_days": a.password_age_days,
                "password_never_expires": a.user.password_never_expires,
                "builtin": a.builtin,
            }),
            Some(account),
            at,
        ));
    }
    for r in &report.expired_reviews {
        out.extend(probe_event(
            "admin_review_expired",
            "Preserved administrator review expired",
            "ISM-1647",
            ProbeStatus::Fail,
            "A preserved administrator's revalidation date has passed.",
            serde_json::json!({
                "preserve_index": r.index,
                "principal": r.principal,
                "auto_removed": r.removed,
            }),
            None,
            at,
        ));
    }
    out
}
