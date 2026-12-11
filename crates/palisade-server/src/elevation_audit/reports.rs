//! Scheduled elevation reports and the E17 "Restrict administrative
//! privileges" evidence dataset (#162).
//!
//! - [`privileged_access_summary`]: weekly summary of privileged access.
//! - [`local_admin_inventory`]: current local Administrators membership
//!   from privilege group events (#161).
//! - [`non_compliant_usage`]: session admin and other elevation that is not
//!   Essential Eight compliant.
//! - [`unused_rules`]: rules with no hits in N days, for the annual ruleset
//!   review (ISM-1582).
//! - [`e17_dataset`]: the evidence items, each mapped to ISM controls.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::elevation_events::{ADMINISTRATORS_GROUP_SID, EventKind, Mode};
use serde::{Deserialize, Serialize};

use super::analytics::{
    self, AppByPublisher, Count, Filter, GrantFunnel, SessionAdminEntry, top_apps,
};
use super::store::StoredEvent;

const SECS_PER_DAY: i64 = 86_400;
/// The period of the privileged access summary.
pub const WEEK_SECS: i64 = 7 * SECS_PER_DAY;
/// The default look-back for the unused rules report.
pub const DEFAULT_UNUSED_DAYS: u32 = 90;
/// How many ticket references the E17 dataset samples.
pub const TICKET_SAMPLE: usize = 10;

/// A reporting period.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Period {
    /// Start (Unix seconds, inclusive).
    pub from: i64,
    /// End (Unix seconds, exclusive).
    pub to: i64,
}

impl Period {
    fn filter(self) -> Filter {
        Filter {
            from: Some(self.from),
            to: Some(self.to),
            ..Filter::default()
        }
    }
}

/// The weekly "Privileged access summary".
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PrivilegedAccessSummary {
    /// The period covered.
    pub period: Period,
    /// Decisions per outcome.
    pub decisions: BTreeMap<String, u64>,
    /// Elevations (rights added).
    pub elevations: u64,
    /// Distinct users who elevated.
    pub distinct_users: u64,
    /// Distinct devices with an elevation.
    pub distinct_devices: u64,
    /// The grant funnel.
    pub grants: GrantFunnel,
    /// Session-admin windows started.
    pub session_admin_started: u64,
    /// Privileged group changes.
    pub group_changes: u64,
    /// Top elevated apps by publisher and product.
    pub top_apps: Vec<AppByPublisher>,
}

/// The privileged access summary for the week ending at `now`.
#[must_use]
pub fn privileged_access_summary(events: &[StoredEvent], now: i64) -> PrivilegedAccessSummary {
    let period = Period {
        from: now.saturating_sub(WEEK_SECS),
        to: now,
    };
    let f = period.filter();
    let mut decisions = BTreeMap::new();
    let mut elevations = 0;
    let mut users = BTreeSet::new();
    let mut devices = BTreeSet::new();
    let mut session_admin_started = 0;
    let mut group_changes = 0;
    for s in f.apply(events) {
        let e = &s.event;
        match e.kind {
            EventKind::Decision => {
                if let Some(o) = e.outcome {
                    *decisions.entry(o.as_str().to_owned()).or_default() += 1;
                    if o.is_elevation() {
                        elevations += 1;
                        devices.insert(e.device.id.as_str());
                        if let Some(u) = e.user_key() {
                            users.insert(u);
                        }
                    }
                }
            }
            EventKind::SessionAdminStarted => session_admin_started += 1,
            EventKind::GroupMembershipChanged => group_changes += 1,
            _ => {}
        }
    }
    PrivilegedAccessSummary {
        period,
        decisions,
        elevations,
        distinct_users: len_u64(users.len()),
        distinct_devices: len_u64(devices.len()),
        grants: analytics::grant_funnel(events, &f),
        session_admin_started,
        group_changes,
        top_apps: top_apps(events, &f, analytics::DEFAULT_TOP).by_publisher_product,
    }
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// One local administrator on one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalAdmin {
    /// The device.
    pub device_id: String,
    /// The member SID (a pseudonym for anonymous events).
    pub member_sid: String,
    /// The member name, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    /// When the membership was last observed (RFC 3339).
    pub last_seen: String,
    /// Whether the member is on the preserve list.
    pub preserved: bool,
}

/// The "Local admin inventory" report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalAdminInventory {
    /// Current members of the local Administrators group.
    pub admins: Vec<LocalAdmin>,
    /// Members not on the preserve list.
    pub standing_outside_preserve: u64,
    /// Devices with at least one admin outside the preserve list.
    pub devices_with_standing_admins: u64,
}

/// The current local Administrators membership, replayed from group and
/// admin events. `preserve` lists SIDs (or pseudonyms) that are allowed to
/// stay, such as the built-in administrator and break-glass accounts.
#[must_use]
pub fn local_admin_inventory(
    events: &[StoredEvent],
    preserve: &BTreeSet<String>,
) -> LocalAdminInventory {
    let mut state: BTreeMap<(String, String), (bool, Option<String>, String)> = BTreeMap::new();
    let mut ordered: Vec<&StoredEvent> = events.iter().collect();
    ordered.sort_by_key(|s| (s.ts_secs, s.seq));
    for s in ordered {
        let e = &s.event;
        if e.kind.category() != palisade_proto::elevation_events::EventCategory::GroupAdmin {
            continue;
        }
        let Some(g) = &e.group else { continue };
        if g.group_sid != ADMINISTRATORS_GROUP_SID {
            continue;
        }
        state.insert(
            (e.device.id.clone(), g.member_sid.clone()),
            (g.member_present, g.member_name.clone(), e.ts.clone()),
        );
    }
    let admins: Vec<LocalAdmin> = state
        .into_iter()
        .filter(|(_, (present, _, _))| *present)
        .map(
            |((device_id, member_sid), (_, member_name, last_seen))| LocalAdmin {
                preserved: preserve.contains(&member_sid),
                device_id,
                member_sid,
                member_name,
                last_seen,
            },
        )
        .collect();
    let standing: Vec<&LocalAdmin> = admins.iter().filter(|a| !a.preserved).collect();
    let devices: BTreeSet<&str> = standing.iter().map(|a| a.device_id.as_str()).collect();
    LocalAdminInventory {
        standing_outside_preserve: len_u64(standing.len()),
        devices_with_standing_admins: len_u64(devices.len()),
        admins,
    }
}

/// One non-compliant event in the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NonCompliantEvent {
    /// The stored sequence number.
    pub seq: u64,
    /// When.
    pub ts: String,
    /// The kind.
    pub kind: String,
    /// The device.
    pub device_id: String,
    /// The user (a pseudonym for anonymous events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// The "Non-compliant elevation usage" report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NonCompliantUsage {
    /// The period covered.
    pub period: Period,
    /// Session-admin grants (the console's highlighted panel).
    pub session_admin: Vec<SessionAdminEntry>,
    /// Every event flagged `e8_compliant=false`.
    pub events: Vec<NonCompliantEvent>,
    /// Users with non-compliant use.
    pub by_user: Vec<Count>,
}

/// Elevation that is not Essential Eight compliant in a period.
#[must_use]
pub fn non_compliant_usage(events: &[StoredEvent], period: Period) -> NonCompliantUsage {
    let f = period.filter();
    let mut by_user = BTreeMap::new();
    let flagged: Vec<NonCompliantEvent> = f
        .apply(events)
        .filter(|s| !s.event.e8_compliant)
        .map(|s| {
            let user = s.event.user_key().map(str::to_owned);
            if let Some(u) = &user {
                *by_user.entry(u.clone()).or_insert(0_u64) += 1;
            }
            NonCompliantEvent {
                seq: s.seq,
                ts: s.event.ts.clone(),
                kind: s.event.kind.as_str().to_owned(),
                device_id: s.event.device.id.clone(),
                user,
                grant_id: s.event.grant_id.clone(),
            }
        })
        .collect();
    let mut by_user: Vec<Count> = by_user
        .into_iter()
        .map(|(key, count)| Count { key, count })
        .collect();
    by_user.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    NonCompliantUsage {
        period,
        session_admin: analytics::session_admin_panel(events, &f),
        events: flagged,
        by_user,
    }
}

/// An elevation rule known to the policy, for the unused rules report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleInventoryItem {
    /// The rule ID.
    pub id: String,
    /// The rule name.
    #[serde(default)]
    pub name: Option<String>,
    /// When the rule was created (Unix seconds); rules younger than the
    /// look-back are not reported.
    #[serde(default)]
    pub created_at: Option<i64>,
}

/// One rule in the unused rules report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnusedRule {
    /// The rule ID.
    pub id: String,
    /// The rule name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The last hit ever recorded (RFC 3339), if any is still retained.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_hit: Option<String>,
}

/// The "Unused elevation rules" report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnusedRules {
    /// The look-back in days.
    pub days: u32,
    /// Rules with no hit in the look-back: candidates for removal.
    pub unused: Vec<UnusedRule>,
    /// Rules too new to judge.
    pub too_new: Vec<String>,
    /// Hits per rule in the look-back.
    pub hits: BTreeMap<String, u64>,
    /// The ISM control the report supports.
    pub ism: &'static str,
}

/// Rules with no hits in `days` (ISM-1582 annual ruleset validation).
#[must_use]
pub fn unused_rules(
    events: &[StoredEvent],
    rules: &[RuleInventoryItem],
    days: u32,
    now: i64,
) -> UnusedRules {
    let since = now.saturating_sub(i64::from(days) * SECS_PER_DAY);
    let mut hits: BTreeMap<String, u64> = rules.iter().map(|r| (r.id.clone(), 0)).collect();
    let mut last_hit: BTreeMap<&str, (i64, &str)> = BTreeMap::new();
    for s in events {
        let Some(r) = &s.event.rule else { continue };
        if !matches!(s.event.kind, EventKind::Decision) && !s.event.kind.is_terminal() {
            continue;
        }
        let e = last_hit
            .entry(r.id.as_str())
            .or_insert((s.ts_secs, &s.event.ts));
        if s.ts_secs > e.0 {
            *e = (s.ts_secs, &s.event.ts);
        }
        if s.ts_secs >= since
            && let Some(h) = hits.get_mut(&r.id)
        {
            *h += 1;
        }
    }
    let mut unused = Vec::new();
    let mut too_new = Vec::new();
    for r in rules {
        if hits.get(&r.id).copied().unwrap_or_default() > 0 {
            continue;
        }
        if r.created_at.is_some_and(|c| c > since) {
            too_new.push(r.id.clone());
            continue;
        }
        unused.push(UnusedRule {
            id: r.id.clone(),
            name: r.name.clone(),
            last_hit: last_hit.get(r.id.as_str()).map(|(_, ts)| (*ts).to_owned()),
        });
    }
    UnusedRules {
        days,
        unused,
        too_new,
        hits,
        ism: "ISM-1582",
    }
}

/// One E17 evidence item.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EvidenceItem {
    /// Stable item ID.
    pub id: &'static str,
    /// What it shows.
    pub title: &'static str,
    /// The ISM controls it supports.
    pub ism: &'static [&'static str],
    /// The measured value.
    pub value: serde_json::Value,
}

/// The E17 "Restrict administrative privileges" dataset.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct E17Dataset {
    /// The Essential Eight strategy.
    pub strategy: &'static str,
    /// The period covered.
    pub period: Period,
    /// When it was generated (Unix seconds).
    pub generated_at: i64,
    /// The evidence items.
    pub items: Vec<EvidenceItem>,
}

fn pct(num: u64, den: u64) -> f64 {
    if den == 0 {
        return 0.0;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "event counts are far below 2^52; this is a display percentage"
    )]
    let v = (num as f64) * 100.0 / (den as f64);
    (v * 100.0).round() / 100.0
}

/// Builds the E17 dataset for `period`. Inventory items (admin removal
/// and standing admins) use the whole retained log, because state set
/// before the period still holds.
#[must_use]
pub fn e17_dataset(
    events: &[StoredEvent],
    period: Period,
    preserve: &BTreeSet<String>,
    now: i64,
) -> E17Dataset {
    let f = period.filter();

    // % of devices with admin removal in enforce mode.
    let mut devices = BTreeSet::new();
    let mut enforced = BTreeSet::new();
    for s in events {
        devices.insert(s.event.device.id.as_str());
        if s.event.kind == EventKind::AdminRemoved && s.event.mode == Mode::Enforce {
            enforced.insert(s.event.device.id.as_str());
        }
    }
    let total_devices = len_u64(devices.len());
    let enforced_devices = len_u64(enforced.len());

    let inventory = local_admin_inventory(events, preserve);

    // JIT grants with approval records.
    let mut approved: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for s in f.apply(events) {
        let e = &s.event;
        if matches!(
            e.kind,
            EventKind::GrantApproved | EventKind::GrantSelfApproved | EventKind::GrantAutoApproved
        ) && let Some(g) = e.grant_id.as_deref()
        {
            let slot = approved.entry(g).or_default();
            if slot.is_none() {
                *slot = e.ticket_ref.as_deref();
            }
        }
    }
    let with_ticket = approved.values().filter(|t| t.is_some()).count();
    let samples: Vec<&str> = approved
        .values()
        .filter_map(|t| *t)
        .take(TICKET_SAMPLE)
        .collect();
    let funnel = analytics::grant_funnel(events, &f);

    // Per-process versus session elevation.
    let mut per_process = 0_u64;
    let mut session = 0_u64;
    let mut changes = 0_u64;
    let mut reverts = 0_u64;
    let mut hygiene: BTreeMap<String, u64> = BTreeMap::new();
    for s in f.apply(events) {
        let e = &s.event;
        match e.kind {
            EventKind::Decision if e.outcome.is_some_and(|o| o.is_elevation()) => {
                if e.e8_compliant {
                    per_process += 1;
                } else {
                    session += 1;
                }
            }
            EventKind::SessionAdminStarted => session += 1,
            EventKind::GroupMembershipChanged | EventKind::GroupChangeBlocked => changes += 1,
            EventKind::GroupChangeReverted => reverts += 1,
            _ => {}
        }
        for flag in &e.hygiene_flags {
            *hygiene.entry(flag.clone()).or_default() += 1;
        }
    }
    let total_elev = per_process + session;

    let items = vec![
        EvidenceItem {
            id: "admin_removal_enforced",
            title: "Devices with local admin removal in enforce mode",
            ism: &["ISM-1175", "ISM-1507"],
            value: serde_json::json!({
                "devices": total_devices,
                "enforced": enforced_devices,
                "percent": pct(enforced_devices, total_devices),
            }),
        },
        EvidenceItem {
            id: "standing_local_admins",
            title: "Standing local admins outside the preserve list",
            ism: &["ISM-1175", "ISM-1507", "ISM-1508"],
            value: serde_json::json!({
                "count": inventory.standing_outside_preserve,
                "devices": inventory.devices_with_standing_admins,
            }),
        },
        EvidenceItem {
            id: "jit_grants_approved",
            title: "JIT grants with approval records",
            ism: &["ISM-1507", "ISM-1649"],
            value: serde_json::json!({
                "requested": funnel.requested,
                "approved": len_u64(approved.len()),
                "with_ticket_ref": len_u64(with_ticket),
                "sample_ticket_refs": samples,
                "median_time_to_approve_secs": funnel.time_to_approve.median_secs,
            }),
        },
        EvidenceItem {
            id: "per_process_vs_session",
            title: "Per-process (compliant) versus session elevation",
            ism: &["ISM-1507", "ISM-1508", "ISM-1649"],
            value: serde_json::json!({
                "per_process": per_process,
                "session": session,
                "per_process_percent": pct(per_process, total_elev),
                "session_percent": pct(session, total_elev),
            }),
        },
        EvidenceItem {
            id: "privileged_group_changes",
            title: "Privileged group changes and reverts",
            ism: &["ISM-1650", "ISM-1509"],
            value: serde_json::json!({ "changes": changes, "reverts": reverts }),
        },
        EvidenceItem {
            id: "hygiene_flags",
            title: "Admin hygiene flags",
            ism: &["ISM-1175", "ISM-1883"],
            value: serde_json::json!(hygiene),
        },
        EvidenceItem {
            id: "logging_retention",
            title: "Privileged access events logged centrally and retained",
            ism: &["ISM-1509", "ISM-0585", "ISM-1959", "ISM-1988", "ISM-1815"],
            value: serde_json::json!({
                "events_in_period": len_u64(f.apply(events).count()),
                "hash_chained": true,
            }),
        },
    ];
    E17Dataset {
        strategy: "Restrict administrative privileges",
        period,
        generated_at: now,
        items,
    }
}
