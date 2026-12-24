//! Report dashboards (#214): executive summary, enforcement readiness, agent
//! and fleet health, and Essential Eight posture, built from the live
//! management stores.
//!
//! Control evaluations from the catalogue engine (#208) are not stored yet,
//! so the posture page evaluates the application control controls it can
//! decide from fleet state and reports the rest as "No visibility" rather
//! than guessing.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use palisade_console::pages::reports::{
    AgentHealthView, AssetCoverage, ControlOutcome, ControlRow, CountRow, E8PostureView,
    EvidenceQuality, ExecutiveView, ReadinessDay, ReadinessRow, ReadinessThresholds, ReadinessView,
    ReportTab, RiskAcceptanceSummary, RiskItem, RiskSeverity, StrategyPosture, StrategySummary,
    computers_query_href, evaluate_readiness, render_agent_health_page, render_e8_posture_page,
    render_executive_page, render_readiness_page,
};
use palisade_console::shell::{Breadcrumb, ConsoleContext};
use palisade_policy::exceptions::register::ExceptionStatus;
use palisade_policy::exceptions::windows::WindowStatus;
use palisade_proto::events::Uuid7;
use serde_json::Value;

use super::{build_console_context, html_response, require_console_page};
use crate::mgmt::MgmtState;
use crate::mgmt::auth::Principal;
use crate::mgmt::groups::{EnforcementMode, ManagedComputer};
use crate::mgmt::m2_controls::{OverrideCodeStatus, PolicyExceptionRecord};
use crate::mgmt::pql::parse_timestamp_secs;
use crate::mgmt::routes::parse_query_map;
use crate::policy_sim::{compiled_rule_id, copied_rule_id};

const DAY: i64 = 86_400;
/// Accepted risks expiring or due for review within this horizon are flagged.
const EXPIRING_HORIZON_SECS: i64 = 30 * DAY;
/// Tag marking an internet-facing server (ISM-1490).
const INTERNET_FACING_TAG: &str = "internet-facing";
/// Default target maturity level.
const DEFAULT_TARGET_ML: u8 = 2;

fn count<T>(items: impl Iterator<Item = T>) -> u64 {
    u64::try_from(items.count()).unwrap_or(u64::MAX)
}

fn is_enforcing(c: &ManagedComputer) -> bool {
    !c.disabled && c.mode == EnforcementMode::Enforce
}

fn is_server(c: &ManagedComputer) -> bool {
    matches!(c.machine_type.as_str(), "server" | "dc")
}

pub(super) fn is_internet_facing(c: &ManagedComputer) -> bool {
    c.tags
        .iter()
        .any(|t| t.eq_ignore_ascii_case(INTERNET_FACING_TAG))
}

/// Creation time of a UUIDv7 identifier, in Unix seconds.
fn uuid7_unix_secs(id: &str) -> Option<i64> {
    let u: Uuid7 = id.parse().ok()?;
    let b = u.as_bytes();
    let ms = b[..6]
        .iter()
        .fold(0_i64, |acc, byte| (acc << 8) | i64::from(*byte));
    Some(ms / 1000)
}

// ============================================================================
// Events
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventKind {
    Allowed,
    Blocked,
    WouldBlock,
}

#[derive(Clone, Debug)]
struct RecentEvent {
    at_secs: i64,
    kind: EventKind,
    computer: String,
    file_key: String,
}

pub(super) fn str_field<'a>(item: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| {
            item.get(*k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
}

fn classify_event(item: &Value) -> Option<RecentEvent> {
    let at_secs = match item.get("occurred_at")? {
        Value::String(s) => parse_timestamp_secs(s)?,
        Value::Number(n) => n.as_i64()?,
        _ => return None,
    };
    let decision = str_field(item, &["decision", "outcome"]).to_ascii_lowercase();
    let audit_mode = str_field(item, &["mode"]).eq_ignore_ascii_case("audit");
    // The agent refusing to be removed is not a program that was blocked.
    let about_agent = str_field(item, &["event_type"]).starts_with("agent.");
    let kind = match decision.as_str() {
        _ if about_agent => EventKind::Allowed,
        "block" | "blocked" | "deny" | "denied" if audit_mode => EventKind::WouldBlock,
        "block" | "blocked" | "deny" | "denied" => EventKind::Blocked,
        "would_block" | "audit_block" | "audited" | "audit" => EventKind::WouldBlock,
        _ => EventKind::Allowed,
    };
    Some(RecentEvent {
        at_secs,
        kind,
        computer: str_field(item, &["computer", "hostname"]).to_owned(),
        file_key: str_field(
            item,
            &["sha256", "file.sha256", "file_sha256", "file", "file.name"],
        )
        .to_owned(),
    })
}

/// Redacted event records from the last `days` days.
fn recent_items(state: &MgmtState, principal: &Principal, days: i64) -> Vec<Value> {
    state
        .events
        .search(
            &principal.acting_tenant,
            &format!("time >= -{days}d"),
            &principal.permissions,
            state.now_secs(),
        )
        .map(|r| r.items)
        .unwrap_or_default()
}

/// Events from one computer in the last 30 days, matched on its lowercase hostname.
pub(super) fn events_for_host(state: &MgmtState, principal: &Principal, host: &str) -> Vec<Value> {
    recent_items(state, principal, 30)
        .into_iter()
        .filter(|i| str_field(i, &["computer", "hostname"]).eq_ignore_ascii_case(host))
        .collect()
}

/// What one computer's events say about it.
#[derive(Clone, Debug, Default)]
pub(super) struct HostActivity {
    /// Time of its latest event in the last 30 days, in Unix seconds.
    pub(super) last_seen_secs: i64,
    /// Enforced blocks in the last 24 hours.
    pub(super) blocks_24h: u64,
}

/// Activity by lowercase hostname. Agents' check-ins are not kept by the
/// management store, so the latest event is the only evidence of life here.
pub(super) fn host_activity(
    state: &MgmtState,
    principal: &Principal,
) -> BTreeMap<String, HostActivity> {
    let day_ago = state.now_secs() - DAY;
    let mut out: BTreeMap<String, HostActivity> = BTreeMap::new();
    for e in recent_events(state, principal, 30) {
        let entry = out.entry(e.computer.to_ascii_lowercase()).or_default();
        entry.last_seen_secs = entry.last_seen_secs.max(e.at_secs);
        if e.kind == EventKind::Blocked && e.at_secs >= day_ago {
            entry.blocks_24h = entry.blocks_24h.saturating_add(1);
        }
    }
    out
}

/// A rule as administrators know it.
#[derive(Clone, Debug)]
pub(super) struct KnownRule {
    /// The policy it is in.
    pub(super) policy: String,
    /// Its ID there.
    pub(super) id: String,
    /// Its name.
    pub(super) name: String,
}

/// The rules of the tenant's policies, by the ID that agents report.
///
/// A rule's ID on the agent comes from its place in the revision, so earlier
/// revisions count too.
pub(super) fn known_rules(state: &MgmtState, tid: &str) -> BTreeMap<String, KnownRule> {
    const REVISIONS: usize = 20;
    let mut out = BTreeMap::new();
    for policy in state.policies.list_policies(tid, true) {
        let mut revisions = state.policies.list_revisions(&policy.tenant_id, &policy.id);
        revisions.sort_by_key(|r| std::cmp::Reverse(r.revision_no));
        for revision in revisions.iter().take(REVISIONS) {
            let rules = revision.document.rules.iter().chain(
                revision
                    .resolved_rule_groups
                    .values()
                    .flat_map(|g| &g.entries),
            );
            for (idx, rule) in rules.enumerate() {
                let id = compiled_rule_id(&policy.id, idx, rule);
                for id in [id, copied_rule_id(&policy.id, id)] {
                    out.entry(id.to_string()).or_insert_with(|| KnownRule {
                        policy: policy.id.clone(),
                        id: rule.id.clone(),
                        name: rule.name.clone(),
                    });
                }
            }
        }
    }
    out
}

/// Events matched per rule in the last 7 days: by what the event says, and as
/// `policy ID:rule ID` for the rules of the tenant's policies.
pub(super) fn rule_hit_counts(state: &MgmtState, principal: &Principal) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for item in recent_items(state, principal, 7) {
        let rule = str_field(&item, &["rule.id", "rule_id", "rule"]);
        if !rule.is_empty() {
            *out.entry(rule.to_owned()).or_insert(0) += 1;
        }
    }
    let known = known_rules(state, &principal.acting_tenant);
    let ours: Vec<(String, u64)> = out
        .iter()
        .filter_map(|(id, n)| {
            let rule = known.get(id)?;
            Some((format!("{}:{}", rule.policy, rule.id), *n))
        })
        .collect();
    for (rule, n) in ours {
        *out.entry(rule).or_insert(0) += n;
    }
    out
}

/// The dashboard's 24-hour activity figures.
#[derive(Clone, Debug, Default)]
pub(super) struct DayActivity {
    pub(super) blocks: u64,
    pub(super) would_block: u64,
    pub(super) active_hosts: u64,
    pub(super) new_unsigned: u64,
    pub(super) new_unsigned_servers: u64,
    pub(super) files: Vec<(String, u64)>,
    pub(super) rules: Vec<(String, u64)>,
    pub(super) hosts: Vec<(String, u64)>,
}

/// Top five entries of a count map, largest first.
fn top_five(map: BTreeMap<String, u64>) -> Vec<(String, u64)> {
    let mut rows: Vec<(String, u64)> = map.into_iter().filter(|(k, _)| !k.is_empty()).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows.truncate(5);
    rows
}

/// The most used rules. A rule has another ID on the agent when its place in
/// the policy changed; each is counted once, under the ID used most.
fn merge_revisions(
    counts: BTreeMap<String, u64>,
    known: &BTreeMap<String, KnownRule>,
) -> Vec<(String, u64)> {
    let mut merged: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();
    for (id, n) in counts {
        let rule = known
            .get(&id)
            .map_or_else(|| id.clone(), |r| format!("{}:{}", r.policy, r.id));
        let entry = merged.entry(rule).or_insert_with(|| (id.clone(), 0, 0));
        if n > entry.1 {
            (entry.0, entry.1) = (id, n);
        }
        entry.2 += n;
    }
    top_five(merged.into_values().map(|(id, _, n)| (id, n)).collect())
}

/// Summarises the last 24 hours. A file is new when none of the last 30
/// days' events before the window mention it. `servers` holds lowercase hostnames.
pub(super) fn day_activity(
    state: &MgmtState,
    principal: &Principal,
    servers: &BTreeSet<String>,
) -> DayActivity {
    let day_ago = state.now_secs() - DAY;
    let mut out = DayActivity::default();
    let (mut files, mut rules, mut hosts) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let mut active = BTreeSet::new();
    let mut known = BTreeSet::new();
    let mut unsigned: BTreeMap<String, bool> = BTreeMap::new();
    for item in recent_items(state, principal, 30) {
        let Some(event) = classify_event(&item) else {
            continue;
        };
        let host = event.computer.to_ascii_lowercase();
        if event.at_secs < day_ago {
            known.insert(event.file_key);
            continue;
        }
        active.insert(host.clone());
        let is_unsigned = item
            .get("file.signed")
            .or_else(|| item.get("signed"))
            .and_then(Value::as_bool)
            .map_or_else(
                || {
                    str_field(&item, &["publisher", "file.publisher"])
                        .eq_ignore_ascii_case("unsigned")
                },
                |signed| !signed,
            );
        if is_unsigned && !event.file_key.is_empty() {
            *unsigned.entry(event.file_key.clone()).or_default() |= servers.contains(&host);
        }
        match event.kind {
            EventKind::Allowed => {}
            EventKind::WouldBlock => out.would_block += 1,
            EventKind::Blocked => {
                out.blocks += 1;
                let file = str_field(&item, &["file", "file.name", "file.path"]);
                *files.entry(file.to_owned()).or_insert(0) += 1;
                let rule = str_field(&item, &["rule", "rule.id", "rule_id"]);
                *rules.entry(rule.to_owned()).or_insert(0) += 1;
                *hosts.entry(event.computer).or_insert(0) += 1;
            }
        }
    }
    unsigned.retain(|file, _| !known.contains(file));
    out.new_unsigned = count(unsigned.iter());
    out.new_unsigned_servers = count(unsigned.values().filter(|on_server| **on_server));
    out.active_hosts = count(active.iter());
    out.files = top_five(files);
    out.rules = merge_revisions(rules, &known_rules(state, &principal.acting_tenant));
    out.hosts = top_five(hosts);
    out
}

/// Events from the last `days` days, unredacted fields not needed.
fn recent_events(state: &MgmtState, principal: &Principal, days: i64) -> Vec<RecentEvent> {
    recent_items(state, principal, days)
        .iter()
        .filter_map(classify_event)
        .collect()
}

// ============================================================================
// Exceptions
// ============================================================================

fn exception_status(e: &PolicyExceptionRecord, now: i64) -> ExceptionStatus {
    match e.status {
        ExceptionStatus::Revoked | ExceptionStatus::PendingApproval | ExceptionStatus::Expired => {
            e.status
        }
        ExceptionStatus::Active | ExceptionStatus::Expiring => {
            let expires = e.expires_at_unix_secs.unwrap_or(i64::MAX);
            if now >= expires {
                ExceptionStatus::Expired
            } else if expires.saturating_sub(now) <= EXPIRING_HORIZON_SECS
                || e.next_review_at_unix_secs.saturating_sub(now) <= EXPIRING_HORIZON_SECS
            {
                ExceptionStatus::Expiring
            } else {
                ExceptionStatus::Active
            }
        }
    }
}

fn acceptance_summary(state: &MgmtState, tid: &str, now: i64) -> RiskAcceptanceSummary {
    let statuses: Vec<ExceptionStatus> = state
        .m2_controls
        .list_exceptions(tid)
        .iter()
        .map(|e| exception_status(e, now))
        .collect();
    let expiring = count(statuses.iter().filter(|s| **s == ExceptionStatus::Expiring));
    RiskAcceptanceSummary {
        open: count(statuses.iter().filter(|s| **s == ExceptionStatus::Active)) + expiring,
        expiring,
        expired: count(statuses.iter().filter(|s| **s == ExceptionStatus::Expired)),
        href: "/approvals/exceptions".to_owned(),
    }
}

// ============================================================================
// Readiness
// ============================================================================

fn thresholds_from_query(q: &BTreeMap<String, String>) -> ReadinessThresholds {
    let d = ReadinessThresholds::default();
    let num = |k: &str| q.get(k).and_then(|v| v.trim().parse::<u64>().ok());
    ReadinessThresholds {
        window_days: num("window")
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(d.window_days),
        max_unapproved_per_day: num("max_new").unwrap_or(d.max_unapproved_per_day),
        max_would_block_per_day: num("max_block").unwrap_or(d.max_would_block_per_day),
    }
    .clamped()
}

/// When `group_id` last entered audit mode: the latest audited create or
/// update that left it in audit, else the group's creation time.
fn audit_since_secs(state: &MgmtState, tid: &str, group_id: &str, now: i64) -> i64 {
    let from_audit = state
        .audit
        .all_for_tenant(tid)
        .into_iter()
        .filter(|e| {
            e.target_id == group_id
                && matches!(e.action.as_str(), "group.create" | "group.update")
                && e.after
                    .as_ref()
                    .and_then(|a| a.get("mode"))
                    .and_then(Value::as_str)
                    == Some("audit")
        })
        .filter_map(|e| parse_timestamp_secs(&e.occurred_at))
        .max();
    from_audit
        .or_else(|| uuid7_unix_secs(group_id))
        .unwrap_or(now)
        .min(now)
}

fn build_readiness(
    state: &MgmtState,
    principal: &Principal,
    thresholds: ReadinessThresholds,
) -> ReadinessView {
    let tid = &principal.acting_tenant;
    let now = state.now_secs();
    let today = now.div_euclid(DAY);
    let computers = state.groups.list_computers(tid);
    let host_group: BTreeMap<String, String> = computers
        .iter()
        .map(|c| (c.hostname.to_ascii_lowercase(), c.primary_group_id.clone()))
        .collect();
    let lookback = i64::from(thresholds.window_days).saturating_mul(2);
    let events = recent_events(state, principal, lookback);
    let open_requests = state.approvals.list_requests(tid, None);

    let mut rows = Vec::new();
    for g in state.groups.list_groups(tid) {
        let members = count(computers.iter().filter(|c| c.primary_group_id == g.id));
        // An empty group has nothing to make ready.
        if g.staging_only || g.mode != EnforcementMode::Audit || members == 0 {
            continue;
        }
        // Per day: would-block count and distinct unapproved files.
        let mut per_day: BTreeMap<i64, (u64, BTreeSet<&str>)> = BTreeMap::new();
        for e in &events {
            if e.kind != EventKind::WouldBlock
                || host_group.get(&e.computer.to_ascii_lowercase()) != Some(&g.id)
            {
                continue;
            }
            let entry = per_day.entry(e.at_secs.div_euclid(DAY)).or_default();
            entry.0 = entry.0.saturating_add(1);
            if !e.file_key.is_empty() {
                entry.1.insert(&e.file_key);
            }
        }
        let days = per_day
            .into_iter()
            .map(|(epoch_day, (would_block, files))| ReadinessDay {
                epoch_day,
                would_block,
                unapproved_files: count(files.iter()),
            })
            .collect();
        rows.push(ReadinessRow {
            href: computers_query_href(&format!("group = \"{}\"", g.id)),
            computers: members,
            audit_since_epoch_day: audit_since_secs(state, tid, &g.id, now).div_euclid(DAY),
            days,
            pending_approvals: count(
                open_requests
                    .iter()
                    .filter(|r| r.computer_group_id == g.id && r.status.is_open()),
            ),
            name: g.name,
        });
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    ReadinessView {
        today_epoch_day: today,
        thresholds,
        rows,
    }
}

// ============================================================================
// Agent health
// ============================================================================

fn ranked(map: BTreeMap<String, u64>, field: &str) -> Vec<CountRow> {
    let mut rows: Vec<CountRow> = map
        .into_iter()
        .map(|(label, count)| CountRow {
            href: computers_query_href(&format!("{field} = \"{label}\"")),
            label,
            count,
        })
        .collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));
    rows
}

fn build_agent_health(state: &MgmtState, tid: &str) -> AgentHealthView {
    let now = state.now_secs();
    let computers = state.groups.list_computers(tid);
    let mut versions = BTreeMap::new();
    let mut editions = BTreeMap::new();
    let mut modes = BTreeMap::new();
    for c in &computers {
        let version = if c.agent_version.is_empty() {
            "unknown".to_owned()
        } else {
            c.agent_version.clone()
        };
        *versions.entry(version).or_insert(0_u64) += 1;
        let edition = if c.os_edition.is_empty() {
            "unknown".to_owned()
        } else {
            c.os_edition.clone()
        };
        *editions.entry(edition).or_insert(0_u64) += 1;
        let mode = match c.mode {
            EnforcementMode::Enforce => "enforce",
            EnforcementMode::Audit => "audit",
            EnforcementMode::PassThrough => "pass_through",
        };
        *modes.entry(mode.to_owned()).or_insert(0_u64) += 1;
    }
    let overrides = count(
        state
            .m2_controls
            .list_override_grants(tid)
            .iter()
            .filter(|g| {
                matches!(
                    g.status,
                    OverrideCodeStatus::AwaitingUse | OverrideCodeStatus::Active
                ) && g.expires_at_unix_secs > now
            }),
    );
    let windows = count(
        state
            .m2_controls
            .list_windows(tid)
            .iter()
            .filter(|w| matches!(w.window.status, WindowStatus::Active | WindowStatus::Armed)),
    );
    AgentHealthView {
        total_computers: count(computers.iter()),
        agent_versions: ranked(versions, "agent.version"),
        os_editions: ranked(editions, "os_edition"),
        modes: ranked(modes, "mode"),
        policy_lag: CountRow {
            label: "Policy revision behind".to_owned(),
            count: count(computers.iter().filter(|c| c.policy_outdated())),
            href: "/computers".to_owned(),
        },
        disabled: CountRow {
            label: "Disabled or unmanaged agents".to_owned(),
            count: count(computers.iter().filter(|c| c.disabled)),
            href: "/computers".to_owned(),
        },
        maintenance_or_override: CountRow {
            label: "Override codes and maintenance windows active".to_owned(),
            count: overrides.saturating_add(windows),
            href: "/approvals/exceptions".to_owned(),
        },
    }
}

// ============================================================================
// Essential Eight posture
// ============================================================================

/// Outcome of "application control is implemented on `hosts`".
fn coverage_control(
    ism_id: &str,
    title: &str,
    level: u8,
    hosts: &[&ManagedComputer],
    failing_query: &str,
    evaluated_at: &str,
) -> ControlRow {
    let total = hosts.len();
    let enforcing = hosts.iter().filter(|c| is_enforcing(c)).count();
    let outcome = if total == 0 {
        ControlOutcome::NoVisibility
    } else if enforcing == total {
        ControlOutcome::Effective
    } else if enforcing == 0 {
        ControlOutcome::NotImplemented
    } else {
        ControlOutcome::NotEffective
    };
    ControlRow {
        ism_id: ism_id.to_owned(),
        title: format!("{title} ({enforcing} of {total} enforcing)"),
        maturity_level: level,
        outcome,
        evidence_quality: if total == 0 {
            EvidenceQuality::None
        } else {
            EvidenceQuality::Good
        },
        last_evaluated: evaluated_at.to_owned(),
        trend_pct: Vec::new(),
        evidence_href: if total > enforcing {
            computers_query_href(failing_query)
        } else {
            String::new()
        },
    }
}

fn unevaluated(ism_id: &str, title: &str, level: u8) -> ControlRow {
    ControlRow {
        ism_id: ism_id.to_owned(),
        title: title.to_owned(),
        maturity_level: level,
        outcome: ControlOutcome::NoVisibility,
        evidence_quality: EvidenceQuality::None,
        last_evaluated: String::new(),
        trend_pct: Vec::new(),
        evidence_href: String::new(),
    }
}

pub(super) fn build_e8(state: &MgmtState, principal: &Principal) -> E8PostureView {
    let tid = &principal.acting_tenant;
    let now = state.now_rfc3339();
    let computers = state.groups.list_computers(tid);
    let workstations: Vec<&ManagedComputer> = computers
        .iter()
        .filter(|c| c.machine_type == "workstation")
        .collect();
    let internet_servers: Vec<&ManagedComputer> = computers
        .iter()
        .filter(|c| is_server(c) && is_internet_facing(c))
        .collect();
    let other_servers: Vec<&ManagedComputer> = computers
        .iter()
        .filter(|c| is_server(c) && !is_internet_facing(c))
        .collect();
    let logged = recent_events(state, principal, 7)
        .iter()
        .any(|e| e.kind != EventKind::Allowed || !e.computer.is_empty());

    let app_control = vec![
        coverage_control(
            "ISM-0843",
            "Application control is implemented on workstations",
            1,
            &workstations,
            r#"machine_type = "workstation" AND mode != "enforce""#,
            &now,
        ),
        unevaluated(
            "ISM-1870",
            "Applied to user profiles and temporary folders",
            1,
        ),
        unevaluated(
            "ISM-1657",
            "Restricts executables, libraries, scripts, installers and applets to an approved set",
            1,
        ),
        coverage_control(
            "ISM-1490",
            "Application control is implemented on internet-facing servers",
            2,
            &internet_servers,
            r#"tags = "internet-facing" AND mode != "enforce""#,
            &now,
        ),
        unevaluated(
            "ISM-1871",
            "Applied to all locations other than user profiles and temporary folders",
            2,
        ),
        unevaluated(
            "ISM-1544",
            "The OS vendor's recommended application blocklist is implemented",
            2,
        ),
        unevaluated(
            "ISM-1582",
            "Application control rulesets are validated at least annually",
            2,
        ),
        ControlRow {
            ism_id: "ISM-1660".to_owned(),
            title: "Allowed and blocked application control events are centrally logged".to_owned(),
            maturity_level: 2,
            outcome: if logged {
                ControlOutcome::Effective
            } else {
                ControlOutcome::NoVisibility
            },
            evidence_quality: if logged {
                EvidenceQuality::Fair
            } else {
                EvidenceQuality::None
            },
            last_evaluated: now.clone(),
            trend_pct: Vec::new(),
            evidence_href: if logged {
                "/events".to_owned()
            } else {
                String::new()
            },
        },
        coverage_control(
            "ISM-1656",
            "Application control is implemented on non-internet-facing servers",
            3,
            &other_servers,
            r#"machine_type != "workstation" AND mode != "enforce""#,
            &now,
        ),
        unevaluated(
            "ISM-1658",
            "Restricts drivers to an organisation-approved set",
            3,
        ),
        unevaluated(
            "ISM-1659",
            "The OS vendor's vulnerable driver blocklist is implemented",
            3,
        ),
    ];
    let strategy = |name: &str, controls: Vec<ControlRow>| StrategyPosture {
        name: name.to_owned(),
        target_ml: DEFAULT_TARGET_ML,
        controls,
    };
    E8PostureView {
        evaluated_at: now.clone(),
        strategies: vec![
            strategy("Application control", app_control),
            strategy("Restrict administrative privileges", Vec::new()),
            strategy("Configure office suite macro settings", Vec::new()),
            strategy("User application hardening", Vec::new()),
            strategy("Logging and monitoring", Vec::new()),
        ],
        acceptances: acceptance_summary(state, tid, state.now_secs()),
        source_note: "Coverage and logging controls are evaluated live from fleet state. \
                      Controls marked \"No visibility\" await the control catalogue evaluations."
            .to_owned(),
    }
}

// ============================================================================
// Executive summary
// ============================================================================

fn build_executive(state: &MgmtState, principal: &Principal) -> ExecutiveView {
    let tid = &principal.acting_tenant;
    let now = state.now_secs();
    let computers = state.groups.list_computers(tid);

    let classes = [
        ("Workstations", "workstation"),
        ("Servers", "server"),
        ("Domain controllers", "dc"),
    ];
    let mut coverage = Vec::new();
    for (label, machine_type) in classes {
        let in_class: Vec<&ManagedComputer> = computers
            .iter()
            .filter(|c| c.machine_type == machine_type)
            .collect();
        if in_class.is_empty() {
            continue;
        }
        coverage.push(AssetCoverage {
            asset_class: label.to_owned(),
            total: count(in_class.iter()),
            enforced: count(in_class.iter().filter(|c| is_enforcing(c))),
            href: computers_query_href(&format!(
                "machine_type = \"{machine_type}\" AND mode != \"enforce\""
            )),
        });
    }
    let other: Vec<&ManagedComputer> = computers
        .iter()
        .filter(|c| !matches!(c.machine_type.as_str(), "workstation" | "server" | "dc"))
        .collect();
    if !other.is_empty() {
        coverage.push(AssetCoverage {
            asset_class: "Other".to_owned(),
            total: count(other.iter()),
            enforced: count(other.iter().filter(|c| is_enforcing(c))),
            href: computers_query_href("mode != \"enforce\""),
        });
    }

    let events = recent_events(state, principal, 30);
    let acceptances = acceptance_summary(state, tid, now);
    let readiness = build_readiness(state, principal, ReadinessThresholds::default());
    let groups_ready =
        count(readiness.rows.iter().filter(|r| {
            evaluate_readiness(r, readiness.today_epoch_day, readiness.thresholds).ready
        }));
    let e8_view = build_e8(state, principal);
    let e8: Vec<StrategySummary> = e8_view
        .strategies
        .iter()
        .map(|s| StrategySummary {
            name: s.name.clone(),
            achieved_ml: s.achieved_ml(),
            target_ml: s.target_ml,
        })
        .collect();

    let mut risks = Vec::new();
    for c in &coverage {
        let gaps = c.total.saturating_sub(c.enforced);
        if gaps > 0 {
            risks.push(RiskItem {
                severity: if c.asset_class == "Workstations" {
                    RiskSeverity::Medium
                } else {
                    RiskSeverity::High
                },
                label: format!("{gaps} {} not enforcing", c.asset_class.to_lowercase()),
                detail: "Audit, pass-through or disabled computers are coverage gaps.".to_owned(),
                href: c.href.clone(),
            });
        }
    }
    if acceptances.expired > 0 {
        risks.push(RiskItem {
            severity: RiskSeverity::High,
            label: format!("{} accepted risks past expiry", acceptances.expired),
            detail: "Renew or revoke them.".to_owned(),
            href: acceptances.href.clone(),
        });
    }
    if acceptances.expiring > 0 {
        risks.push(RiskItem {
            severity: RiskSeverity::Medium,
            label: format!(
                "{} accepted risks expiring within 30 days",
                acceptances.expiring
            ),
            detail: String::new(),
            href: acceptances.href.clone(),
        });
    }
    let lagging = count(computers.iter().filter(|c| c.policy_outdated()));
    if lagging > 0 {
        risks.push(RiskItem {
            severity: RiskSeverity::Low,
            label: format!("{lagging} computers behind on policy revision"),
            detail: String::new(),
            href: ReportTab::AgentHealth.path().to_owned(),
        });
    }
    for s in &e8 {
        if s.achieved_ml < s.target_ml && s.name == "Application control" {
            risks.push(RiskItem {
                severity: RiskSeverity::Medium,
                label: format!(
                    "{} at ML{} against a target of ML{}",
                    s.name, s.achieved_ml, s.target_ml
                ),
                detail: String::new(),
                href: ReportTab::E8Posture.path().to_owned(),
            });
        }
    }
    risks.sort_by_key(|r| r.severity);
    risks.truncate(10);

    ExecutiveView {
        period_label: "Last 30 days".to_owned(),
        generated_at: state.now_rfc3339(),
        coverage,
        blocked_events: count(events.iter().filter(|e| e.kind == EventKind::Blocked)),
        would_block_events: count(events.iter().filter(|e| e.kind == EventKind::WouldBlock)),
        exceptions_open: acceptances.open,
        exceptions_expiring: acceptances.expiring,
        exceptions_expired: acceptances.expired,
        groups_in_audit: count(readiness.rows.iter()),
        groups_ready,
        e8,
        top_risks: risks,
    }
}

// ============================================================================
// Handlers
// ============================================================================

fn report_context(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    tab: ReportTab,
    q: BTreeMap<String, String>,
) -> ConsoleContext {
    let mut ctx = build_console_context(state, principal, headers, tab.path(), Vec::new(), q);
    ctx.breadcrumbs = vec![
        Breadcrumb::link(ctx.t("nav-reports"), ReportTab::Executive.path()),
        Breadcrumb::current(ctx.t(tab.title_key())),
    ];
    ctx
}

macro_rules! report_handler {
    ($name:ident, $tab:expr, |$state:ident, $principal:ident, $q:ident| $build:expr, $render:path) => {
        pub(super) async fn $name(
            State($state): State<MgmtState>,
            headers: HeaderMap,
            RawQuery(raw_q): RawQuery,
        ) -> Response {
            let tab: ReportTab = $tab;
            let $principal = match require_console_page(
                &$state,
                &headers,
                tab.path(),
                raw_q.as_deref(),
                tab.required_permission(),
            )
            .await
            {
                Ok(p) => p,
                Err(r) => return r,
            };
            let $q = parse_query_map(raw_q.as_deref());
            let view = $build;
            let ctx = report_context(&$state, &$principal, &headers, tab, $q);
            html_response(StatusCode::OK, $render(&ctx, &view))
        }
    };
}

report_handler!(
    console_report_executive,
    ReportTab::Executive,
    |state, principal, q| build_executive(&state, &principal),
    render_executive_page
);

report_handler!(
    console_report_readiness,
    ReportTab::Readiness,
    |state, principal, q| build_readiness(&state, &principal, thresholds_from_query(&q)),
    render_readiness_page
);

report_handler!(
    console_report_agents,
    ReportTab::AgentHealth,
    |state, principal, q| build_agent_health(&state, &principal.acting_tenant),
    render_agent_health_page
);

report_handler!(
    console_report_e8,
    ReportTab::E8Posture,
    |state, principal, q| build_e8(&state, &principal),
    render_e8_posture_page
);

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use palisade_proto::events::Timestamp;
    use palisade_proto::pki::Clock;
    use serde_json::json;

    use super::*;
    use crate::mgmt::audit::{ActorKind, AuditChannel, AuthMethod};
    use crate::mgmt::auth::Argon2Params;
    use crate::mgmt::groups::{GroupKind, Platform};
    use crate::mgmt::rbac::PermSet;
    use crate::token::MemoryTokenStore;

    /// A wall clock the test moves by hand.
    #[derive(Debug, Default)]
    struct SimClock(AtomicI64);

    impl SimClock {
        fn set_secs(&self, secs: i64) {
            self.0.store(secs * 1_000_000, Ordering::SeqCst);
        }
    }

    impl Clock for SimClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_unix_micros(self.0.load(Ordering::SeqCst)).unwrap()
        }
    }

    fn principal(state: &MgmtState) -> Principal {
        let tid = state.root_tenant_id.to_string();
        Principal {
            id: "tester".to_owned(),
            username: "tester".to_owned(),
            display_name: "Tester".to_owned(),
            home_tenant: tid.clone(),
            acting_tenant: tid,
            on_behalf_of_tenant: None,
            auth_method: AuthMethod::Token,
            actor_kind: ActorKind::ApiClient,
            channel: AuditChannel::Api,
            session_id: None,
            token_id: None,
            auth_time_secs: 0,
            is_cookie_auth: false,
            is_instance_operator: false,
            permissions: PermSet::all(),
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "test".to_owned(),
        }
    }

    fn computer(
        state: &MgmtState,
        tid: &str,
        group: &str,
        host: &str,
        mode: EnforcementMode,
    ) -> ManagedComputer {
        ManagedComputer {
            id: state.next_id().to_string(),
            tenant_id: tid.to_owned(),
            primary_group_id: group.to_owned(),
            additional_group_ids: Vec::new(),
            hostname: host.to_owned(),
            domain: "corp.example".to_owned(),
            ou: "OU=Lab".to_owned(),
            machine_type: "workstation".to_owned(),
            os_build: 26100,
            os_edition: "Windows 11 Enterprise".to_owned(),
            agent_version: "1.2.0".to_owned(),
            ip_address: "10.0.0.5".to_owned(),
            tags: Vec::new(),
            assignment_locked: false,
            assignment_reason: "manual".to_owned(),
            desired_revisions: BTreeMap::new(),
            applied_revisions: BTreeMap::new(),
            mode,
            disabled: false,
            hardware_serial: None,
            device: None,
            hardware_uuid: None,
        }
    }

    fn would_block(state: &MgmtState, tid: &str, host: &str, at_secs: i64, file: &str) {
        let mut evt = serde_json::Map::new();
        evt.insert("id".to_owned(), json!(state.next_id().to_string()));
        evt.insert(
            "occurred_at".to_owned(),
            json!(jiff::Timestamp::from_second(at_secs).unwrap().to_string()),
        );
        evt.insert("computer".to_owned(), json!(host));
        evt.insert("decision".to_owned(), json!("block"));
        evt.insert("mode".to_owned(), json!("audit"));
        evt.insert("sha256".to_owned(), json!(file));
        state.events.ingest(tid, evt);
    }

    #[test]
    fn lab_group_readiness_turns_green_after_seven_quiet_days() {
        let clock = Arc::new(SimClock::default());
        // 2026-12-01T12:00:00Z
        let start = 1_796_126_400;
        clock.set_secs(start);
        let state = MgmtState::new(
            Argon2Params::for_tests(),
            Arc::new(MemoryTokenStore::default()),
            None,
            None,
            clock.clone(),
        );
        let tid = state.root_tenant_id.to_string();
        let lab = state
            .groups
            .create_group(
                state.next_id(),
                tid.clone(),
                None,
                "Lab".to_owned(),
                "Audit pilot".to_owned(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        state.groups.upsert_computer(computer(
            &state,
            &tid,
            &lab.id,
            "LAB-01",
            EnforcementMode::Audit,
        ));
        state.groups.upsert_computer(computer(
            &state,
            &tid,
            "elsewhere",
            "WS-ENF",
            EnforcementMode::Enforce,
        ));
        // A noisy first day: three distinct unapproved files.
        for f in ["a", "b", "c"] {
            would_block(&state, &tid, "LAB-01", start + 60, f);
        }
        // Noise on another group's host never counts against the lab.
        for i in 0..300 {
            would_block(&state, &tid, "WS-ENF", start + DAY + i, "z");
        }

        let p = principal(&state);
        let t = ReadinessThresholds::default();
        for day in 1..=7 {
            clock.set_secs(start + day * DAY);
            let view = build_readiness(&state, &p, t);
            assert_eq!(view.rows.len(), 1, "only audit-mode groups are listed");
            let row = &view.rows[0];
            assert_eq!(row.name, "Lab");
            assert_eq!(row.computers, 1);
            let v = evaluate_readiness(row, view.today_epoch_day, t);
            assert!(!v.ready, "day {day} should not be ready yet");
            assert_eq!(i64::from(v.quiet_days), day - 1);
        }
        clock.set_secs(start + 8 * DAY);
        let view = build_readiness(&state, &p, t);
        let v = evaluate_readiness(&view.rows[0], view.today_epoch_day, t);
        assert!(v.ready, "seven quiet days make the lab ready");
        assert_eq!(v.days_in_audit, 8);

        // A noisy day resets the streak.
        would_block(&state, &tid, "LAB-01", start + 8 * DAY + 60, "d");
        would_block(&state, &tid, "LAB-01", start + 8 * DAY + 61, "e");
        would_block(&state, &tid, "LAB-01", start + 8 * DAY + 62, "f");
        clock.set_secs(start + 9 * DAY);
        let view = build_readiness(&state, &p, t);
        let v = evaluate_readiness(&view.rows[0], view.today_epoch_day, t);
        assert!(!v.ready);
        assert_eq!(v.quiet_days, 0);

        // The executive summary counts the group and the posture page sees
        // a partially enforced workstation fleet.
        let exec = build_executive(&state, &p);
        assert_eq!(exec.groups_in_audit, 1);
        assert_eq!(exec.groups_ready, 0);
        assert_eq!(exec.enforced_pct(), 50);
        assert!(exec.would_block_events >= 6);
        let e8 = build_e8(&state, &p);
        let ism_0843 = &e8.strategies[0].controls[0];
        assert_eq!(ism_0843.ism_id, "ISM-0843");
        assert_eq!(ism_0843.outcome, ControlOutcome::NotEffective);
        assert!(ism_0843.evidence_href.starts_with("/computers?q="));
        assert_eq!(e8.strategies[0].achieved_ml(), 0);
    }

    #[test]
    fn events_are_classified_by_decision_and_mode() {
        let ev = |d: &str, m: &str| {
            json!({"occurred_at": "2026-12-01T00:00:00Z", "decision": d, "mode": m,
                   "computer": "WS-1", "sha256": "ab"})
        };
        assert_eq!(
            classify_event(&ev("block", "enforce")).unwrap().kind,
            EventKind::Blocked
        );
        assert_eq!(
            classify_event(&ev("block", "audit")).unwrap().kind,
            EventKind::WouldBlock
        );
        assert_eq!(
            classify_event(&ev("audited", "")).unwrap().kind,
            EventKind::WouldBlock
        );
        assert_eq!(
            classify_event(&ev("allow", "enforce")).unwrap().kind,
            EventKind::Allowed
        );
        let mut refused_removal = ev("block", "enforce");
        refused_removal["event_type"] = json!("agent.tamper");
        assert_eq!(
            classify_event(&refused_removal).unwrap().kind,
            EventKind::Allowed
        );
        assert!(classify_event(&json!({"decision": "block"})).is_none());
        let numeric = json!({"occurred_at": 86_400, "decision": "block"});
        assert_eq!(classify_event(&numeric).unwrap().at_secs, 86_400);
    }

    #[test]
    fn uuid7_creation_time_is_read_from_the_id() {
        let id = crate::mgmt::api::new_uuid7(1_700_000_000_123).to_string();
        assert_eq!(uuid7_unix_secs(&id), Some(1_700_000_000));
        assert_eq!(uuid7_unix_secs("default"), None);
    }

    #[test]
    fn thresholds_parse_from_the_query_with_defaults() {
        let mut q = BTreeMap::new();
        assert_eq!(thresholds_from_query(&q), ReadinessThresholds::default());
        q.insert("window".to_owned(), "14".to_owned());
        q.insert("max_new".to_owned(), "x".to_owned());
        q.insert("max_block".to_owned(), "50".to_owned());
        let t = thresholds_from_query(&q);
        assert_eq!(t.window_days, 14);
        assert_eq!(t.max_unapproved_per_day, 2);
        assert_eq!(t.max_would_block_per_day, 50);
        q.insert("window".to_owned(), "999".to_owned());
        assert_eq!(thresholds_from_query(&q).window_days, 30);
    }
}
