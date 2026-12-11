//! The built-in detection pack (#201).
//!
//! Every rule ships **enabled in monitor mode**: it raises alerts with
//! `would_act = true` and runs no action until an administrator switches
//! it to active (or sets `auto_activate_at`). All of them are editable and
//! exportable like any other rule. IDs start with `builtin.`.

#![forbid(unsafe_code)]

use super::actions::{ActionSpec, AgentAction};
use super::model::{
    Aggregation, AlertRule, Duration, IncidentGrouping, RuleMode, RuleScope, Severity, Suppression,
    Threshold,
};

/// Agent check-in age (seconds) after which an agent counts as offline.
pub const DEFAULT_OFFLINE_SECS: u64 = 24 * 60 * 60;

fn rule(id: &str, name: &str, severity: Severity, description: &str, expr: &str) -> AlertRule {
    AlertRule {
        id: format!("builtin.{id}"),
        name: name.to_owned(),
        description: description.to_owned(),
        enabled: true,
        mode: RuleMode::Monitor,
        auto_activate_at: None,
        severity,
        scope: RuleScope::default(),
        match_expr: expr.to_owned(),
        aggregation: None,
        correlation: None,
        suppression: Suppression::default(),
        actions: vec![ActionSpec::Notify {
            channels: Vec::new(),
            template: None,
        }],
        threat_score_delta: None,
        incident_group_by: None,
        tags: vec!["builtin".to_owned()],
        owner: "palisade".to_owned(),
    }
}

fn dedup(mut r: AlertRule, key: &str, quiet_secs: u64) -> AlertRule {
    r.suppression = Suppression {
        dedup_key: key.to_owned(),
        quiet_period: Duration(quiet_secs),
    };
    r
}

fn tags(mut r: AlertRule, extra: &[&str]) -> AlertRule {
    r.tags.extend(extra.iter().map(|t| (*t).to_owned()));
    r
}

/// The twelve built-in rules, in monitor mode.
#[must_use]
pub fn builtin_rules() -> Vec<AlertRule> {
    let offline = DEFAULT_OFFLINE_SECS;
    let mut block_storm = rule(
        "block_storm",
        "Block storm on a host",
        Severity::High,
        "20 or more blocked events on one host within 5 minutes: a user or malware \
         repeatedly trying to run something the policy denies, or a bad policy push.",
        r#"outcome = "blocked""#,
    );
    block_storm.aggregation = Some(Aggregation {
        group_by: vec!["host.id".to_owned()],
        window: Duration(5 * 60),
        threshold: Threshold::Count { min: 20 },
    });
    block_storm.actions.push(ActionSpec::CreateTicket {
        connection: None,
        queue: None,
    });
    block_storm.threat_score_delta = Some(25.0);
    block_storm.incident_group_by = Some(IncidentGrouping::Host);

    let server_user_writable = tags(
        rule(
            "server_user_writable_block",
            "Execution from a user-writable path blocked on a server",
            Severity::High,
            "A server blocked an attempt to run code from a location ordinary users can \
             write to. Servers rarely do this legitimately (ISM-1906, ISM-1907).",
            r#"outcome = "blocked" AND file.user_writable_location = true AND host.os contains "server""#,
        ),
        &["server"],
    );

    let recommended_block = tags(
        rule(
            "recommended_blocklist_hit",
            "Recommended block list (LOLBin) hit",
            Severity::Medium,
            "A living-off-the-land binary on the recommended block list was blocked or \
             audited.",
            r#"labels.rule_tag in ["recommended_block", "recommended_blocklist"] OR policy.rule_name startswith "recommended_block""#,
        ),
        &["lolbin"],
    );

    let mut unsigned_server = tags(
        rule(
            "unsigned_allowed_on_server",
            "New unsigned binary allowed on a server",
            Severity::High,
            "An unsigned binary ran on a server because of an exception or a one-time \
             password (OTP) maintenance window.",
            r#"outcome = "allowed" AND host.os contains "server" AND NOT exists(file.signers.publisher) AND (labels.allowed_via in ["exception", "otp"] OR mode = "maintenance")"#,
        ),
        &["server"],
    );
    unsigned_server.threat_score_delta = Some(20.0);

    let mut agent = dedup(
        rule(
            "agent_tamper_or_offline",
            "Agent tamper attempt, stopped, or not checked in",
            Severity::High,
            "Someone tried to tamper with the agent, the agent stopped, or it has not \
             checked in for 24 hours (edit `agent.offline_secs` to change).",
            &format!(
                r#"event_type in ["agent.tamper", "agent.stopped", "tamper.policy.rollback_suspected", "boot.tamper.denied"] OR agent.offline_secs >= {offline}"#
            ),
        ),
        "{rule.id}:{host.id}:{event_type}",
        6 * 60 * 60,
    );
    agent.threat_score_delta = Some(50.0);
    agent.incident_group_by = Some(IncidentGrouping::Host);
    agent.actions.push(ActionSpec::RunAgentAction {
        action: AgentAction::CollectDiagnosticBundle,
    });

    let policy_weakened = rule(
        "policy_weakened_or_off_hours",
        "Policy switched to audit or disabled, or OTP outside business hours",
        Severity::Medium,
        "A policy moved to audit or disabled, or a maintenance/OTP window opened outside \
         07:00-19:00 UTC on a weekday.",
        r#"(event_type = "policy.mode_changed" AND (policy.mode in ["audit", "disabled"] OR mode in ["audit", "monitor"])) OR (event_type in ["otp.session.started", "maintenance.started"] AND (time.hour < 7 OR time.hour >= 19 OR time.weekday >= 6))"#,
    );

    let mut ransomware = tags(
        rule(
            "ransomware_canary_lure",
            "Ransomware, canary or credential lure detection",
            Severity::Critical,
            "Ransomware behaviour or a canary file was touched (#180), or a credential \
             lure was used (#181). Active mode isolates the host.",
            r#"event_type in ["credential.lure.used"] OR event_type startswith "ransomware." OR labels.detection in ["ransomware", "canary", "credential_lure"]"#,
        ),
        &["ransomware", "critical"],
    );
    ransomware.threat_score_delta = Some(200.0);
    ransomware.incident_group_by = Some(IncidentGrouping::Host);
    ransomware.actions.push(ActionSpec::IsolateHost);
    ransomware.actions.push(ActionSpec::CreateTicket {
        connection: None,
        queue: None,
    });

    let mut log_tamper = dedup(
        rule(
            "log_clear_audit_policy_admin_change",
            "Event-log clear, audit-policy change or local administrators change",
            Severity::High,
            "The security event log was cleared, the audit policy changed, or the local \
             administrators group membership changed.",
            r#"event_type in ["detection.log_cleared", "detection.audit_policy_changed", "privilege.admin_restored"] OR (event_type = "identity.local_group.changed" AND (labels.group_rid = "544" OR labels.group_name matches "(?i)^administrators$"))"#,
        ),
        "{rule.id}:{host.id}:{event_type}",
        60 * 60,
    );
    log_tamper.threat_score_delta = Some(40.0);
    log_tamper.incident_group_by = Some(IncidentGrouping::Host);

    let mut reputation = rule(
        "malicious_reputation_hit",
        "Reputation provider flags a fleet hash as malicious",
        Severity::High,
        "A reputation provider (#206) reports a file hash seen in the fleet as \
         malicious. Active mode proposes a blocklist rule for confirmation.",
        r#"reputation.verdict = "malicious""#,
    );
    reputation = dedup(reputation, "{rule.id}:{file.hashes.sha256}", 24 * 60 * 60);
    reputation.threat_score_delta = Some(100.0);
    reputation.actions.push(ActionSpec::BlockHash {
        require_confirmation: true,
    });

    let siem = dedup(
        rule(
            "siem_destination_failure",
            "SIEM destination backlog or delivery failure",
            Severity::Medium,
            "An event output destination (#198) is backing up or failing to deliver, so \
             events may be lost or late.",
            r#"event_type in ["integration.syslog.backlog", "integration.syslog.delivery_failed", "forward.backlog", "forward.delivery_failed"] OR destination.backlog_alert = true"#,
        ),
        "{rule.id}:{destination.name}",
        60 * 60,
    );

    let clock = dedup(
        rule(
            "clock_unsynced",
            "Host clock not synchronised",
            Severity::Low,
            "A host's clock is not synchronised, so its event times cannot be trusted \
             (ISM-0988).",
            r#"event_type = "agent.clock_unsynced" OR clock_synced = false"#,
        ),
        "{rule.id}:{host.id}",
        24 * 60 * 60,
    );

    let approval_sla = dedup(
        rule(
            "approval_sla_breach",
            "Approval request pending past its SLA",
            Severity::Medium,
            "An approval request has waited longer than its SLA without a decision.",
            r#"event_type in ["approval.escalated", "approval.sla_breached"]"#,
        ),
        "{rule.id}:{approval.request_id}",
        24 * 60 * 60,
    );

    vec![
        block_storm,
        server_user_writable,
        recommended_block,
        unsigned_server,
        agent,
        policy_weakened,
        ransomware,
        log_tamper,
        reputation,
        siem,
        clock,
        approval_sla,
    ]
}
