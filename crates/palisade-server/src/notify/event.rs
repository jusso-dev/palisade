//! The events the notification centre routes (#205).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The kinds of event a rule can route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// An approval request was created (E11).
    ApprovalRequested,
    /// An approval request was decided.
    ApprovalDecided,
    /// An approval request passed its SLA without a decision.
    ApprovalEscalated,
    /// An alert fired.
    Alert,
    /// An agent has not checked in for longer than its threshold.
    AgentOffline,
    /// An outbound integration failed.
    IntegrationFailure,
    /// A scheduled report was delivered (#214).
    ReportDelivered,
    /// A digest of messages held back by rate limits or a digest rule.
    Digest,
    /// A test send from the console.
    Test,
}

impl EventType {
    /// The stable snake-case name used in templates and storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApprovalRequested => "approval_requested",
            Self::ApprovalDecided => "approval_decided",
            Self::ApprovalEscalated => "approval_escalated",
            Self::Alert => "alert",
            Self::AgentOffline => "agent_offline",
            Self::IntegrationFailure => "integration_failure",
            Self::ReportDelivered => "report_delivered",
            Self::Digest => "digest",
            Self::Test => "test",
        }
    }
}

/// Alert severity, ordered from least to most severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// The stable lower-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The card colour for this severity, as a `#rrggbb` string.
    #[must_use]
    pub const fn colour(self) -> &'static str {
        match self {
            Self::Info => "#2f6fdf",
            Self::Low => "#3a8a3a",
            Self::Medium => "#c98a00",
            Self::High => "#d4570a",
            Self::Critical => "#c0262d",
        }
    }
}

/// One event to notify about. `fields` holds the canonical event fields
/// (for example `host.name`, `file.name`, `process.cmdline`) that templates
/// may reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationEvent {
    /// A stable event id, used to deduplicate outbox entries.
    pub id: String,
    /// The event type.
    pub event_type: EventType,
    /// The severity, for alerts and failures.
    pub severity: Option<Severity>,
    /// The owning tenant.
    pub tenant_id: String,
    /// The host group the event belongs to, if any.
    pub host_group_id: Option<String>,
    /// The host the event belongs to, if any.
    pub host_id: Option<String>,
    /// The approval request this event is about, if any.
    pub request_id: Option<String>,
    /// The id of the alert rule that fired, for per-alert-rule send limits.
    pub alert_rule_id: Option<String>,
    /// When the event happened, in seconds since the epoch.
    pub occurred_at_secs: i64,
    /// Canonical event fields for templates.
    pub fields: BTreeMap<String, String>,
}

impl NotificationEvent {
    /// A new event with no scope beyond the tenant and no fields.
    pub fn new(
        id: impl Into<String>,
        event_type: EventType,
        tenant_id: impl Into<String>,
        occurred_at_secs: i64,
    ) -> Self {
        Self {
            id: id.into(),
            event_type,
            severity: None,
            tenant_id: tenant_id.into(),
            host_group_id: None,
            host_id: None,
            request_id: None,
            alert_rule_id: None,
            occurred_at_secs,
            fields: BTreeMap::new(),
        }
    }

    /// Sets a canonical field.
    #[must_use]
    pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }

    /// Sets the severity.
    #[must_use]
    pub const fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    /// Sets the host group and host.
    #[must_use]
    pub fn on_host(mut self, group: Option<&str>, host: Option<&str>) -> Self {
        self.host_group_id = group.map(str::to_owned);
        self.host_id = host.map(str::to_owned);
        self
    }

    /// Sets the approval request id.
    #[must_use]
    pub fn for_request(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_order_from_info_to_critical() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn event_types_serialise_as_their_stable_names() {
        for t in [
            EventType::ApprovalRequested,
            EventType::ApprovalDecided,
            EventType::Alert,
            EventType::Digest,
        ] {
            let json = serde_json::to_string(&t).unwrap();
            assert_eq!(json, format!("\"{}\"", t.as_str()));
        }
    }
}
