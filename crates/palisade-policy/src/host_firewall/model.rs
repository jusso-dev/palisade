//! The host firewall policy as written (#177).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::Timestamp;
use crate::scope::Schedule;

/// Limits on a host firewall policy, used by the lint.
pub mod limits {
    /// Most rules in one policy.
    pub const MAX_RULES: usize = 4096;
    /// Longest endpoint value, path or name, in characters.
    pub const MAX_VALUE_CHARS: usize = 1024;
}

/// Whether the policy's decisions take effect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Decide and report, but let everything through.
    #[default]
    Monitor,
    /// Decisions take effect. A direction without a default-deny rule is
    /// still monitored ([`HostFirewallPolicy::effective_mode`]).
    Enforce,
}

/// Which way a rule's traffic flows, from the device's point of view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Connections the device accepts.
    Inbound,
    /// Connections the device makes.
    Outbound,
}

impl Direction {
    /// Both directions, inbound first.
    pub const ALL: [Self; 2] = [Self::Inbound, Self::Outbound];

    /// The name, as diagnostics and events carry it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

/// What a rule does with matching traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    /// Let it through.
    Permit,
    /// Block it.
    Deny,
}

/// The transport a rule matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProtocol {
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
    /// TCP and UDP.
    Both,
    /// ICMP and ICMPv6 only. Ports do not apply.
    Icmp,
    /// Every transport.
    #[default]
    Any,
}

/// How an endpoint's `value` is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    /// One IPv4 or IPv6 address.
    Ip,
    /// A block, such as `10.0.0.0/8` or `fd00::/8`.
    Cidr,
    /// An inclusive range, such as `192.168.1.10-20`.
    Range,
    /// A server-maintained list of addresses, blocks and domains, by name.
    Tag,
    /// Sources a keyword request has authorised, by keyword ID. Inbound
    /// sources only.
    Keyword,
    /// A dynamic group of managed devices' live addresses, by object ID.
    Object,
    /// A host name, exact or `*.example.com`.
    Domain,
    /// Every address.
    #[default]
    Any,
}

/// The source or destination of a rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    /// How `value` is read.
    pub kind: EndpointKind,
    /// The address, block, range, name or ID. Empty for `any`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[schemars(length(max = 1024))]
    pub value: String,
}

impl Endpoint {
    /// Every address.
    #[must_use]
    pub fn any() -> Self {
        Self::default()
    }

    /// An endpoint of `kind` with `value`.
    #[must_use]
    pub fn new(kind: EndpointKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }
}

/// One rule of a host firewall policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    /// A stable ID, unique in the policy, carried in decisions and events.
    #[schemars(length(min = 1, max = 128))]
    pub id: String,
    /// A display name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Disabled rules are kept, but never match.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Which way the traffic flows.
    pub direction: Direction,
    /// What to do with it.
    pub action: FirewallAction,
    /// Lower numbers are evaluated first. Ties keep the written order.
    #[serde(default)]
    pub priority: i32,
    /// The transport.
    #[serde(default)]
    pub protocol: FirewallProtocol,
    /// The device's ports, such as `3389` or `web, 8000-8010`. Unset means
    /// every port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ports: Option<String>,
    /// The other end's ports. Unset means every port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ports: Option<String>,
    /// Where the traffic comes from: the other end inbound, the device
    /// outbound.
    #[serde(default)]
    pub source: Endpoint,
    /// Where it goes: the device inbound, the other end outbound.
    #[serde(default)]
    pub destination: Endpoint,
    /// Only traffic of processes whose image path matches (`*` and `?`
    /// wildcards, case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    /// Only traffic of processes whose parent's image path matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_path: Option<String>,
    /// When the rule is in force. Unset means always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// The rule is absent from this instant on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Report every decision the rule makes.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub log: bool,
    /// This rule is a default for its direction: it is tried after every
    /// other rule, whatever its priority, and denies what it matches
    /// (usually everything). Its presence moves the direction out of
    /// monitor-only.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub default_deny: bool,
}

/// Which devices a policy applies to. Empty lists mean the whole tenant.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallScope {
    /// Computer group IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Device IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
}

/// A centrally managed host firewall policy (#177).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostFirewallPolicy {
    /// A stable ID.
    #[schemars(length(min = 1, max = 128))]
    pub id: String,
    /// A display name.
    pub name: String,
    /// Whether decisions take effect.
    #[serde(default)]
    pub mode: FirewallMode,
    /// The rules.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub rules: Vec<FirewallRule>,
    /// Which devices it applies to.
    #[serde(default)]
    pub scope: FirewallScope,
    /// When the policy is in force. Unset means always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// The policy is absent from this instant on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Whether the agent may change the OS firewall's profiles. Off by
    /// default: Palisade installs its rules in its own sublayer and only
    /// reports the OS firewall's state.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub manage_os_firewall: bool,
}

impl HostFirewallPolicy {
    /// The enabled default-deny rules of `direction` that have not expired
    /// at `now` (Unix seconds).
    pub fn default_denies(
        &self,
        direction: Direction,
        now: i64,
    ) -> impl Iterator<Item = &FirewallRule> {
        self.rules.iter().filter(move |r| {
            r.enabled
                && r.default_deny
                && r.direction == direction
                && r.action == FirewallAction::Deny
                && r.expires_at.is_none_or(|t| now < t.0)
        })
    }

    /// The mode the agent applies to `direction` at `now`: the written mode,
    /// downgraded to [`FirewallMode::Monitor`] until an enabled,
    /// unexpired default-deny rule for that direction exists.
    #[must_use]
    pub fn effective_mode(&self, direction: Direction, now: i64) -> FirewallMode {
        match self.mode {
            FirewallMode::Enforce if self.default_denies(direction, now).next().is_some() => {
                FirewallMode::Enforce
            }
            _ => FirewallMode::Monitor,
        }
    }
}

const fn default_true() -> bool {
    true
}
