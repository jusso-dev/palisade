//! Compiling and evaluating a host firewall policy (#177).
//!
//! [`CompiledFirewall::compile`] parses ports and endpoints once and
//! resolves tags and objects through a [`NetLibrary`]; the agent compiles
//! again when a tag or object changes. [`CompiledFirewall::decide`] then
//! decides one flow: rules in priority order (ties in written order), then
//! the default-deny rules, and the first that matches decides.
//!
//! A rule whose schedule cannot be evaluated is treated as the crate treats
//! any schedule read without trusted time: a permit is not in force, a deny
//! is. An endpoint that does not parse, or a tag or object the library does
//! not know, matches nothing; [`lint_policy`] reports both.

use std::collections::HashSet;
use std::net::IpAddr;

use jiff::tz::TimeZone;

use crate::model::TimeZoneBasis;
use crate::native::simulate::wildcard_match_ci;
use crate::netapp::dest::{fold_host, parse_block};
use crate::netapp::{ConnDirection, ConnProtocol, NetLibrary, PortSet};
use crate::ops::net::{IpRange, parse_ip};
use crate::scope::CompiledSchedule;

use super::model::{
    Direction, Endpoint, EndpointKind, FirewallAction, FirewallMode, FirewallProtocol,
    FirewallRule, HostFirewallPolicy, limits,
};
use super::tags::{CompiledTag, DomainPattern};
use super::{FwDiagnostic, FwSeverity};

/// A source a keyword request has authorised, until `expires_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeywordGrant {
    /// The keyword's ID, as rules name it.
    pub keyword_id: String,
    /// The authorised source address.
    pub source: IpAddr,
    /// When the grant lapses (Unix seconds).
    pub expires_at: i64,
}

/// What the agent knows at decision time.
#[derive(Clone, Copy, Debug)]
pub struct FirewallFacts<'a> {
    /// Trusted time, in Unix seconds, or `None` when the agent has none.
    pub now: Option<i64>,
    /// The device's time zone, for schedules.
    pub tz: &'a TimeZone,
    /// The live keyword grants.
    pub keyword_grants: &'a [KeywordGrant],
}

/// One flow to decide.
#[derive(Clone, Copy, Debug)]
pub struct FlowRequest<'a> {
    /// Which way it goes.
    pub direction: Direction,
    /// The transport.
    pub protocol: ConnProtocol,
    /// The device's address.
    pub local_ip: IpAddr,
    /// The device's port.
    pub local_port: u16,
    /// The other end's address.
    pub remote_ip: IpAddr,
    /// The other end's port.
    pub remote_port: u16,
    /// The folded host names the other end is known by.
    pub remote_names: &'a [String],
    /// The image path of the process, if known.
    pub process_path: Option<&'a str>,
    /// The image path of its parent, if known.
    pub parent_process_path: Option<&'a str>,
}

impl From<ConnDirection> for Direction {
    fn from(d: ConnDirection) -> Self {
        match d {
            ConnDirection::Inbound => Self::Inbound,
            ConnDirection::Outbound => Self::Outbound,
        }
    }
}

/// What the firewall says about a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FwVerdict {
    /// A rule permits it.
    Permit,
    /// A rule denies it.
    Deny,
    /// No rule matched, or the policy is not in force: the flow passes.
    NotGoverned,
}

/// A decision, with what the agent needs to act and report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwDecision {
    /// What the matching rule said.
    pub verdict: FwVerdict,
    /// The matching rule's ID.
    pub rule_id: Option<String>,
    /// The mode the direction is in.
    pub mode: FirewallMode,
    /// Whether the rule asks for every decision to be reported.
    pub log: bool,
}

impl FwDecision {
    /// Whether the flow is blocked: denied in an enforcing direction.
    #[must_use]
    pub fn blocked(&self) -> bool {
        self.verdict == FwVerdict::Deny && self.mode == FirewallMode::Enforce
    }

    /// Whether a monitoring direction would have blocked the flow.
    #[must_use]
    pub fn would_block(&self) -> bool {
        self.verdict == FwVerdict::Deny && self.mode == FirewallMode::Monitor
    }

    /// The event the decision is reported as, if any: denials always (the
    /// agent samples them), permits only for logged rules.
    #[must_use]
    pub fn event_name(&self) -> Option<&'static str> {
        match self.verdict {
            FwVerdict::Deny => Some(super::event_names::HOST_DENIED),
            FwVerdict::Permit if self.log => Some(super::event_names::HOST_PERMITTED),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
enum CEndpoint {
    Any,
    Ranges(Vec<IpRange>),
    Tag(CompiledTag),
    Domain(DomainPattern),
    Keyword(String),
    Nothing,
}

impl CEndpoint {
    fn compile(e: &Endpoint, library: &dyn NetLibrary) -> Self {
        match e.kind {
            EndpointKind::Any => Self::Any,
            EndpointKind::Ip | EndpointKind::Cidr | EndpointKind::Range => {
                parse_endpoint_block(e).map_or(Self::Nothing, |r| Self::Ranges(vec![r]))
            }
            EndpointKind::Tag => library
                .tag(&e.value)
                .map_or(Self::Nothing, |m| Self::Tag(CompiledTag::compile(&m))),
            EndpointKind::Object => library.object(&e.value).map_or(Self::Nothing, |m| {
                Self::Ranges(m.iter().filter_map(|a| parse_block(a).ok()).collect())
            }),
            EndpointKind::Domain => {
                DomainPattern::parse(&e.value).map_or(Self::Nothing, Self::Domain)
            }
            EndpointKind::Keyword => Self::Keyword(e.value.clone()),
        }
    }

    fn matches(&self, ip: IpAddr, names: &[String], grants: &[KeywordGrant], now: i64) -> bool {
        match self {
            Self::Any => true,
            Self::Ranges(rs) => rs.iter().any(|r| r.contains(ip)),
            Self::Tag(t) => t.contains_ip(ip) || t.contains_name(names),
            Self::Domain(d) => names.iter().any(|n| d.matches(n)),
            Self::Keyword(id) => grants
                .iter()
                .any(|g| &g.keyword_id == id && g.source == ip && now < g.expires_at),
            Self::Nothing => false,
        }
    }
}

fn parse_endpoint_block(e: &Endpoint) -> Result<IpRange, String> {
    let v = e.value.trim();
    match e.kind {
        EndpointKind::Ip => parse_ip(v)
            .and_then(|ip| IpRange::new(ip, ip))
            .ok_or_else(|| format!("`{v}` is not an IP address")),
        EndpointKind::Cidr => IpRange::parse_cidr(v),
        _ => IpRange::parse_range(v),
    }
}

#[derive(Clone, Debug)]
struct CRule {
    id: String,
    action: FirewallAction,
    direction: Direction,
    protocol: FirewallProtocol,
    local_ports: Option<PortSet>,
    remote_ports: Option<PortSet>,
    source: CEndpoint,
    destination: CEndpoint,
    process_path: Option<String>,
    parent_process_path: Option<String>,
    schedule: Option<CompiledSchedule>,
    expires_at: Option<i64>,
    log: bool,
    /// A port list did not parse: the rule never matches.
    broken: bool,
}

impl CRule {
    fn compile(r: &FirewallRule, library: &dyn NetLibrary) -> Self {
        let ports = |p: &Option<String>| p.as_deref().map(PortSet::parse).transpose();
        let (local_ports, remote_ports, broken) =
            match (ports(&r.local_ports), ports(&r.remote_ports)) {
                (Ok(l), Ok(rm)) => (l, rm, false),
                _ => (None, None, true),
            };
        Self {
            id: r.id.clone(),
            action: r.action,
            direction: r.direction,
            protocol: r.protocol,
            local_ports,
            remote_ports,
            source: CEndpoint::compile(&r.source, library),
            destination: CEndpoint::compile(&r.destination, library),
            process_path: r.process_path.clone(),
            parent_process_path: r.parent_process_path.clone(),
            schedule: r
                .schedule
                .as_ref()
                .map(|s| CompiledSchedule::compile(s, TimeZoneBasis::DeviceLocal)),
            expires_at: r.expires_at.map(|t| t.0),
            log: r.log,
            broken,
        }
    }

    /// Whether the rule is in force, failing closed: without trusted time
    /// or with a schedule that cannot be read, only denies are.
    fn in_force(&self, facts: &FirewallFacts<'_>) -> bool {
        let restricting = self.action == FirewallAction::Deny;
        let Some(now) = facts.now else {
            return restricting;
        };
        if self.expires_at.is_some_and(|t| now >= t) {
            return false;
        }
        match &self.schedule {
            None => true,
            Some(s) => s.is_active(now, facts.tz).unwrap_or(restricting),
        }
    }

    fn matches(&self, flow: &FlowRequest<'_>, facts: &FirewallFacts<'_>) -> bool {
        if self.broken
            || self.direction != flow.direction
            || !protocol_matches(self.protocol, flow.protocol)
        {
            return false;
        }
        if flow.protocol == ConnProtocol::Icmp {
            if self.local_ports.is_some() || self.remote_ports.is_some() {
                return false;
            }
        } else {
            let port_ok =
                |set: &Option<PortSet>, p: u16| set.as_ref().is_none_or(|s| s.contains(p));
            if !port_ok(&self.local_ports, flow.local_port)
                || !port_ok(&self.remote_ports, flow.remote_port)
            {
                return false;
            }
        }
        let path_ok = |pattern: &Option<String>, path: Option<&str>| match pattern {
            None => true,
            Some(p) => path.is_some_and(|path| wildcard_match_ci(p, path)),
        };
        if !path_ok(&self.process_path, flow.process_path)
            || !path_ok(&self.parent_process_path, flow.parent_process_path)
        {
            return false;
        }
        let now = facts.now.unwrap_or(i64::MIN);
        let grants = facts.keyword_grants;
        let (remote, local) = match flow.direction {
            Direction::Inbound => (&self.source, &self.destination),
            Direction::Outbound => (&self.destination, &self.source),
        };
        remote.matches(flow.remote_ip, flow.remote_names, grants, now)
            && local.matches(flow.local_ip, &[], &[], now)
            && self.in_force(facts)
    }
}

const fn protocol_matches(rule: FirewallProtocol, flow: ConnProtocol) -> bool {
    matches!(
        (rule, flow),
        (FirewallProtocol::Any, _)
            | (
                FirewallProtocol::Tcp | FirewallProtocol::Both,
                ConnProtocol::Tcp
            )
            | (
                FirewallProtocol::Udp | FirewallProtocol::Both,
                ConnProtocol::Udp
            )
            | (FirewallProtocol::Icmp, ConnProtocol::Icmp)
    )
}

/// A policy ready to decide flows.
#[derive(Clone, Debug)]
pub struct CompiledFirewall {
    policy: HostFirewallPolicy,
    /// Ordinary rules by priority, then default denies.
    rules: Vec<CRule>,
    schedule: Option<CompiledSchedule>,
}

impl CompiledFirewall {
    /// Compiles a policy, resolving tags and objects through `library`.
    #[must_use]
    pub fn compile(policy: &HostFirewallPolicy, library: &dyn NetLibrary) -> Self {
        let mut order: Vec<&FirewallRule> = policy.rules.iter().filter(|r| r.enabled).collect();
        // Stable: equal keys keep the written order.
        order.sort_by_key(|r| (r.default_deny, r.priority));
        Self {
            policy: policy.clone(),
            rules: order
                .into_iter()
                .map(|r| CRule::compile(r, library))
                .collect(),
            schedule: policy
                .schedule
                .as_ref()
                .map(|s| CompiledSchedule::compile(s, TimeZoneBasis::DeviceLocal)),
        }
    }

    /// The policy this was compiled from.
    #[must_use]
    pub const fn policy(&self) -> &HostFirewallPolicy {
        &self.policy
    }

    /// The rule IDs in evaluation order.
    #[must_use]
    pub fn order(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.id.as_str()).collect()
    }

    /// Whether the policy itself is in force. Without trusted time, it is
    /// (its denies then still apply; its permits do not).
    fn in_force(&self, facts: &FirewallFacts<'_>) -> bool {
        let Some(now) = facts.now else {
            return true;
        };
        if self.policy.expires_at.is_some_and(|t| now >= t.0) {
            return false;
        }
        self.schedule
            .as_ref()
            .is_none_or(|s| s.is_active(now, facts.tz).unwrap_or(true))
    }

    /// Decides one flow.
    #[must_use]
    pub fn decide(&self, flow: &FlowRequest<'_>, facts: &FirewallFacts<'_>) -> FwDecision {
        let mode = self
            .policy
            .effective_mode(flow.direction, facts.now.unwrap_or(i64::MIN));
        if !self.in_force(facts) {
            return FwDecision {
                verdict: FwVerdict::NotGoverned,
                rule_id: None,
                mode,
                log: false,
            };
        }
        match self.rules.iter().find(|r| r.matches(flow, facts)) {
            Some(r) => FwDecision {
                verdict: match r.action {
                    FirewallAction::Permit => FwVerdict::Permit,
                    FirewallAction::Deny => FwVerdict::Deny,
                },
                rule_id: Some(r.id.clone()),
                mode,
                log: r.log,
            },
            None => FwDecision {
                verdict: FwVerdict::NotGoverned,
                rule_id: None,
                mode,
                log: false,
            },
        }
    }
}

/// Checks a policy as the console receives it. `now` (Unix seconds) is used
/// to flag expired rules and to decide whether a direction has a default
/// deny in force.
#[must_use]
pub fn lint_policy(policy: &HostFirewallPolicy, now: i64) -> Vec<FwDiagnostic> {
    let mut out = Vec::new();
    if policy.rules.len() > limits::MAX_RULES {
        out.push(FwDiagnostic::error(
            None,
            "too_many_rules",
            format!("more than {} rules", limits::MAX_RULES),
        ));
    }
    let mut ids = HashSet::new();
    for (i, r) in policy.rules.iter().enumerate() {
        lint_rule(i, r, now, &mut ids, &mut out);
    }
    for d in Direction::ALL {
        if policy.default_denies(d, now).next().is_none() {
            let note = if policy.mode == FirewallMode::Enforce {
                "; the direction stays monitor-only"
            } else {
                ""
            };
            out.push(FwDiagnostic::warning(
                None,
                "no_default_deny",
                format!("no default-deny rule for {} traffic{note}", d.as_str()),
            ));
        }
    }
    out
}

fn lint_rule(
    i: usize,
    r: &FirewallRule,
    now: i64,
    ids: &mut HashSet<String>,
    out: &mut Vec<FwDiagnostic>,
) {
    let mut err = |code, msg: String| out.push(FwDiagnostic::error(Some(i), code, msg));
    if r.id.trim().is_empty() {
        err("rule_id", "a rule needs an ID".to_owned());
    } else if !ids.insert(r.id.clone()) {
        err(
            "duplicate_id",
            format!("rule ID `{}` is used more than once", r.id),
        );
    }
    for (label, ports) in [
        ("local_ports", &r.local_ports),
        ("remote_ports", &r.remote_ports),
    ] {
        if let Some(Err(e)) = ports.as_deref().map(PortSet::parse) {
            err("ports", format!("{label}: {e}"));
        }
    }
    for (label, e) in [("source", &r.source), ("destination", &r.destination)] {
        if let Some(msg) = endpoint_problem(e) {
            err("endpoint", format!("{label}: {msg}"));
        }
    }
    let keyword_ok = r.direction == Direction::Inbound
        && r.action == FirewallAction::Permit
        && r.destination.kind != EndpointKind::Keyword;
    if (r.source.kind == EndpointKind::Keyword || r.destination.kind == EndpointKind::Keyword)
        && !keyword_ok
    {
        err(
            "keyword_inbound",
            "a keyword endpoint can only be the source of an inbound permit".to_owned(),
        );
    }
    if r.default_deny && r.action != FirewallAction::Deny {
        err(
            "default_deny_action",
            "a default-deny rule must deny".to_owned(),
        );
    }
    for (label, p) in [
        ("process_path", &r.process_path),
        ("parent_process_path", &r.parent_process_path),
    ] {
        if p.as_ref()
            .is_some_and(|p| p.trim().is_empty() || p.chars().count() > limits::MAX_VALUE_CHARS)
        {
            err(
                "process_path",
                format!(
                    "{label} must be 1 to {} characters",
                    limits::MAX_VALUE_CHARS
                ),
            );
        }
    }
    if r.protocol == FirewallProtocol::Icmp && (r.local_ports.is_some() || r.remote_ports.is_some())
    {
        out.push(FwDiagnostic::warning(
            Some(i),
            "icmp_ports",
            "ICMP has no ports; rules with port lists do not match ICMP".to_owned(),
        ));
    }
    if r.expires_at.is_some_and(|t| now >= t.0) {
        out.push(FwDiagnostic::warning(
            Some(i),
            "expired",
            format!("rule `{}` has expired and never matches", r.id),
        ));
    }
}

fn endpoint_problem(e: &Endpoint) -> Option<String> {
    let v = e.value.trim();
    if v.chars().count() > limits::MAX_VALUE_CHARS {
        return Some(format!(
            "longer than {} characters",
            limits::MAX_VALUE_CHARS
        ));
    }
    match e.kind {
        EndpointKind::Any => (!v.is_empty()).then(|| "`any` takes no value".to_owned()),
        EndpointKind::Ip | EndpointKind::Cidr | EndpointKind::Range => {
            parse_endpoint_block(e).err()
        }
        EndpointKind::Domain => DomainPattern::parse(v).err(),
        EndpointKind::Tag | EndpointKind::Object | EndpointKind::Keyword => {
            v.is_empty().then(|| "a name or ID is required".to_owned())
        }
    }
}

/// Whether any finding is an error.
#[must_use]
pub fn has_errors(diags: &[FwDiagnostic]) -> bool {
    diags.iter().any(|d| d.severity == FwSeverity::Error)
}

/// Folds a host name for [`FlowRequest::remote_names`].
#[must_use]
pub fn fold_name(name: &str) -> String {
    fold_host(name)
}
