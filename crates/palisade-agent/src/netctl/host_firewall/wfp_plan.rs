//! The WFP filter plan: what the agent installs, as plain data (#177).
//!
//! The plan is pure: [`plan_policy`] and [`plan_isolation`] turn a policy or
//! an isolation request into [`WfpFilter`]s, and the Windows layer adds
//! them to the engine in one transaction. Keeping the plan separate lets
//! golden tests pin exactly which filters exist, at which layers, weights
//! and flags.
//!
//! # Coexistence with the OS firewall
//!
//! Every filter lives in Palisade's own provider and sublayer
//! ([`PROVIDER_KEY`], [`SUBLAYER_KEY`]) at [`SUBLAYER_WEIGHT`]. WFP
//! arbitrates between sublayers: a block in any sublayer wins over a permit
//! in another, so Palisade's denies hold whatever the OS firewall permits,
//! and the OS firewall's own blocks still apply. The OS firewall's profiles
//! are not changed unless the policy sets `manage_os_firewall`.
//!
//! # Isolation
//!
//! Isolation filters carry [`FLAG_PERSISTENT`] (they survive the agent
//! stopping or crashing) and [`FLAG_BOOTTIME`] (they are enforced from boot,
//! before the agent starts). Permits get a higher weight than the
//! catch-all blocks, so within the sublayer the allowlist wins.

use std::net::IpAddr;

use palisade_core::Guid;
use palisade_policy::host_firewall::{
    Direction, Endpoint, EndpointKind, FirewallAction, FirewallMode, FirewallProtocol,
    FirewallRule, HostFirewallPolicy,
};
use palisade_policy::netapp::PortSet;
use palisade_policy::ops::net::IpRange;

/// Palisade's WFP provider.
pub const PROVIDER_KEY: Guid = Guid::from_bytes([
    0x5a, 0x1d, 0x9c, 0x31, 0x7e, 0x02, 0x4b, 0x6f, 0x9a, 0x50, 0x3e, 0x1b, 0x77, 0x2c, 0x01, 0x77,
]);

/// Palisade's host firewall sublayer.
pub const SUBLAYER_KEY: Guid = Guid::from_bytes([
    0x5a, 0x1d, 0x9c, 0x31, 0x7e, 0x02, 0x4b, 0x6f, 0x9a, 0x50, 0x3e, 0x1b, 0x77, 0x2c, 0x01, 0x78,
]);

/// The sublayer's weight. Documented, so administrators running other WFP
/// products can reason about ordering: high, below the reserved maximum.
pub const SUBLAYER_WEIGHT: u16 = 0xF000;

/// `FWPM_FILTER_FLAG_PERSISTENT`: the filter survives the agent and a
/// reboot.
pub const FLAG_PERSISTENT: u32 = 0x0000_0001;
/// `FWPM_FILTER_FLAG_BOOTTIME`: the filter is enforced from boot.
pub const FLAG_BOOTTIME: u32 = 0x0000_0002;

/// The weight of isolation permits.
pub const ISOLATION_PERMIT_WEIGHT: u64 = 15;
/// The weight of isolation's catch-all blocks.
pub const ISOLATION_BLOCK_WEIGHT: u64 = 1;
/// The weight of a policy's default-deny filters, below every other rule.
pub const DEFAULT_DENY_WEIGHT: u64 = 0;

/// The ALE layers the plan uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum WfpLayer {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4`.
    AleAuthConnectV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6`.
    AleAuthConnectV6,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4`.
    AleAuthRecvAcceptV4,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6`.
    AleAuthRecvAcceptV6,
}

impl WfpLayer {
    /// The layer for a direction and family.
    #[must_use]
    pub const fn for_flow(direction: Direction, v6: bool) -> Self {
        match (direction, v6) {
            (Direction::Outbound, false) => Self::AleAuthConnectV4,
            (Direction::Outbound, true) => Self::AleAuthConnectV6,
            (Direction::Inbound, false) => Self::AleAuthRecvAcceptV4,
            (Direction::Inbound, true) => Self::AleAuthRecvAcceptV6,
        }
    }
}

/// What a filter does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WfpAction {
    /// `FWP_ACTION_PERMIT`.
    Permit,
    /// `FWP_ACTION_BLOCK`.
    Block,
    /// Callout for an inspection: the agent decides in user mode and
    /// reports (monitor mode, process conditions, domains and keywords).
    Inspect,
}

/// One filter condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WfpCondition {
    /// `FWPM_CONDITION_IP_PROTOCOL` equals.
    Protocol(u8),
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS` in the range.
    RemoteAddr(IpRange),
    /// `FWPM_CONDITION_IP_LOCAL_ADDRESS` in the range.
    LocalAddr(IpRange),
    /// `FWPM_CONDITION_IP_REMOTE_PORT` in the range.
    RemotePort(u16, u16),
    /// `FWPM_CONDITION_IP_LOCAL_PORT` in the range.
    LocalPort(u16, u16),
}

/// One filter to add.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfpFilter {
    /// A stable display name, `palisade/<origin>/<n>`.
    pub name: String,
    /// The layer.
    pub layer: WfpLayer,
    /// The weight within the sublayer.
    pub weight: u64,
    /// `FWPM_FILTER_FLAG_*`.
    pub flags: u32,
    /// What it does.
    pub action: WfpAction,
    /// All must hold. Conditions of the same field are OR-ed by WFP.
    pub conditions: Vec<WfpCondition>,
}

/// A transaction: the filters to add after clearing the sublayer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WfpPlan {
    /// The filters, in a stable order.
    pub filters: Vec<WfpFilter>,
}

impl WfpPlan {
    /// The filters that persist and enforce from boot.
    pub fn persistent(&self) -> impl Iterator<Item = &WfpFilter> {
        self.filters.iter().filter(|f| {
            f.flags & (FLAG_PERSISTENT | FLAG_BOOTTIME) == FLAG_PERSISTENT | FLAG_BOOTTIME
        })
    }
}

fn protocol_numbers(p: FirewallProtocol, v6: bool) -> &'static [Option<u8>] {
    match p {
        FirewallProtocol::Tcp => &[Some(6)],
        FirewallProtocol::Udp => &[Some(17)],
        FirewallProtocol::Both => &[Some(6), Some(17)],
        FirewallProtocol::Icmp if v6 => &[Some(58)],
        FirewallProtocol::Icmp => &[Some(1)],
        FirewallProtocol::Any => &[None],
    }
}

/// The address blocks an endpoint stands for in filters, or `None` when the
/// endpoint must be decided in user mode (domains, tags with domains,
/// keywords) or matches every address.
fn literal_blocks(e: &Endpoint) -> Result<Option<IpRange>, ()> {
    let v = e.value.trim();
    match e.kind {
        EndpointKind::Any => Ok(None),
        EndpointKind::Ip => palisade_policy::ops::net::parse_ip(v)
            .and_then(|ip| IpRange::new(ip, ip))
            .map(Some)
            .ok_or(()),
        EndpointKind::Cidr => IpRange::parse_cidr(v).map(Some).map_err(|_| ()),
        EndpointKind::Range => IpRange::parse_range(v).map(Some).map_err(|_| ()),
        EndpointKind::Tag | EndpointKind::Object | EndpointKind::Keyword | EndpointKind::Domain => {
            Err(())
        }
    }
}

const fn is_v6(r: &IpRange) -> bool {
    matches!(r.first(), IpAddr::V6(_))
}

/// Plans a policy's filters. Rules that only user mode can decide
/// (domains, tags, objects, keywords, process paths) and every rule of a
/// monitored direction become [`WfpAction::Inspect`] callouts; the rest
/// become static permits and blocks. A higher priority (lower number) gets
/// a higher weight, and default denies get [`DEFAULT_DENY_WEIGHT`].
#[must_use]
pub fn plan_policy(policy: &HostFirewallPolicy, now: i64) -> WfpPlan {
    let mut rules: Vec<(usize, &FirewallRule)> = policy
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled && r.expires_at.is_none_or(|t| now < t.0))
        .collect();
    rules.sort_by_key(|(i, r)| (r.default_deny, r.priority, *i));
    let ordinary = rules.iter().filter(|(_, r)| !r.default_deny).count();
    let mut plan = WfpPlan::default();
    for (rank, (_, rule)) in rules.iter().enumerate() {
        let weight = if rule.default_deny {
            DEFAULT_DENY_WEIGHT
        } else {
            // Rank 0 is the highest priority; keep every rule above 0.
            u64::try_from(ordinary - rank).unwrap_or(u64::MAX)
        };
        let mode = policy.effective_mode(rule.direction, now);
        plan_rule(rule, weight, mode, &mut plan);
    }
    plan
}

fn plan_rule(rule: &FirewallRule, weight: u64, mode: FirewallMode, plan: &mut WfpPlan) {
    let (remote, local) = match rule.direction {
        Direction::Inbound => (&rule.source, &rule.destination),
        Direction::Outbound => (&rule.destination, &rule.source),
    };
    let static_ok = rule.process_path.is_none() && rule.parent_process_path.is_none();
    let (remote_block, local_block, dynamic) = match (literal_blocks(remote), literal_blocks(local))
    {
        (Ok(r), Ok(l)) if static_ok => (r, l, false),
        _ => (None, None, true),
    };
    let action = match (mode, rule.action, dynamic) {
        (FirewallMode::Monitor, _, _) | (_, _, true) => WfpAction::Inspect,
        (FirewallMode::Enforce, FirewallAction::Permit, false) => WfpAction::Permit,
        (FirewallMode::Enforce, FirewallAction::Deny, false) => WfpAction::Block,
    };
    let ports = |p: &Option<String>| -> Vec<(u16, u16)> {
        p.as_deref()
            .and_then(|s| PortSet::parse(s).ok())
            .map(|s| s.ranges().to_vec())
            .unwrap_or_default()
    };
    let (local_ports, remote_ports) = if rule.protocol == FirewallProtocol::Icmp {
        (Vec::new(), Vec::new())
    } else {
        (ports(&rule.local_ports), ports(&rule.remote_ports))
    };
    let families: &[bool] = match (
        remote_block.map(|r| is_v6(&r)),
        local_block.map(|r| is_v6(&r)),
    ) {
        (Some(v6), _) | (None, Some(v6)) => {
            if v6 {
                &[true]
            } else {
                &[false]
            }
        }
        (None, None) => &[false, true],
    };
    for &v6 in families {
        for &proto in protocol_numbers(rule.protocol, v6) {
            let mut conditions = Vec::new();
            if let Some(p) = proto {
                conditions.push(WfpCondition::Protocol(p));
            }
            conditions.extend(remote_block.map(WfpCondition::RemoteAddr));
            conditions.extend(local_block.map(WfpCondition::LocalAddr));
            conditions.extend(
                local_ports
                    .iter()
                    .map(|(a, b)| WfpCondition::LocalPort(*a, *b)),
            );
            conditions.extend(
                remote_ports
                    .iter()
                    .map(|(a, b)| WfpCondition::RemotePort(*a, *b)),
            );
            let n = plan.filters.len();
            plan.filters.push(WfpFilter {
                name: format!("palisade/rule/{}/{n}", rule.id),
                layer: WfpLayer::for_flow(rule.direction, v6),
                weight,
                flags: 0,
                action,
                conditions,
            });
        }
    }
}

/// What an isolated device may still reach.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IsolationAllow {
    /// The management server's endpoints: address and TCP port.
    pub management: Vec<(IpAddr, u16)>,
    /// The configured DNS resolvers.
    pub dns_resolvers: Vec<IpAddr>,
    /// The administrator's allow tag, resolved to blocks.
    pub allow_tag: Vec<IpRange>,
}

/// Plans isolation: every filter persistent and boot-time, permits for the
/// management server (TCP), DNS to the resolvers (UDP and TCP 53), DHCP
/// (UDP 67/68 and DHCPv6 546/547) and the allow tag, then a block of
/// everything else in both directions and families.
#[must_use]
pub fn plan_isolation(allow: &IsolationAllow) -> WfpPlan {
    let flags = FLAG_PERSISTENT | FLAG_BOOTTIME;
    let mut plan = WfpPlan::default();
    let mut push = |origin: &str, layer, action, weight, conditions| {
        let n = plan.filters.len();
        plan.filters.push(WfpFilter {
            name: format!("palisade/isolation/{origin}/{n}"),
            layer,
            weight,
            flags,
            action,
            conditions,
        });
    };
    let host = |ip: IpAddr| IpRange::new(ip, ip);
    for (ip, port) in &allow.management {
        let Some(r) = host(*ip) else { continue };
        push(
            "management",
            WfpLayer::for_flow(Direction::Outbound, ip.is_ipv6()),
            WfpAction::Permit,
            ISOLATION_PERMIT_WEIGHT,
            vec![
                WfpCondition::Protocol(6),
                WfpCondition::RemoteAddr(r),
                WfpCondition::RemotePort(*port, *port),
            ],
        );
    }
    for ip in &allow.dns_resolvers {
        let Some(r) = host(*ip) else { continue };
        for proto in [17, 6] {
            push(
                "dns",
                WfpLayer::for_flow(Direction::Outbound, ip.is_ipv6()),
                WfpAction::Permit,
                ISOLATION_PERMIT_WEIGHT,
                vec![
                    WfpCondition::Protocol(proto),
                    WfpCondition::RemoteAddr(r),
                    WfpCondition::RemotePort(53, 53),
                ],
            );
        }
    }
    for (v6, client, server) in [(false, 68, 67), (true, 546, 547)] {
        push(
            "dhcp",
            WfpLayer::for_flow(Direction::Outbound, v6),
            WfpAction::Permit,
            ISOLATION_PERMIT_WEIGHT,
            vec![
                WfpCondition::Protocol(17),
                WfpCondition::LocalPort(client, client),
                WfpCondition::RemotePort(server, server),
            ],
        );
        push(
            "dhcp",
            WfpLayer::for_flow(Direction::Inbound, v6),
            WfpAction::Permit,
            ISOLATION_PERMIT_WEIGHT,
            vec![
                WfpCondition::Protocol(17),
                WfpCondition::LocalPort(client, client),
                WfpCondition::RemotePort(server, server),
            ],
        );
    }
    for r in &allow.allow_tag {
        for direction in Direction::ALL {
            push(
                "allow_tag",
                WfpLayer::for_flow(direction, is_v6(r)),
                WfpAction::Permit,
                ISOLATION_PERMIT_WEIGHT,
                vec![WfpCondition::RemoteAddr(*r)],
            );
        }
    }
    for direction in Direction::ALL {
        for v6 in [false, true] {
            push(
                "block_all",
                WfpLayer::for_flow(direction, v6),
                WfpAction::Block,
                ISOLATION_BLOCK_WEIGHT,
                Vec::new(),
            );
        }
    }
    plan
}

/// The OS firewall's state, per profile, for compliance reporting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OsFirewallState {
    /// The domain profile is on.
    pub domain: Option<bool>,
    /// The private profile is on.
    pub private: Option<bool>,
    /// The public profile is on.
    pub public: Option<bool>,
}

/// How Palisade coexists with the OS firewall, as reported at check-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoexistenceReport {
    /// The OS firewall's profiles, as read (`None` where unreadable).
    pub os_firewall: OsFirewallState,
    /// Whether Palisade may change the OS firewall's profiles.
    pub managed: bool,
    /// Palisade's sublayer weight.
    pub sublayer_weight: u16,
    /// Profiles that are off, by name, for compliance findings.
    pub profiles_off: Vec<&'static str>,
}

/// Builds the coexistence report. With `manage_os_firewall` off (the
/// default), nothing about the OS firewall is changed; it is only read.
#[must_use]
pub fn coexistence_report(state: OsFirewallState, manage_os_firewall: bool) -> CoexistenceReport {
    let profiles_off = [
        ("domain", state.domain),
        ("private", state.private),
        ("public", state.public),
    ]
    .into_iter()
    .filter_map(|(name, on)| (on == Some(false)).then_some(name))
    .collect();
    CoexistenceReport {
        os_firewall: state,
        managed: manage_os_firewall,
        sublayer_weight: SUBLAYER_WEIGHT,
        profiles_off,
    }
}
