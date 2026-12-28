//! Per-application network access control: the `network_app` containment
//! section (#176).
//!
//! A containment profile's `network_app` section allows or denies the
//! connections of a contained application (or process tree). It has a
//! default (`allow_all_except` or `deny_all_except`), a direction, and
//! entries ordered by `priority`, of which the first that matches decides.
//! Entries match on the destination (addresses, blocks, ranges, host names,
//! share paths, tags, objects and the `intranet` / `internet` scopes), the
//! port, the protocol, and for plaintext HTTP the URL path. Entries and the
//! whole section can be gated on the network location.
//!
//! Containment rules are evaluated before the host firewall policy (#177):
//! [`Verdict::NotGoverned`] means the section has nothing to say and the
//! firewall decides.
//!
//! Like the rest of this crate, evaluation is pure: the agent's `netctl`
//! module supplies the resolved host names, the location facts and the
//! clock, and acts on the [`NetDecision`].

pub mod dest;
pub mod lint;
pub mod model;
pub mod ports;
pub mod url;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

pub use dest::{CompiledIntranet, HostPattern, NetScope, UncPattern, fold_host, fold_unc};
pub use lint::{NetDiagnostic, Severity, lint_section};
pub use model::{
    DestKind, DnsMode, DnsSettings, IntranetDefinition, NetAction, NetDefault, NetDirection,
    NetEntry, NetLocation, NetNotify, NetProtocol, NetworkAppSection, NotifyThrottle,
};
pub use ports::PortSet;
pub use url::{SplitUrl, split_url};

use crate::context::{EvaluationContext, NetworkContext};
use crate::native::simulate::wildcard_match_ci;
use crate::ops::Tri;
use crate::ops::net::IpRange;
use crate::scope::compile::{Bias, CompiledScope, Env};
use crate::scope::{NoLibrary, ScopeNotes};

/// Resolves `tag` and `object` entries to addresses, blocks, ranges and
/// host names (#177). The server maintains both lists.
pub trait NetLibrary: core::fmt::Debug + Sync {
    /// The members of a tag, or `None` if there is no such tag.
    fn tag(&self, name: &str) -> Option<Vec<String>>;
    /// The addresses of a dynamic device group, or `None` if unknown.
    fn object(&self, name: &str) -> Option<Vec<String>>;
}

/// A library with no tags or objects.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoNetLibrary;

impl NetLibrary for NoNetLibrary {
    fn tag(&self, _: &str) -> Option<Vec<String>> {
        None
    }
    fn object(&self, _: &str) -> Option<Vec<String>> {
        None
    }
}

/// Which way a connection goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnDirection {
    /// The application connects out.
    Outbound,
    /// The application accepts a connection.
    Inbound,
}

/// The transport of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP or ICMPv6.
    Icmp,
}

impl ConnProtocol {
    /// The IANA protocol number (ICMPv6 for IPv6 peers).
    #[must_use]
    pub fn number(self, v6: bool) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp if v6 => 58,
            Self::Icmp => 1,
        }
    }

    /// The name, as events carry it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }
}

/// One connection attempt, or one share access at the redirector.
#[derive(Clone, Copy, Debug)]
pub struct NetConnection<'a> {
    /// Which way it goes.
    pub direction: ConnDirection,
    /// The transport.
    pub protocol: ConnProtocol,
    /// The other end's address, when known.
    pub remote_ip: Option<IpAddr>,
    /// The service port: the remote port outbound, the local port inbound.
    /// Ignored for ICMP.
    pub port: u16,
    /// The folded host names the other end is known by.
    pub names: &'a [String],
    /// The folded share path, for an access at the redirector.
    pub unc_path: Option<&'a str>,
    /// The request path of a plaintext HTTP request.
    pub http_path: Option<&'a str>,
}

/// What a decision does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Let it through.
    Allow,
    /// Block it.
    Deny,
    /// Let it through and report it.
    Audit,
    /// The section does not govern it (direction or location); the host
    /// firewall decides.
    NotGoverned,
}

/// Which part of the section decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleRef {
    /// An entry, by its index in the section as written.
    Entry(usize),
    /// The section's default.
    Default,
    /// `block_encrypted_dns`.
    EncryptedDns,
    /// `block_quic`.
    Quic,
    /// Nothing: the section does not govern the connection.
    None,
}

/// A decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetDecision {
    /// What to do.
    pub verdict: Verdict,
    /// Which part decided.
    pub rule: RuleRef,
}

impl NetDecision {
    /// Whether the connection is blocked.
    #[must_use]
    pub fn blocked(&self) -> bool {
        self.verdict == Verdict::Deny
    }
}

/// The facts the location predicates test.
#[derive(Clone, Debug, Default)]
pub struct LocationFacts {
    /// Whether a VPN adapter is connected.
    pub vpn_connected: Option<bool>,
    /// Whether a connected network has the domain profile.
    pub domain_profile: Option<bool>,
    /// The wireless networks the device is connected to.
    pub ssids: Option<Vec<String>>,
    /// The scope network facts (#38).
    pub network: NetworkContext,
}

/// The location predicates evaluated for one set of facts. The agent
/// computes it when the location changes, not per connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocationState {
    section: Tri,
    entries: Vec<Tri>,
}

#[derive(Clone, Debug)]
enum Dest {
    Ranges(Vec<IpRange>),
    Host(HostPattern),
    Unc(UncPattern),
    Mixed(Vec<IpRange>, Vec<HostPattern>),
    Scope(NetScope),
    Unresolved,
}

#[derive(Clone, Debug)]
enum Loc {
    Vpn(bool),
    Domain(bool),
    Ssid(String),
    Network(Box<CompiledScope>),
}

#[derive(Clone, Debug)]
struct Compiled {
    index: usize,
    action: NetAction,
    dest: Dest,
    ports: Option<PortSet>,
    protocol: NetProtocol,
    url_path: Option<String>,
    location: Vec<Loc>,
}

/// A `network_app` section, ready to evaluate.
#[derive(Clone, Debug)]
pub struct CompiledSection {
    default: NetDefault,
    direction: NetDirection,
    /// In evaluation order.
    entries: Vec<Compiled>,
    location: Vec<Loc>,
    block_quic: bool,
    encrypted_dns: Option<(Vec<IpRange>, Vec<HostPattern>)>,
    intranet: CompiledIntranet,
    comments: Vec<String>,
    source: NetworkAppSection,
}

impl CompiledSection {
    /// Compiles a section. Fails on the first error [`lint_section`] would
    /// report; warnings do not stop it.
    ///
    /// # Errors
    ///
    /// Returns the errors.
    pub fn compile(
        section: &NetworkAppSection,
        intranet: &IntranetDefinition,
        library: &dyn NetLibrary,
    ) -> Result<Self, Vec<NetDiagnostic>> {
        let errors: Vec<NetDiagnostic> = lint_section(section)
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        let intranet = CompiledIntranet::compile(intranet)
            .map_err(|m| vec![NetDiagnostic::error(None, "intranet_invalid", m)]);
        let intranet = match (errors.is_empty(), intranet) {
            (true, Ok(i)) => i,
            (_, Err(mut e)) => {
                e.extend(errors);
                return Err(e);
            }
            (false, Ok(_)) => return Err(errors),
        };
        let mut entries = Vec::with_capacity(section.entries.len());
        for (index, e) in section.entries.iter().enumerate() {
            let dest = compile_dest(e, library)
                .map_err(|m| vec![NetDiagnostic::error(Some(index), "value_invalid", m)])?;
            let ports = e
                .ports
                .as_deref()
                .map(PortSet::parse)
                .transpose()
                .map_err(|m| vec![NetDiagnostic::error(Some(index), "ports_invalid", m)])?;
            entries.push(Compiled {
                index,
                action: e.action,
                dest,
                ports,
                protocol: e.protocol,
                url_path: e.url_path.clone(),
                location: compile_locations(&e.location),
            });
        }
        // Stable: equal priorities keep the written order.
        let priorities: Vec<i32> = section.entries.iter().map(|e| e.priority).collect();
        entries.sort_by_key(|c| priorities[c.index]);
        let encrypted_dns = if section.block_encrypted_dns {
            let mut ranges: Vec<IpRange> = dest::ENCRYPTED_DNS_ADDRS
                .iter()
                .filter_map(|a| IpRange::new(*a, *a))
                .collect();
            let mut hosts = Vec::new();
            for e in &section.encrypted_dns_endpoints {
                match dest::parse_block(e) {
                    Ok(r) => ranges.push(r),
                    Err(_) => hosts.push(HostPattern::compile(e, true).map_err(|m| {
                        vec![NetDiagnostic::error(None, "encrypted_dns_invalid", m)]
                    })?),
                }
            }
            Some((ranges, hosts))
        } else {
            None
        };
        Ok(Self {
            default: section.default,
            direction: section.direction,
            entries,
            location: compile_locations(&section.location),
            block_quic: section.block_quic,
            encrypted_dns,
            intranet,
            comments: section.entries.iter().map(|e| e.comment.clone()).collect(),
            source: section.clone(),
        })
    }

    /// The section this was compiled from.
    #[must_use]
    pub fn source(&self) -> &NetworkAppSection {
        &self.source
    }

    /// The compiled `intranet`.
    #[must_use]
    pub fn intranet(&self) -> &CompiledIntranet {
        &self.intranet
    }

    /// Evaluates the location predicates for `facts`.
    #[must_use]
    pub fn location_state(&self, facts: &LocationFacts) -> LocationState {
        let ctx = EvaluationContext {
            network: facts.network.clone(),
            ..EvaluationContext::default()
        };
        let mut by_index = vec![Tri::Match; self.entries.len()];
        for e in &self.entries {
            by_index[e.index] = eval_locations(&e.location, facts, &ctx);
        }
        LocationState {
            section: eval_locations(&self.location, facts, &ctx),
            entries: by_index,
        }
    }

    /// A location state in which every predicate holds, for sections and
    /// tests that have none.
    #[must_use]
    pub fn unconditional(&self) -> LocationState {
        LocationState {
            section: Tri::Match,
            entries: vec![Tri::Match; self.entries.len()],
        }
    }

    /// Decides a connection. The first entry in priority order that
    /// matches decides; otherwise the default does.
    #[must_use]
    pub fn evaluate(&self, conn: &NetConnection<'_>, location: &LocationState) -> NetDecision {
        let governed = matches!(
            (self.direction, conn.direction),
            (NetDirection::Both, _)
                | (NetDirection::Outbound, ConnDirection::Outbound)
                | (NetDirection::Inbound, ConnDirection::Inbound)
        );
        // A section whose location is unknown still applies: the
        // restrictive reading.
        if !governed || location.section == Tri::NoMatch {
            return NetDecision {
                verdict: Verdict::NotGoverned,
                rule: RuleRef::None,
            };
        }
        let deny = |rule| NetDecision {
            verdict: Verdict::Deny,
            rule,
        };
        if conn.direction == ConnDirection::Outbound && conn.unc_path.is_none() {
            if self.block_quic && conn.protocol == ConnProtocol::Udp && conn.port == 443 {
                return deny(RuleRef::Quic);
            }
            if let Some((ranges, hosts)) = &self.encrypted_dns
                && conn.protocol != ConnProtocol::Icmp
            {
                let dot = conn.port == 853;
                let doh = conn.port == 443
                    && (conn
                        .remote_ip
                        .is_some_and(|ip| ranges.iter().any(|r| r.contains(ip)))
                        || conn
                            .names
                            .iter()
                            .any(|n| hosts.iter().any(|h| h.matches(n))));
                if dot || doh {
                    return deny(RuleRef::EncryptedDns);
                }
            }
        }
        for e in &self.entries {
            // The section's location and the entry's both gate the entry.
            let default_entry_loc = if e.location.is_empty() {
                Tri::Match
            } else {
                Tri::Unknown
            };
            let entry_loc = location
                .entries
                .get(e.index)
                .copied()
                .unwrap_or(default_entry_loc);
            // (A section that does not match returned above.)
            let combined = match (location.section, entry_loc) {
                (Tri::Match, Tri::Match) => Tri::Match,
                (_, Tri::NoMatch) => Tri::NoMatch,
                _ => Tri::Unknown,
            };
            let applies = match combined {
                Tri::Match => true,
                Tri::NoMatch => false,
                // Unknown location: deny entries apply, allows do not.
                Tri::Unknown => e.action == NetAction::Deny,
            };
            if applies && self.entry_matches(e, conn) {
                return NetDecision {
                    verdict: match e.action {
                        NetAction::Allow => Verdict::Allow,
                        NetAction::Deny => Verdict::Deny,
                        NetAction::Audit => Verdict::Audit,
                    },
                    rule: RuleRef::Entry(e.index),
                };
            }
        }
        NetDecision {
            verdict: match self.default {
                NetDefault::AllowAllExcept => Verdict::Allow,
                NetDefault::DenyAllExcept => Verdict::Deny,
            },
            rule: RuleRef::Default,
        }
    }

    fn entry_matches(&self, e: &Compiled, conn: &NetConnection<'_>) -> bool {
        let proto_ok = matches!(
            (e.protocol, conn.protocol),
            (NetProtocol::Any, _)
                | (NetProtocol::Tcp, ConnProtocol::Tcp)
                | (NetProtocol::Udp, ConnProtocol::Udp)
                | (NetProtocol::Icmp, ConnProtocol::Icmp)
        );
        if !proto_ok {
            return false;
        }
        if conn.unc_path.is_none() {
            if let Some(ports) = &e.ports
                && (conn.protocol == ConnProtocol::Icmp || !ports.contains(conn.port))
            {
                return false;
            }
            if let Some(pattern) = &e.url_path {
                match conn.http_path {
                    Some(path) if wildcard_match_ci(pattern, path) => {}
                    _ => return false,
                }
            }
        } else if e.ports.is_some() || e.url_path.is_some() {
            // Share accesses have no port or HTTP path.
            return false;
        }
        let ip_in = |ranges: &[IpRange]| {
            conn.remote_ip
                .is_some_and(|ip| ranges.iter().any(|r| r.contains(ip)))
        };
        let name_in = |hosts: &[HostPattern]| {
            conn.names
                .iter()
                .any(|n| hosts.iter().any(|h| h.matches(n)))
        };
        match &e.dest {
            Dest::Ranges(r) => ip_in(r),
            Dest::Host(HostPattern::Any) => true,
            Dest::Host(h) => name_in(core::slice::from_ref(h)),
            Dest::Unc(p) => conn.unc_path.is_some_and(|path| p.matches(path)),
            Dest::Mixed(r, h) => ip_in(r) || name_in(h),
            Dest::Scope(s) => self.intranet.classify(conn.remote_ip, conn.names) == *s,
            Dest::Unresolved => false,
        }
    }

    /// The `{rule}` text of a decision: the entry's comment, or a
    /// description of what decided.
    #[must_use]
    pub fn rule_label(&self, rule: RuleRef) -> String {
        match rule {
            RuleRef::Entry(i) => match self.comments.get(i) {
                Some(c) if !c.trim().is_empty() => c.trim().to_owned(),
                _ => format!("network_app entry {}", i + 1),
            },
            RuleRef::Default => match self.default {
                NetDefault::AllowAllExcept => "network_app default (allow_all_except)".to_owned(),
                NetDefault::DenyAllExcept => "network_app default (deny_all_except)".to_owned(),
            },
            RuleRef::EncryptedDns => "block_encrypted_dns".to_owned(),
            RuleRef::Quic => "block_quic".to_owned(),
            RuleRef::None => String::new(),
        }
    }
}

fn compile_dest(e: &NetEntry, library: &dyn NetLibrary) -> Result<Dest, String> {
    let v = e.value.trim();
    let single = |want_v4: bool| -> Result<Dest, String> {
        let ip: IpAddr = v
            .parse()
            .map_err(|_| format!("`{v}` is not an IP address"))?;
        if ip.is_ipv4() != want_v4 {
            return Err(format!("`{v}` is not of the entry's address family"));
        }
        Ok(Dest::Ranges(vec![
            IpRange::new(ip, ip).ok_or_else(|| format!("`{v}` is not an address"))?,
        ]))
    };
    let block = |want_v4: bool| -> Result<Dest, String> {
        let written = v.split(['/', '-']).next().unwrap_or_default();
        let is_v4 = written.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4());
        if is_v4 != want_v4 {
            return Err(format!("`{v}` is not of the entry's address family"));
        }
        Ok(Dest::Ranges(vec![dest::parse_block(v)?]))
    };
    match e.dest_kind {
        DestKind::Ipv4 => single(true),
        DestKind::Ipv6 => single(false),
        DestKind::Cidr4 => {
            if !v.contains('/') {
                return Err(format!("`{v}` is not a block such as `10.0.0.0/8`"));
            }
            block(true)
        }
        DestKind::Cidr6 => {
            if !v.contains('/') {
                return Err(format!("`{v}` is not a block such as `fd00::/8`"));
            }
            block(false)
        }
        DestKind::Ipv4Range => {
            if !v.contains('-') {
                return Err(format!("`{v}` is not a range such as `10.0.0.1-10.0.0.9`"));
            }
            block(true)
        }
        DestKind::Hostname => Ok(Dest::Host(HostPattern::compile(v, e.include_subdomains)?)),
        DestKind::Unc => Ok(Dest::Unc(UncPattern::compile(v, e.include_subdirs)?)),
        DestKind::Scope => NetScope::parse(v)
            .map(Dest::Scope)
            .ok_or_else(|| format!("`{v}` is not internet, intranet, loopback or link_local")),
        DestKind::Tag | DestKind::Object => {
            let members = if e.dest_kind == DestKind::Tag {
                library.tag(v)
            } else {
                library.object(v)
            };
            let Some(members) = members else {
                return Ok(Dest::Unresolved);
            };
            let (mut ranges, mut hosts) = (Vec::new(), Vec::new());
            for m in members {
                match dest::parse_block(&m) {
                    Ok(r) => ranges.push(r),
                    // Tag domains include their subdomains (#177).
                    Err(_) => hosts.push(HostPattern::compile(&m, true)?),
                }
            }
            Ok(Dest::Mixed(ranges, hosts))
        }
    }
}

fn compile_locations(locs: &[NetLocation]) -> Vec<Loc> {
    locs.iter()
        .map(|l| match l {
            NetLocation::VpnConnected(b) => Loc::Vpn(*b),
            NetLocation::DomainProfile(b) => Loc::Domain(*b),
            NetLocation::Ssid(s) => Loc::Ssid(s.clone()),
            NetLocation::Network(r) => Loc::Network(Box::new(CompiledScope::all_of_network(
                core::slice::from_ref(r),
                Env {
                    library: &NoLibrary,
                    basis: crate::model::TimeZoneBasis::Utc,
                },
            ))),
        })
        .collect()
}

fn eval_locations(locs: &[Loc], facts: &LocationFacts, ctx: &EvaluationContext) -> Tri {
    let flag = |want: bool, have: Option<bool>| match have {
        Some(h) if h == want => Tri::Match,
        Some(_) => Tri::NoMatch,
        None => Tri::Unknown,
    };
    let mut result = Tri::Match;
    for l in locs {
        let t = match l {
            Loc::Vpn(b) => flag(*b, facts.vpn_connected),
            Loc::Domain(b) => flag(*b, facts.domain_profile),
            Loc::Ssid(s) => match &facts.ssids {
                Some(list) if list.iter().any(|x| x == s) => Tri::Match,
                Some(_) => Tri::NoMatch,
                None => Tri::Unknown,
            },
            Loc::Network(scope) => {
                let mut notes = ScopeNotes::default();
                scope.eval(ctx, Bias::Permissive, &mut notes).0
            }
        };
        match t {
            Tri::NoMatch => return Tri::NoMatch,
            Tri::Unknown => result = Tri::Unknown,
            Tri::Match => {}
        }
    }
    result
}

/// The variables a blocked-connection message may use.
pub const TEMPLATE_VARS: &[&str] = &["app", "destination", "port", "rule"];

/// Fills a blocked-connection message. Control characters in the values
/// are dropped; unknown `{…}` text is left as written.
#[must_use]
pub fn render_template(
    template: &str,
    app: &str,
    destination: &str,
    port: &str,
    rule: &str,
) -> String {
    let clean = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>();
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open..];
        let value = after.find('}').and_then(|close| {
            let name = &after[1..close];
            let v = match name {
                "app" => app,
                "destination" => destination,
                "port" => port,
                "rule" => rule,
                _ => return None,
            };
            Some((clean(v), close))
        });
        match value {
            Some((v, close)) => {
                out.push_str(&v);
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = &after[1..];
            }
        }
    }
    out.push_str(rest);
    out
}
