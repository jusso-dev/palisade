//! Checks of a `network_app` section (#176): errors stop it compiling,
//! warnings are shown in the console.

use super::model::{
    DestKind, NetAction, NetDefault, NetLocation, NetProtocol, NetworkAppSection, NotifyThrottle,
    limits,
};
use super::{PortSet, TEMPLATE_VARS, dest};
use crate::scope::NetworkRef;
use crate::scope::text::{self, IpRange};

/// How serious a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Severity {
    /// The section cannot be used.
    Error,
    /// The section works, perhaps not as intended.
    Warning,
}

/// A finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetDiagnostic {
    /// How serious.
    pub severity: Severity,
    /// The entry, by its index as written, or `None` for the section.
    pub entry: Option<usize>,
    /// A stable code, such as `url_path_https`.
    pub code: &'static str,
    /// What is wrong.
    pub message: String,
}

impl NetDiagnostic {
    pub(crate) fn error(entry: Option<usize>, code: &'static str, message: String) -> Self {
        Self {
            severity: Severity::Error,
            entry,
            code,
            message,
        }
    }

    fn warning(entry: Option<usize>, code: &'static str, message: String) -> Self {
        Self {
            severity: Severity::Warning,
            entry,
            code,
            message,
        }
    }
}

/// Checks a section.
#[must_use]
pub fn lint_section(section: &NetworkAppSection) -> Vec<NetDiagnostic> {
    let mut out = Vec::new();
    if section.entries.len() > limits::MAX_ENTRIES {
        out.push(NetDiagnostic::error(
            None,
            "too_many_entries",
            format!("more than {} entries", limits::MAX_ENTRIES),
        ));
    }
    if section.location.len() > limits::MAX_LOCATION_TESTS {
        out.push(NetDiagnostic::error(
            None,
            "too_many_location_tests",
            format!("more than {} location tests", limits::MAX_LOCATION_TESTS),
        ));
    }
    lint_notify(section, &mut out);
    if let Some(dns) = &section.dns {
        if dns.pend_ms > limits::MAX_PEND_MS {
            out.push(NetDiagnostic::error(
                None,
                "dns_pend_too_long",
                format!("`pend_ms` must be at most {}", limits::MAX_PEND_MS),
            ));
        }
        if dns.reverse_max_entries > limits::MAX_REVERSE_ENTRIES {
            out.push(NetDiagnostic::error(
                None,
                "dns_reverse_cache_too_large",
                format!(
                    "`reverse_max_entries` must be at most {}",
                    limits::MAX_REVERSE_ENTRIES
                ),
            ));
        }
        for r in &dns.reverse_ranges {
            if let Err(m) = dest::parse_block(r) {
                out.push(NetDiagnostic::error(None, "dns_reverse_range_invalid", m));
            }
        }
        if dns.mode == super::DnsMode::DnsCache && dns.multiple_hosts_same_ip {
            // Cache entries carry no process, so per-process maps would
            // stay empty and host name entries would never match.
            out.push(NetDiagnostic::error(
                None,
                "dns_cache_per_process",
                "`dns_cache` cannot be combined with `multiple_hosts_same_ip`: the resolver \
                 cache does not say which process asked"
                    .to_owned(),
            ));
        }
        if dns.mode == super::DnsMode::ReverseDns && dns.reverse_ranges.is_empty() {
            out.push(NetDiagnostic::warning(
                None,
                "dns_reverse_no_ranges",
                "`reverse_dns` with no `reverse_ranges` never looks anything up".to_owned(),
            ));
        }
    }
    lint_locations(None, &section.location, &mut out);
    for (i, e) in section.entries.iter().enumerate() {
        let at = Some(i);
        if e.value.trim().is_empty() || e.value.chars().count() > limits::MAX_VALUE_CHARS {
            out.push(NetDiagnostic::error(
                at,
                "value_invalid",
                format!(
                    "`value` must be 1 to {} characters",
                    limits::MAX_VALUE_CHARS
                ),
            ));
        }
        if e.comment.chars().count() > limits::MAX_COMMENT_CHARS {
            out.push(NetDiagnostic::error(
                at,
                "comment_too_long",
                format!("`comment` is over {} characters", limits::MAX_COMMENT_CHARS),
            ));
        }
        if e.location.len() > limits::MAX_LOCATION_TESTS {
            out.push(NetDiagnostic::error(
                at,
                "too_many_location_tests",
                format!("more than {} location tests", limits::MAX_LOCATION_TESTS),
            ));
        }
        if let Some(p) = &e.ports {
            if let Err(m) = PortSet::parse(p) {
                out.push(NetDiagnostic::error(at, "ports_invalid", m));
            }
            if e.protocol == NetProtocol::Icmp {
                out.push(NetDiagnostic::warning(
                    at,
                    "ports_with_icmp",
                    "ICMP has no ports, so this entry never matches".to_owned(),
                ));
            }
        }
        if e.include_subdomains && e.dest_kind != DestKind::Hostname {
            out.push(NetDiagnostic::warning(
                at,
                "option_unused",
                "`include_subdomains` applies to `hostname` entries only".to_owned(),
            ));
        }
        if e.include_subdirs && e.dest_kind != DestKind::Unc {
            out.push(NetDiagnostic::warning(
                at,
                "option_unused",
                "`include_subdirs` applies to `unc` entries only".to_owned(),
            ));
        }
        if e.dest_kind == DestKind::Unc && (e.ports.is_some() || e.url_path.is_some()) {
            out.push(NetDiagnostic::warning(
                at,
                "unc_with_ports",
                "share access has no port or HTTP path, so this entry never matches".to_owned(),
            ));
        }
        if let Some(path) = &e.url_path {
            lint_url_path(i, e, path, &mut out);
        }
        lint_locations(at, &e.location, &mut out);
        let redundant = matches!(
            (section.default, e.action),
            (NetDefault::AllowAllExcept, NetAction::Allow)
                | (NetDefault::DenyAllExcept, NetAction::Deny)
        );
        if redundant && !shadows_anything(section, i) {
            out.push(NetDiagnostic::warning(
                at,
                "entry_matches_default",
                "the entry does what the default does, and overrides no other entry".to_owned(),
            ));
        }
    }
    lint_unreachable(section, &mut out);
    out
}

/// Warns once for each entry evaluated after the first unconditional
/// catch-all, which hides them all.
fn lint_unreachable(section: &NetworkAppSection, out: &mut Vec<NetDiagnostic>) {
    let catch_all = |e: &super::model::NetEntry| {
        e.dest_kind == DestKind::Hostname
            && matches!(
                dest::HostPattern::compile(&e.value, e.include_subdomains),
                Ok(dest::HostPattern::Any)
            )
            && e.ports.is_none()
            && e.url_path.is_none()
            && e.protocol == NetProtocol::Any
            && e.location.is_empty()
    };
    // Evaluation order: by priority, equal priorities as written.
    let mut order: Vec<usize> = (0..section.entries.len()).collect();
    order.sort_by_key(|&i| section.entries[i].priority);
    let Some(first) = order.iter().position(|&i| catch_all(&section.entries[i])) else {
        return;
    };
    let hider = order[first];
    for &j in &order[first + 1..] {
        out.push(NetDiagnostic::warning(
            Some(j),
            "entry_unreachable",
            format!("entry {} matches every connection first", hider + 1),
        ));
    }
}

/// Rejects malformed network location tests, which would otherwise read as
/// an unknown location for ever.
fn lint_locations(at: Option<usize>, locs: &[NetLocation], out: &mut Vec<NetDiagnostic>) {
    for l in locs {
        let NetLocation::Network(r) = l else { continue };
        let result = match r {
            NetworkRef::Cidr(s) => IpRange::cidr(s).map(|_| ()),
            NetworkRef::Range(s) => IpRange::range(s).map(|_| ()),
            NetworkRef::DnsSuffix(s) => text::dns_suffix(s).map(|_| ()),
            NetworkRef::GatewayMac(s) => text::mac(s).map(|_| ()),
            NetworkRef::ServerReachable(_)
            | NetworkRef::LocationProfile(_)
            | NetworkRef::NetworkSet(_) => Ok(()),
        };
        if let Err(m) = result {
            out.push(NetDiagnostic::error(at, "location_invalid", m));
        }
    }
}

/// Whether a later-evaluated entry with another action could be what entry
/// `i` is there to override.
fn shadows_anything(section: &NetworkAppSection, i: usize) -> bool {
    let e = &section.entries[i];
    section.entries.iter().enumerate().any(|(j, other)| {
        j != i
            && other.action != e.action
            && (other.priority > e.priority || (other.priority == e.priority && j > i))
    })
}

fn lint_url_path(i: usize, e: &super::model::NetEntry, path: &str, out: &mut Vec<NetDiagnostic>) {
    let at = Some(i);
    if !path.starts_with('/') && !path.starts_with('*') {
        out.push(NetDiagnostic::error(
            at,
            "url_path_invalid",
            "`url_path` must start with `/` or `*`".to_owned(),
        ));
    }
    if path.chars().any(char::is_control) {
        out.push(NetDiagnostic::error(
            at,
            "url_path_invalid",
            "`url_path` has control characters".to_owned(),
        ));
    }
    let port_chars = e.ports.as_deref().map_or(0, |p| p.chars().count() + 1);
    let total = e.value.trim().chars().count() + port_chars + path.chars().count();
    if total > limits::MAX_URL_CHARS {
        out.push(NetDiagnostic::error(
            at,
            "url_too_long",
            format!(
                "host, port and path together are {total} characters; the most is {}",
                limits::MAX_URL_CHARS
            ),
        ));
    }
    if !matches!(
        e.dest_kind,
        DestKind::Hostname | DestKind::Ipv4 | DestKind::Ipv6
    ) {
        out.push(NetDiagnostic::warning(
            at,
            "url_path_kind",
            "`url_path` is meant for host name and address entries".to_owned(),
        ));
    }
    if e.protocol == NetProtocol::Udp || e.protocol == NetProtocol::Icmp {
        out.push(NetDiagnostic::warning(
            at,
            "url_path_protocol",
            "HTTP paths are only seen on TCP, so this entry never matches".to_owned(),
        ));
    }
    let https = match &e.ports {
        None => true,
        Some(p) => PortSet::parse(p).is_ok_and(|s| s.contains(443) || s.contains(8443)),
    };
    if https {
        out.push(NetDiagnostic::warning(
            at,
            "url_path_https",
            "URL paths are matched on plaintext HTTP only; HTTPS paths are enforced only \
             through browser integration (#184)"
                .to_owned(),
        ));
    }
}

fn lint_notify(section: &NetworkAppSection, out: &mut Vec<NetDiagnostic>) {
    let n = &section.notify;
    if n.template.chars().count() > limits::MAX_TEMPLATE_CHARS {
        out.push(NetDiagnostic::error(
            None,
            "notify_template_too_long",
            format!(
                "the template is over {} characters",
                limits::MAX_TEMPLATE_CHARS
            ),
        ));
    }
    if matches!(n.throttle, NotifyThrottle::AtMostEveryNSeconds(0)) {
        out.push(NetDiagnostic::error(
            None,
            "notify_throttle_invalid",
            "`at_most_every_n_seconds` must be at least 1".to_owned(),
        ));
    }
    let mut rest = n.template.as_str();
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else { break };
        let name = &after[..close];
        if !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && !TEMPLATE_VARS.contains(&name)
        {
            out.push(NetDiagnostic::warning(
                None,
                "notify_unknown_variable",
                format!("`{{{name}}}` is not a template variable"),
            ));
        }
        rest = &after[close + 1..];
    }
}
