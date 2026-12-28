//! Per-application network access control (#176).
//!
//! The `netctl` evaluator decides the connections and share accesses of
//! contained applications with their containment profile's `network_app`
//! section ([`palisade_policy::netapp`]). It is the user-mode half of the
//! feature: it keeps the host names addresses are known by
//! ([`dns::NameResolver`]), the drive letters mapped to shares
//! ([`redirector::DriveMap`]), and the blocked-connection message throttle
//! ([`notify::NotifyThrottler`]), and it produces `network.app.denied` and
//! `network.app.allowed` events.
//!
//! The WFP callout at `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT`,
//! and the redirector (file-layer) hook for share access, call
//! [`NetController::decide_connection`] and
//! [`NetController::decide_share_access`]. Containment rules are evaluated
//! before the host firewall policy (#177): a [`Verdict::NotGoverned`]
//! decision hands the connection on.
//!
//! Exception edits apply without a reboot or a full policy push:
//! [`NetController::update_section`] swaps one profile's compiled section
//! atomically, and in-flight decisions finish on the section they started
//! with.
#![forbid(unsafe_code)]

pub mod dns;
pub mod host_firewall;
pub mod notify;
pub mod redirector;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use palisade_core::platform::ProcessKey;
use palisade_policy::netapp::{
    CompiledSection, ConnDirection, ConnProtocol, DnsMode, DnsSettings, IntranetDefinition,
    LocationFacts, LocationState, NetConnection, NetDecision, NetDiagnostic, NetLibrary,
    NetworkAppSection, RuleRef, Verdict, render_template,
};
use palisade_proto::events::EventType;

use self::dns::{
    DnsAnswer, Lookup, NameResolver, REVERSE_TIMEOUT, Resolution, ResolverCache, ReverseLookup,
};
use self::notify::NotifyThrottler;
use self::redirector::{DriveMap, ShareResolution, server_name};

/// The event names of this module.
pub mod event_names {
    /// A connection or share access was blocked.
    pub const DENIED: &str = "network.app.denied";
    /// A connection was allowed (off by default, sampled).
    pub const ALLOWED: &str = "network.app.allowed";
    /// A connection was allowed and audited.
    pub const AUDITED: &str = "network.app.audited";
}

/// A connection the WFP layer asks about.
#[derive(Clone, Debug)]
pub struct ConnRequest {
    /// The process.
    pub process: ProcessKey,
    /// Its logon session.
    pub session: u32,
    /// Its image name, such as `powershell.exe`, for messages.
    pub app: String,
    /// The containment profile it runs in.
    pub profile: String,
    /// Which way it goes.
    pub direction: ConnDirection,
    /// The transport.
    pub protocol: ConnProtocol,
    /// The device's address.
    pub local_ip: Option<IpAddr>,
    /// The device's port.
    pub local_port: u16,
    /// The other end's address.
    pub remote_ip: IpAddr,
    /// The other end's port.
    pub remote_port: u16,
    /// The proxy `CONNECT` host, when the agent saw one.
    pub connect_host: Option<String>,
    /// The request path, when a plaintext HTTP request was seen.
    pub http_path: Option<String>,
}

/// A share access the redirector hook asks about.
#[derive(Clone, Debug)]
pub struct ShareRequest {
    /// The process.
    pub process: ProcessKey,
    /// Its logon session.
    pub session: u32,
    /// Its image name.
    pub app: String,
    /// The containment profile it runs in.
    pub profile: String,
    /// The path as the hook saw it: UNC, redirector device path, or a
    /// mapped drive path.
    pub path: String,
}

/// A `network.app.*` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetAppEvent {
    /// `network.app.denied`, `network.app.allowed` or `network.app.audited`.
    pub name: &'static str,
    /// The process.
    pub process: ProcessKey,
    /// The containment profile.
    pub profile: String,
    /// Which way.
    pub direction: ConnDirection,
    /// The IANA protocol number.
    pub protocol: u8,
    /// The device's address.
    pub local_ip: Option<IpAddr>,
    /// The device's port.
    pub local_port: Option<u16>,
    /// The other end's address.
    pub remote_ip: Option<IpAddr>,
    /// The other end's port.
    pub remote_port: Option<u16>,
    /// The share path, for a share access.
    pub unc_path: Option<String>,
    /// The first name the other end is known by.
    pub hostname: Option<String>,
    /// How the name was learnt.
    pub resolution: Resolution,
    /// The rule, as `{rule}` reads.
    pub rule: String,
    /// The decision's rule reference.
    pub rule_ref: RuleRef,
}

impl NetAppEvent {
    /// The registered event type (#303); the name is the subtype.
    #[must_use]
    pub const fn event_type(&self) -> EventType {
        EventType::NetworkAppDecision
    }
}

/// A blocked-connection message to show the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserMessage {
    /// The logon session to show it in.
    pub session: u32,
    /// The text.
    pub text: String,
}

/// What the caller does with a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The decision.
    pub decision: NetDecision,
    /// The event to send, if any.
    pub event: Option<NetAppEvent>,
    /// The message to show, if any.
    pub message: Option<UserMessage>,
    /// Whether the connection should pend for up to `pend_ms` for a DNS
    /// answer and be asked about again (a host name entry could match
    /// once the name is known).
    pub pend_ms: Option<u32>,
}

/// A name resolver under one set of DNS settings, shared by the profiles
/// that use them.
#[derive(Debug)]
struct SharedResolver {
    /// Fixed for the resolver's life, so it can be compared unlocked.
    settings: DnsSettings,
    names: Mutex<NameResolver>,
}

impl SharedResolver {
    fn new(settings: DnsSettings) -> Arc<Self> {
        Arc::new(Self {
            names: Mutex::new(NameResolver::new(settings.clone())),
            settings,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, NameResolver> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A profile's compiled section, published with the resolver its DNS
/// settings select, so a decision never mixes one with the other's
/// predecessor.
#[derive(Debug)]
struct Profile {
    section: Arc<CompiledSection>,
    location: LocationState,
    resolver: Arc<SharedResolver>,
}

/// The evaluator.
#[derive(Debug)]
pub struct NetController {
    intranet: IntranetDefinition,
    profiles: RwLock<HashMap<String, Profile>>,
    facts: RwLock<LocationFacts>,
    /// The tenant's resolver, for profiles without a DNS override.
    tenant: Arc<SharedResolver>,
    drives: Mutex<DriveMap>,
    throttle: Mutex<NotifyThrottler>,
    allowed_counter: Mutex<u64>,
}

impl NetController {
    /// A controller with no profiles, the tenant's `intranet` and DNS
    /// settings.
    #[must_use]
    pub fn new(intranet: IntranetDefinition, dns: DnsSettings) -> Self {
        Self {
            intranet,
            profiles: RwLock::new(HashMap::new()),
            facts: RwLock::new(LocationFacts::default()),
            tenant: SharedResolver::new(dns),
            drives: Mutex::new(DriveMap::new()),
            throttle: Mutex::new(NotifyThrottler::new()),
            allowed_counter: Mutex::new(0),
        }
    }

    /// Installs or replaces one profile's section. Takes effect for the
    /// next decision, without touching other profiles. A section that does
    /// not compile leaves the previous one in force.
    ///
    /// # Errors
    ///
    /// Returns the section's errors.
    pub fn update_section(
        &self,
        profile: &str,
        section: &NetworkAppSection,
        library: &dyn NetLibrary,
    ) -> Result<(), Vec<NetDiagnostic>> {
        let compiled = Arc::new(CompiledSection::compile(section, &self.intranet, library)?);
        // Facts are read under the profiles lock, as `set_location` writes
        // them, so a concurrent location change cannot be missed.
        let mut profiles = self
            .profiles
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let location =
            compiled.location_state(&self.facts.read().unwrap_or_else(PoisonError::into_inner));
        let resolver = match &section.dns {
            None => Arc::clone(&self.tenant),
            // Reuse a resolver with the same settings, and its names.
            Some(dns) => core::iter::once(&self.tenant)
                .chain(profiles.values().map(|p| &p.resolver))
                .find(|r| r.settings == *dns)
                .map_or_else(|| SharedResolver::new(dns.clone()), Arc::clone),
        };
        profiles.insert(
            profile.to_lowercase(),
            Profile {
                section: compiled,
                location,
                resolver,
            },
        );
        Ok(())
    }

    /// Removes a profile's section.
    pub fn remove_section(&self, profile: &str) {
        self.profiles
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&profile.to_lowercase());
    }

    /// Records new location facts, and re-evaluates every section's
    /// location predicates.
    pub fn set_location(&self, facts: LocationFacts) {
        let mut profiles = self
            .profiles
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        for p in profiles.values_mut() {
            p.location = p.section.location_state(&facts);
        }
        *self.facts.write().unwrap_or_else(PoisonError::into_inner) = facts;
    }

    /// Records a DNS response the process received.
    pub fn observe_dns(&self, pid: u32, response: &[u8], now_ms: u64) {
        if let Some(answers) = dns::parse_response(response) {
            self.observe_answers(pid, &answers, now_ms);
        }
    }

    /// Every resolver in use: the tenant's and the profiles' overrides.
    fn resolvers(&self) -> Vec<Arc<SharedResolver>> {
        let mut out = vec![Arc::clone(&self.tenant)];
        for p in self
            .profiles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            if !out.iter().any(|r| Arc::ptr_eq(r, &p.resolver)) {
                out.push(Arc::clone(&p.resolver));
            }
        }
        out
    }

    /// Records parsed DNS answers (the OS DNS client trace).
    pub fn observe_answers(&self, pid: u32, answers: &[DnsAnswer], now_ms: u64) {
        for r in self.resolvers() {
            r.lock().observe(pid, answers, now_ms);
        }
    }

    /// Reloads the resolver cache (`dns_cache`). The cache is read once,
    /// with no lock held.
    pub fn refresh_dns_cache(&self, cache: &dyn ResolverCache, now_ms: u64) {
        let wanting: Vec<_> = self
            .resolvers()
            .into_iter()
            .filter(|r| r.settings.mode == DnsMode::DnsCache)
            .collect();
        if wanting.is_empty() {
            return;
        }
        let entries = cache.entries();
        for r in wanting {
            r.lock().load_cache(&entries, now_ms);
        }
    }

    /// Records `net use Z: \\server\share`.
    pub fn drive_mapped(&self, session: u32, letter: char, target: &str) {
        self.drives
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map(session, letter, target);
    }

    /// Records the removal of a mapped drive.
    pub fn drive_unmapped(&self, session: u32, letter: char) {
        self.drives
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unmap(session, letter);
    }

    /// Forgets a process that exited.
    pub fn process_exited(&self, pid: u32) {
        for r in self.resolvers() {
            r.lock().process_exited(pid);
        }
    }

    /// Forgets a logon session that ended.
    pub fn session_ended(&self, session: u32) {
        self.drives
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_ended(session);
        self.throttle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_ended(session);
    }

    fn profile(
        &self,
        name: &str,
    ) -> Option<(Arc<CompiledSection>, LocationState, Arc<SharedResolver>)> {
        self.profiles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&name.to_lowercase())
            .map(|p| {
                (
                    Arc::clone(&p.section),
                    p.location.clone(),
                    Arc::clone(&p.resolver),
                )
            })
    }

    /// Decides a connection. `pended` is whether this connection has
    /// already waited for a DNS answer.
    pub fn decide_connection(
        &self,
        req: &ConnRequest,
        reverse: &dyn ReverseLookup,
        pended: bool,
        now_ms: u64,
    ) -> Outcome {
        let Some((section, location, resolver)) = self.profile(&req.profile) else {
            return not_governed();
        };
        let found = resolver.lock().lookup(
            req.process.pid,
            Some(req.remote_ip),
            req.connect_host.as_deref(),
            now_ms,
        );
        let (names, resolution) = match found {
            Lookup::Known(names, how) => (names, how),
            Lookup::Reverse(ip) => {
                // The lookup runs with no lock held, bounded; its answer goes
                // to the resolver whose settings asked for it, which a
                // concurrent policy edit may have retired, harmlessly.
                let answer = reverse.reverse(ip, REVERSE_TIMEOUT);
                resolver.lock().store_reverse(ip, answer, now_ms)
            }
        };
        let (pend_limit, mode) = (resolver.settings.pend_ms, resolver.settings.mode);
        let port = match req.direction {
            ConnDirection::Outbound => req.remote_port,
            ConnDirection::Inbound => req.local_port,
        };
        let conn = NetConnection {
            direction: req.direction,
            protocol: req.protocol,
            remote_ip: Some(req.remote_ip),
            port,
            names: &names,
            unc_path: None,
            http_path: req.http_path.as_deref(),
        };
        let decision = section.evaluate(&conn, &location);
        // Only observed answers arrive after the connect; other modes have
        // nothing to wait for.
        let resolvable = mode == DnsMode::DnsResponseParse;
        // A first connection with no name yet would be decided without its
        // host name entries: let it wait briefly for the answer when one of
        // them could change the decision.
        if !pended
            && names.is_empty()
            && resolvable
            && pend_limit > 0
            && req.direction == ConnDirection::Outbound
            && name_could_change(section.source(), decision)
        {
            return Outcome {
                decision,
                event: None,
                message: None,
                pend_ms: Some(pend_limit),
            };
        }
        let hostname = names.first().cloned();
        let destination = hostname.clone().unwrap_or_else(|| match req.remote_ip {
            // Brackets keep the address apart from `:{port}`.
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        });
        self.finish(
            &section,
            decision,
            Ctx {
                process: req.process,
                session: req.session,
                app: &req.app,
                profile: &req.profile,
                direction: req.direction,
                protocol: req.protocol.number(req.remote_ip.is_ipv6()),
                local_ip: req.local_ip,
                local_port: Some(req.local_port),
                remote_ip: Some(req.remote_ip),
                remote_port: Some(req.remote_port),
                unc_path: None,
                hostname,
                resolution,
                destination,
                port: port.to_string(),
            },
            now_ms,
        )
    }

    /// Decides an access to a share, through a UNC path, the redirector's
    /// device path, or a mapped drive. Paths that are not on a share are
    /// not governed; malformed share paths fail closed (`Verdict::Deny`) for
    /// governed profiles.
    pub fn decide_share_access(&self, req: &ShareRequest, now_ms: u64) -> Outcome {
        let Some((section, location, _)) = self.profile(&req.profile) else {
            return not_governed();
        };
        let path = match self
            .drives
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .resolve(req.session, &req.path)
        {
            ShareResolution::NotShare => return not_governed(),
            ShareResolution::Share(path) => path,
            ShareResolution::MalformedShare => {
                // Verify the profile governs outbound accesses at the current location.
                let probe = NetConnection {
                    direction: ConnDirection::Outbound,
                    protocol: ConnProtocol::Tcp,
                    remote_ip: None,
                    port: 445,
                    names: &[],
                    unc_path: Some(""),
                    http_path: None,
                };
                if section.evaluate(&probe, &location).verdict == Verdict::NotGoverned {
                    return not_governed();
                }
                let decision = NetDecision {
                    verdict: Verdict::Deny,
                    rule: RuleRef::None,
                };
                return self.finish(
                    &section,
                    decision,
                    Ctx {
                        process: req.process,
                        session: req.session,
                        app: &req.app,
                        profile: &req.profile,
                        direction: ConnDirection::Outbound,
                        protocol: 6,
                        local_ip: None,
                        local_port: None,
                        remote_ip: None,
                        remote_port: None,
                        hostname: None,
                        resolution: Resolution::Redirector,
                        destination: req.path.clone(),
                        unc_path: Some(req.path.clone()),
                        port: "445".to_owned(),
                    },
                    now_ms,
                );
            }
        };
        let names = vec![server_name(&path)];
        let conn = NetConnection {
            direction: ConnDirection::Outbound,
            protocol: ConnProtocol::Tcp,
            remote_ip: None,
            port: 445,
            names: &names,
            unc_path: Some(&path),
            http_path: None,
        };
        let decision = section.evaluate(&conn, &location);
        self.finish(
            &section,
            decision,
            Ctx {
                process: req.process,
                session: req.session,
                app: &req.app,
                profile: &req.profile,
                direction: ConnDirection::Outbound,
                protocol: 6,
                local_ip: None,
                local_port: None,
                remote_ip: None,
                remote_port: None,
                hostname: names.first().cloned(),
                resolution: Resolution::Redirector,
                destination: path.clone(),
                unc_path: Some(path),
                port: "445".to_owned(),
            },
            now_ms,
        )
    }

    fn finish(
        &self,
        section: &CompiledSection,
        decision: NetDecision,
        c: Ctx<'_>,
        now_ms: u64,
    ) -> Outcome {
        let name = match decision.verdict {
            Verdict::NotGoverned => return not_governed(),
            Verdict::Deny => Some(event_names::DENIED),
            Verdict::Audit => Some(event_names::AUDITED),
            Verdict::Allow => {
                let n = section.source().allowed_sample;
                let mut counter = self
                    .allowed_counter
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let take = n > 0 && counter.is_multiple_of(u64::from(n));
                *counter = counter.wrapping_add(1);
                take.then_some(event_names::ALLOWED)
            }
        };
        let rule = section.rule_label(decision.rule);
        let notify = &section.source().notify;
        let message = (decision.blocked()
            && notify.enabled
            && self
                .throttle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .should_notify(notify.throttle, c.session, c.app, now_ms))
        .then(|| UserMessage {
            session: c.session,
            text: render_template(&notify.template, c.app, &c.destination, &c.port, &rule),
        });
        let event = name.map(|name| NetAppEvent {
            name,
            process: c.process,
            profile: c.profile.to_owned(),
            direction: c.direction,
            protocol: c.protocol,
            local_ip: c.local_ip,
            local_port: c.local_port,
            remote_ip: c.remote_ip,
            remote_port: c.remote_port,
            unc_path: c.unc_path,
            hostname: c.hostname,
            resolution: c.resolution,
            rule,
            rule_ref: decision.rule,
        });
        Outcome {
            decision,
            event,
            message,
            pend_ms: None,
        }
    }
}

struct Ctx<'a> {
    process: ProcessKey,
    session: u32,
    app: &'a str,
    profile: &'a str,
    direction: ConnDirection,
    protocol: u8,
    local_ip: Option<IpAddr>,
    local_port: Option<u16>,
    remote_ip: Option<IpAddr>,
    remote_port: Option<u16>,
    unc_path: Option<String>,
    hostname: Option<String>,
    resolution: Resolution,
    destination: String,
    port: String,
}

fn not_governed() -> Outcome {
    Outcome {
        decision: NetDecision {
            verdict: Verdict::NotGoverned,
            rule: RuleRef::None,
        },
        event: None,
        message: None,
        pend_ms: None,
    }
}

/// Whether an entry that matches on host names, evaluated before what
/// decided, would decide otherwise: learning the name could change the
/// decision.
fn name_could_change(section: &NetworkAppSection, decision: NetDecision) -> bool {
    use palisade_policy::netapp::{DestKind, NetAction};
    let before = |i: usize| match decision.rule {
        RuleRef::Default => true,
        RuleRef::Entry(d) => section.entries.get(d).is_some_and(|de| {
            let e = &section.entries[i];
            (e.priority, i) < (de.priority, d)
        }),
        RuleRef::EncryptedDns | RuleRef::Quic | RuleRef::None => false,
    };
    section.entries.iter().enumerate().any(|(i, e)| {
        // Only a change between blocked and let through is worth a wait.
        (e.action == NetAction::Deny) != decision.blocked()
            && matches!(
                e.dest_kind,
                DestKind::Hostname | DestKind::Tag | DestKind::Scope
            )
            && before(i)
    })
}

#[cfg(test)]
mod share_security_tests {
    use palisade_core::platform::UtcTime;
    use palisade_policy::netapp::{
        DestKind, NetAction, NetEntry, NetLocation, NetProtocol, NoNetLibrary,
    };

    use super::*;

    fn share_req(profile: &str, path: &str) -> ShareRequest {
        ShareRequest {
            process: ProcessKey {
                pid: 9,
                created: UtcTime(1),
            },
            session: 1,
            app: "cmd.exe".to_owned(),
            profile: profile.to_owned(),
            path: path.to_owned(),
        }
    }

    fn deny_finance_section() -> NetworkAppSection {
        NetworkAppSection {
            entries: vec![NetEntry {
                action: NetAction::Deny,
                dest_kind: DestKind::Unc,
                value: "\\\\fileserver\\finance\\*".to_owned(),
                include_subdomains: false,
                include_subdirs: false,
                ports: None,
                protocol: NetProtocol::Any,
                url_path: None,
                priority: 0,
                comment: "finance share".to_owned(),
                location: Vec::new(),
            }],
            ..NetworkAppSection::default()
        }
    }

    #[test]
    fn share_evasion_forms_and_malformed_paths_fail_closed() {
        let c = NetController::new(IntranetDefinition::default(), DnsSettings::default());
        c.update_section("p", &deny_finance_section(), &NoNetLibrary)
            .unwrap();
        c.drive_mapped(1, 'Z', "\\\\fileserver\\finance");

        // All equivalent Windows share path forms must resolve and hit the deny rule.
        for path in [
            "\\\\?\\unc\\fileserver\\finance\\q4.xlsx",
            "\\??\\unc\\fileserver\\finance\\q4.xlsx",
            "\\\\.\\UNC\\fileserver\\finance\\q4.xlsx",
            "\\\\?\\GLOBALROOT\\Device\\Mup\\fileserver\\finance\\q4.xlsx",
            "\\Device\\Mup\\;LanmanRedirector\\;Z:000000000001a2b3\\fileserver\\finance\\q4.xlsx",
            "\\??\\Z:\\q4.xlsx",
            "\\\\.\\Z:\\q4.xlsx",
            "\\\\fileserver\\finance\\.\\q4.xlsx",
            "Z:\\sub\\..\\q4.xlsx",
        ] {
            let outcome = c.decide_share_access(&share_req("p", path), 0);
            assert_eq!(outcome.decision.verdict, Verdict::Deny, "{path}");
            assert_eq!(outcome.decision.rule, RuleRef::Entry(0), "{path}");
        }

        // Malformed share paths must fail closed (`Verdict::Deny`), not `NotGoverned`.
        for malformed in [
            "Z:\\..\\..\\secret.xlsx",
            "\\\\fileserver\\finance\\..\\other\\file.xlsx",
            "\\\\?\\UNC\\",
            "\\Device\\Mup\\;LanmanRedirector",
        ] {
            let outcome = c.decide_share_access(&share_req("p", malformed), 0);
            assert_eq!(outcome.decision.verdict, Verdict::Deny, "{malformed}");
            assert_eq!(
                outcome.event.as_ref().map(|e| e.name),
                Some(event_names::DENIED),
                "{malformed}"
            );
        }

        // Ungoverned profiles and non-share paths remain `NotGoverned`.
        assert_eq!(
            c.decide_share_access(&share_req("unknown", "Z:\\..\\..\\secret"), 0)
                .decision
                .verdict,
            Verdict::NotGoverned
        );
        assert_eq!(
            c.decide_share_access(&share_req("p", "C:\\Windows\\notepad.exe"), 0)
                .decision
                .verdict,
            Verdict::NotGoverned
        );

        // Location-excluded profile stays `NotGoverned` even on malformed share paths.
        let mut loc_section = deny_finance_section();
        loc_section.location = vec![NetLocation::VpnConnected(true)];
        c.update_section("vpn_only", &loc_section, &NoNetLibrary)
            .unwrap();
        c.set_location(LocationFacts {
            vpn_connected: Some(false),
            ..LocationFacts::default()
        });
        assert_eq!(
            c.decide_share_access(&share_req("vpn_only", "Z:\\..\\..\\secret"), 0)
                .decision
                .verdict,
            Verdict::NotGoverned
        );
    }
}
