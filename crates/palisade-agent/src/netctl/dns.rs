//! Host name resolution for network rules (#176).
//!
//! Host name entries are matched against the names an address is known
//! by. The agent learns them in one of four ways, chosen by
//! [`DnsMode`]:
//!
//! - `dns_response_parse`: the DNS answers the agent observes (the OS DNS
//!   client trace, or a DNS callout) are parsed with [`parse_response`] and
//!   their addresses mapped to the queried name, and every name in the
//!   CNAME chain, for the record's TTL.
//! - `dns_cache`: the resolver cache is read with a [`ResolverCache`] and
//!   loaded the same way.
//! - `reverse_dns`: addresses in the listed ranges only are looked up with a
//!   [`ReverseLookup`]; answers are kept in a bounded cache.
//! - `disable_lookup`: nothing is resolved. Behind a proxy, the `CONNECT`
//!   host the agent observes is the name ([`NameResolver::names_for`]'s
//!   `connect_host`).
//!
//! With `multiple_hosts_same_ip`, many names share one address (CDNs), so a
//! device-wide address-to-name map would attribute one site's name to
//! another's connection. The map is then kept per process: a connection
//! takes its names only from the answers to its own process's queries.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use palisade_policy::netapp::dest::parse_block;
use palisade_policy::netapp::{DnsMode, DnsSettings, fold_host};
use palisade_policy::ops::net::{IpRange, canonical};

/// Most names kept for one address.
pub const MAX_NAMES_PER_IP: usize = 8;
/// Most addresses in the device-wide map.
pub const MAX_MAP_ENTRIES: usize = 65_536;
/// Most addresses kept per process with `multiple_hosts_same_ip`.
pub const MAX_PER_PROCESS: usize = 1_024;
/// Most processes tracked with `multiple_hosts_same_ip`.
pub const MAX_PROCESSES: usize = 4_096;
/// Shortest TTL honoured, in seconds, so a zero-TTL answer still covers the
/// connection that follows it.
pub const MIN_TTL_SECS: u32 = 30;
/// Longest TTL honoured, in seconds.
pub const MAX_TTL_SECS: u32 = 86_400;

/// How long a reverse lookup may take before it counts as failed.
pub const REVERSE_TIMEOUT: Duration = Duration::from_millis(500);

/// One address record of a DNS answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    /// The name that was asked for, folded.
    pub query: String,
    /// The names of the CNAME chain, folded, after the query, up to the
    /// address record's owner.
    pub aliases: Vec<String>,
    /// The address.
    pub ip: IpAddr,
    /// The address record's TTL in seconds.
    pub ttl: u32,
    /// The TTLs of the CNAME records of the chain: the `k`th is the CNAME
    /// from the `k`th name (the query is 0) to the next. Empty when the
    /// source does not report them, such as a resolver cache.
    pub cname_ttls: Vec<u32>,
}

impl DnsAnswer {
    /// Each name of the chain with how long its association with the
    /// address holds: the shortest TTL of the records that support it,
    /// the CNAMEs from that name on and the address record.
    #[must_use]
    pub fn names_with_ttl(&self) -> Vec<(&str, u32)> {
        let names: Vec<&str> = core::iter::once(self.query.as_str())
            .chain(self.aliases.iter().map(String::as_str))
            .collect();
        let mut ttl = self.ttl;
        let mut out = vec![("", 0); names.len()];
        for (k, name) in names.iter().enumerate().rev() {
            if let Some(c) = self.cname_ttls.get(k) {
                ttl = ttl.min(*c);
            }
            out[k] = (name, ttl);
        }
        out
    }
}

/// Parses a DNS response message (RFC 1035 wire format) into its address
/// records. Malformed or truncated messages give `None`.
#[must_use]
pub fn parse_response(msg: &[u8]) -> Option<Vec<DnsAnswer>> {
    let mut r = Reader { msg, pos: 0 };
    let _id = r.u16()?;
    let flags = r.u16()?;
    // Must be a response, with no error.
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None;
    }
    let qd = r.u16()?;
    let an = r.u16()?;
    let _ns = r.u16()?;
    let _ar = r.u16()?;
    if qd != 1 || an > 512 {
        return None;
    }
    let query = fold_host(&r.name()?);
    r.skip(4)?;
    let mut cnames: Vec<(String, String, u32)> = Vec::new();
    let mut records: Vec<(String, IpAddr, u32)> = Vec::new();
    for _ in 0..an {
        let owner = fold_host(&r.name()?);
        let rtype = r.u16()?;
        let _class = r.u16()?;
        let ttl = r.u32()?;
        let len = usize::from(r.u16()?);
        let start = r.pos;
        let end = start.checked_add(len).filter(|e| *e <= msg.len())?;
        match (rtype, len) {
            (1, 4) => {
                let b: [u8; 4] = msg.get(start..end)?.try_into().ok()?;
                records.push((owner, IpAddr::V4(Ipv4Addr::from(b)), ttl));
            }
            (28, 16) => {
                let b: [u8; 16] = msg.get(start..end)?.try_into().ok()?;
                records.push((owner, canonical(IpAddr::V6(Ipv6Addr::from(b))), ttl));
            }
            (5, _) => {
                let target = fold_host(&r.name()?);
                cnames.push((owner, target, ttl));
            }
            _ => {}
        }
        r.pos = end;
    }
    // Walk the CNAME chain from the query, bounded.
    let mut chain = vec![query.clone()];
    let mut cname_ttls = Vec::new();
    while chain.len() <= 16 {
        let last = chain.last().cloned().unwrap_or_default();
        match cnames.iter().find(|(o, _, _)| *o == last) {
            Some((_, t, ttl)) if !chain.contains(t) => {
                chain.push(t.clone());
                cname_ttls.push(*ttl);
            }
            _ => break,
        }
    }
    Some(
        records
            .into_iter()
            .filter_map(|(owner, ip, ttl)| {
                // The address belongs to its owner and the names before it.
                let at = chain.iter().position(|n| *n == owner)?;
                Some(DnsAnswer {
                    query: query.clone(),
                    aliases: chain[1..=at].to_vec(),
                    ip,
                    ttl,
                    cname_ttls: cname_ttls[..at].to_vec(),
                })
            })
            .collect(),
    )
}

struct Reader<'a> {
    msg: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u16(&mut self) -> Option<u16> {
        let b = self.msg.get(self.pos..self.pos.checked_add(2)?)?;
        self.pos += 2;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.msg.get(self.pos..self.pos.checked_add(4)?)?;
        self.pos += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.msg.len())?;
        self.pos = end;
        Some(())
    }

    /// Reads a possibly compressed name, leaving `pos` after it.
    fn name(&mut self) -> Option<String> {
        let mut out = String::new();
        let mut pos = self.pos;
        let mut resume = None;
        let mut jumps = 0;
        loop {
            let len = *self.msg.get(pos)?;
            match len {
                0 => {
                    pos += 1;
                    break;
                }
                l if l & 0xc0 == 0xc0 => {
                    let lo = *self.msg.get(pos + 1)?;
                    if resume.is_none() {
                        resume = Some(pos + 2);
                    }
                    jumps += 1;
                    if jumps > 32 {
                        return None;
                    }
                    pos = (usize::from(l & 0x3f) << 8) | usize::from(lo);
                }
                l if l & 0xc0 == 0 => {
                    let start = pos + 1;
                    let label = self.msg.get(start..start + usize::from(l))?;
                    if !out.is_empty() {
                        out.push('.');
                    }
                    for &b in label {
                        // Names are ASCII; anything else cannot match a rule.
                        out.push(if b.is_ascii_graphic() {
                            char::from(b)
                        } else {
                            '?'
                        });
                    }
                    if out.len() > 253 {
                        return None;
                    }
                    pos = start + usize::from(l);
                }
                _ => return None,
            }
        }
        self.pos = resume.unwrap_or(pos);
        Some(out)
    }
}

/// The resolver cache (`dns_cache`): every cached name and its addresses.
pub trait ResolverCache {
    /// The cache's address records.
    fn entries(&self) -> Vec<DnsAnswer>;
}

/// A reverse lookup (`reverse_dns`). It is called without any of the
/// controller's locks held.
pub trait ReverseLookup {
    /// The names `ip` resolves to, or `None` on failure. A lookup that has
    /// not finished within `timeout` gives up and returns `None`.
    fn reverse(&self, ip: IpAddr, timeout: Duration) -> Option<Vec<String>>;
}

/// No reverse lookups.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoReverse;

impl ReverseLookup for NoReverse {
    fn reverse(&self, _: IpAddr, _: Duration) -> Option<Vec<String>> {
        None
    }
}

/// The names of a connection's other end, or the reverse lookup needed to
/// learn them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The names, and how they were learnt.
    Known(Vec<String>, Resolution),
    /// The address must be looked up ([`NameResolver::store_reverse`]).
    Reverse(IpAddr),
}

/// How a connection's names were learnt, as events report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Resolution {
    /// From DNS answers the agent observed.
    DnsResponse,
    /// From the resolver cache.
    DnsCache,
    /// From a reverse lookup.
    ReverseDns,
    /// From a proxy `CONNECT` request.
    ProxyConnect,
    /// From the share path of a redirector access.
    Redirector,
    /// No name is known.
    None,
}

impl Resolution {
    /// The name, as events carry it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsResponse => "dns_response_parse",
            Self::DnsCache => "dns_cache",
            Self::ReverseDns => "reverse_dns",
            Self::ProxyConnect => "proxy_connect",
            Self::Redirector => "redirector",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Names {
    /// Folded names and when each expires (monotonic ms).
    names: Vec<(String, u64)>,
}

impl Names {
    fn insert(&mut self, name: &str, expires: u64) {
        if let Some(n) = self.names.iter_mut().find(|(n, _)| n == name) {
            n.1 = n.1.max(expires);
            return;
        }
        if self.names.len() >= MAX_NAMES_PER_IP {
            // Replace the name that expires first.
            if let Some(i) = self
                .names
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, e))| *e)
                .map(|(i, _)| i)
            {
                self.names.swap_remove(i);
            }
        }
        self.names.push((name.to_owned(), expires));
    }

    fn live(&self, now: u64) -> impl Iterator<Item = &str> {
        self.names
            .iter()
            .filter(move |(_, e)| *e > now)
            .map(|(n, _)| n.as_str())
    }
}

/// A bounded address-to-names map with expiry.
#[derive(Clone, Debug)]
struct IpMap {
    map: HashMap<IpAddr, Names>,
    order: VecDeque<IpAddr>,
    capacity: usize,
}

impl IpMap {
    fn new(capacity: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    fn insert(&mut self, ip: IpAddr, name: &str, expires: u64) {
        let ip = canonical(ip);
        if !self.map.contains_key(&ip) {
            while self.map.len() >= self.capacity {
                match self.order.pop_front() {
                    Some(old) => {
                        self.map.remove(&old);
                    }
                    None => break,
                }
            }
            self.order.push_back(ip);
        }
        self.map.entry(ip).or_default().insert(name, expires);
    }

    fn names(&self, ip: IpAddr, now: u64) -> Vec<String> {
        self.map
            .get(&canonical(ip))
            .map(|n| n.live(now).map(str::to_owned).collect())
            .unwrap_or_default()
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

/// The names the agent knows addresses by, under one [`DnsSettings`].
#[derive(Debug)]
pub struct NameResolver {
    settings: DnsSettings,
    reverse_ranges: Vec<IpRange>,
    /// Device-wide map, unless `multiple_hosts_same_ip`.
    shared: IpMap,
    /// Per-process maps, with `multiple_hosts_same_ip`.
    per_process: HashMap<u32, IpMap>,
    process_order: VecDeque<u32>,
    /// Reverse answers (`reverse_dns`): names, or none, and expiry.
    reverse: HashMap<IpAddr, (Vec<String>, u64)>,
    reverse_order: VecDeque<IpAddr>,
    source: Resolution,
}

impl NameResolver {
    /// A resolver with no names yet. Invalid reverse ranges are skipped
    /// (the policy linter reports them).
    #[must_use]
    pub fn new(settings: DnsSettings) -> Self {
        let reverse_ranges = settings
            .reverse_ranges
            .iter()
            .filter_map(|r| parse_block(r).ok())
            .collect();
        let source = match settings.mode {
            DnsMode::DnsResponseParse => Resolution::DnsResponse,
            DnsMode::DnsCache => Resolution::DnsCache,
            DnsMode::ReverseDns => Resolution::ReverseDns,
            DnsMode::DisableLookup => Resolution::ProxyConnect,
        };
        Self {
            settings,
            reverse_ranges,
            shared: IpMap::new(MAX_MAP_ENTRIES),
            per_process: HashMap::new(),
            process_order: VecDeque::new(),
            reverse: HashMap::new(),
            reverse_order: VecDeque::new(),
            source,
        }
    }

    /// The settings.
    #[must_use]
    pub fn settings(&self) -> &DnsSettings {
        &self.settings
    }

    /// Whether the device-wide address-to-name map is in use.
    #[must_use]
    pub fn ip_cache_enabled(&self) -> bool {
        !self.settings.multiple_hosts_same_ip
    }

    /// How many addresses the device-wide map holds.
    #[must_use]
    pub fn shared_len(&self) -> usize {
        self.shared.len()
    }

    fn expiry(now_ms: u64, ttl: u32) -> u64 {
        let ttl = ttl.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        now_ms.saturating_add(u64::from(ttl) * 1000)
    }

    /// Records answers the process `pid` received (`dns_response_parse`,
    /// or `dns_cache` with `pid` 0). Ignored in other modes.
    pub fn observe(&mut self, pid: u32, answers: &[DnsAnswer], now_ms: u64) {
        if !matches!(
            self.settings.mode,
            DnsMode::DnsResponseParse | DnsMode::DnsCache
        ) {
            return;
        }
        for a in answers {
            let names = a.names_with_ttl();
            if self.settings.multiple_hosts_same_ip {
                if pid == 0 {
                    // A cache entry has no process; it cannot be attributed.
                    // (Policy lint rejects `dns_cache` with this option.)
                    continue;
                }
                let map = self.process_map(pid);
                for (n, ttl) in names {
                    map.insert(a.ip, n, Self::expiry(now_ms, ttl));
                }
            } else {
                for (n, ttl) in names {
                    self.shared.insert(a.ip, n, Self::expiry(now_ms, ttl));
                }
            }
        }
    }

    fn process_map(&mut self, pid: u32) -> &mut IpMap {
        if !self.per_process.contains_key(&pid) {
            while self.per_process.len() >= MAX_PROCESSES {
                match self.process_order.pop_front() {
                    Some(old) => {
                        self.per_process.remove(&old);
                    }
                    None => break,
                }
            }
            self.process_order.push_back(pid);
        }
        self.per_process
            .entry(pid)
            .or_insert_with(|| IpMap::new(MAX_PER_PROCESS))
    }

    /// Forgets a process that exited.
    pub fn process_exited(&mut self, pid: u32) {
        self.per_process.remove(&pid);
        self.process_order.retain(|p| *p != pid);
    }

    /// Loads entries read from the resolver cache (`dns_cache`). Read the
    /// cache with [`ResolverCache::entries`] first, outside any lock.
    pub fn load_cache(&mut self, entries: &[DnsAnswer], now_ms: u64) {
        if self.settings.mode == DnsMode::DnsCache {
            self.observe(0, entries, now_ms);
        }
    }

    /// Reloads the resolver cache (`dns_cache`).
    pub fn refresh_cache(&mut self, cache: &dyn ResolverCache, now_ms: u64) {
        if self.settings.mode == DnsMode::DnsCache {
            self.load_cache(&cache.entries(), now_ms);
        }
    }

    /// The names of the other end of a connection from `pid` to `ip` that
    /// are known without asking anyone, or the reverse lookup to make.
    /// `connect_host` is the proxy `CONNECT` host, when the agent saw one.
    pub fn lookup(
        &self,
        pid: u32,
        ip: Option<IpAddr>,
        connect_host: Option<&str>,
        now_ms: u64,
    ) -> Lookup {
        // An observed CONNECT host is the most direct name in every mode.
        if let Some(h) = connect_host.map(fold_host).filter(|h| !h.is_empty()) {
            return Lookup::Known(vec![h], Resolution::ProxyConnect);
        }
        let Some(ip) = ip.map(canonical) else {
            return Lookup::Known(Vec::new(), Resolution::None);
        };
        let names = match self.settings.mode {
            DnsMode::DisableLookup => Vec::new(),
            DnsMode::DnsResponseParse | DnsMode::DnsCache => {
                if self.settings.multiple_hosts_same_ip {
                    self.per_process
                        .get(&pid)
                        .map(|m| m.names(ip, now_ms))
                        .unwrap_or_default()
                } else {
                    self.shared.names(ip, now_ms)
                }
            }
            DnsMode::ReverseDns => {
                if !self.reverse_ranges.iter().any(|r| r.contains(ip)) {
                    Vec::new()
                } else {
                    match self.reverse.get(&ip) {
                        Some((names, expires)) if *expires > now_ms => names.clone(),
                        _ => return Lookup::Reverse(ip),
                    }
                }
            }
        };
        let (names, how) = self.labelled(names);
        Lookup::Known(names, how)
    }

    /// The names of the other end of a connection, and how they were
    /// learnt, making the reverse lookup if one is needed. The controller
    /// uses [`Self::lookup`] and [`Self::store_reverse`] instead, so the
    /// lookup runs without its lock held.
    pub fn names_for(
        &mut self,
        pid: u32,
        ip: Option<IpAddr>,
        connect_host: Option<&str>,
        reverse: &dyn ReverseLookup,
        now_ms: u64,
    ) -> (Vec<String>, Resolution) {
        match self.lookup(pid, ip, connect_host, now_ms) {
            Lookup::Known(names, how) => (names, how),
            Lookup::Reverse(ip) => {
                let answer = reverse.reverse(ip, REVERSE_TIMEOUT);
                self.store_reverse(ip, answer, now_ms)
            }
        }
    }

    /// Stores the answer to a reverse lookup [`Self::lookup`] asked for,
    /// and gives the names and how they were learnt.
    pub fn store_reverse(
        &mut self,
        ip: IpAddr,
        answer: Option<Vec<String>>,
        now_ms: u64,
    ) -> (Vec<String>, Resolution) {
        let ip = canonical(ip);
        let names: Vec<String> = answer
            .unwrap_or_default()
            .iter()
            .map(|n| fold_host(n))
            .filter(|n| !n.is_empty())
            .take(MAX_NAMES_PER_IP)
            .collect();
        let capacity = usize::try_from(self.settings.reverse_max_entries)
            .unwrap_or(usize::MAX)
            .max(1);
        if !self.reverse.contains_key(&ip) {
            while self.reverse.len() >= capacity {
                match self.reverse_order.pop_front() {
                    Some(old) => {
                        self.reverse.remove(&old);
                    }
                    None => break,
                }
            }
            self.reverse_order.push_back(ip);
        }
        let expires =
            now_ms.saturating_add(u64::from(self.settings.reverse_ttl_secs.max(1)) * 1000);
        self.reverse.insert(ip, (names.clone(), expires));
        self.labelled(names)
    }

    fn labelled(&self, names: Vec<String>) -> (Vec<String>, Resolution) {
        if names.is_empty() {
            (names, Resolution::None)
        } else {
            (names, self.source)
        }
    }

    /// How many reverse answers are cached.
    #[must_use]
    pub fn reverse_len(&self) -> usize {
        self.reverse.len()
    }
}

#[cfg(test)]
pub(crate) mod wire {
    //! Builds DNS responses for tests.

    use std::net::IpAddr;

    fn name(out: &mut Vec<u8>, n: &str) {
        for label in n.split('.') {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }

    /// A response to `query` with CNAMEs `chain` and address records for
    /// the last name in the chain.
    pub(crate) fn response(query: &str, chain: &[&str], ips: &[IpAddr], ttl: u32) -> Vec<u8> {
        response_ttls(query, chain, ips, ttl, ttl)
    }

    /// As [`response`], with the CNAMEs' TTL apart from the addresses'.
    pub(crate) fn response_ttls(
        query: &str,
        chain: &[&str],
        ips: &[IpAddr],
        cname_ttl: u32,
        ttl: u32,
    ) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
        let an = u16::try_from(chain.len() + ips.len()).unwrap();
        m.extend_from_slice(&an.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        name(&mut m, query);
        m.extend_from_slice(&[0, 1, 0, 1]);
        let mut owner_ptr = 12_u16;
        let mut prev = query.to_owned();
        for target in chain {
            // Owner is a pointer to the previous name.
            m.extend_from_slice(&(0xc000 | owner_ptr).to_be_bytes());
            m.extend_from_slice(&[0, 5, 0, 1]);
            m.extend_from_slice(&cname_ttl.to_be_bytes());
            let mut rdata = Vec::new();
            name(&mut rdata, target);
            m.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            owner_ptr = u16::try_from(m.len()).unwrap();
            m.extend_from_slice(&rdata);
            prev = (*target).to_owned();
        }
        let _ = prev;
        for ip in ips {
            m.extend_from_slice(&(0xc000 | owner_ptr).to_be_bytes());
            match ip {
                IpAddr::V4(v4) => {
                    m.extend_from_slice(&[0, 1, 0, 1]);
                    m.extend_from_slice(&ttl.to_be_bytes());
                    m.extend_from_slice(&[0, 4]);
                    m.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    m.extend_from_slice(&[0, 28, 0, 1]);
                    m.extend_from_slice(&ttl.to_be_bytes());
                    m.extend_from_slice(&[0, 16]);
                    m.extend_from_slice(&v6.octets());
                }
            }
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_answers_with_cname_chains() {
        let msg = wire::response(
            "www.example.org",
            &["edge.cdn.example.net"],
            &[ip("192.0.2.10"), ip("2001:db8::10")],
            120,
        );
        let a = parse_response(&msg).unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].query, "www.example.org");
        assert_eq!(a[0].aliases, vec!["edge.cdn.example.net".to_owned()]);
        assert_eq!(a[0].ip, ip("192.0.2.10"));
        assert_eq!(a[1].ip, ip("2001:db8::10"));
        assert_eq!(a[0].ttl, 120);
    }

    #[test]
    fn cname_ttls_limit_the_alias_associations() {
        // The query's CNAME lives 60 s, the edge's address 300 s.
        let msg = wire::response_ttls(
            "www.example.org",
            &["edge.cdn.example.net"],
            &[ip("192.0.2.10")],
            60,
            300,
        );
        let a = parse_response(&msg).unwrap();
        assert_eq!(a[0].cname_ttls, vec![60]);
        assert_eq!(
            a[0].names_with_ttl(),
            vec![("www.example.org", 60), ("edge.cdn.example.net", 300)]
        );
        let mut r = NameResolver::new(DnsSettings::default());
        r.observe(1, &a, 0);
        let names = |r: &NameResolver, at| match r.lookup(1, Some(ip("192.0.2.10")), None, at) {
            Lookup::Known(n, _) => n,
            Lookup::Reverse(_) => unreachable!(),
        };
        assert_eq!(names(&r, 59_000).len(), 2);
        // After the CNAME expires only the target keeps the address.
        assert_eq!(names(&r, 61_000), vec!["edge.cdn.example.net".to_owned()]);
        assert!(names(&r, 301_000).is_empty());

        // A chain of two: each name takes the shortest TTL from it on.
        let msg = wire::response_ttls(
            "a.example",
            &["b.example", "c.example"],
            &[ip("192.0.2.1")],
            40,
            35,
        );
        let a = parse_response(&msg).unwrap();
        assert_eq!(
            a[0].names_with_ttl(),
            vec![("a.example", 35), ("b.example", 35), ("c.example", 35)]
        );
        // An address record owned by a middle name of the chain belongs to
        // it and the names before it only.
        let mid = DnsAnswer {
            query: "a.example".into(),
            aliases: vec!["b.example".into()],
            ip: ip("192.0.2.2"),
            ttl: 500,
            cname_ttls: vec![90],
        };
        assert_eq!(
            mid.names_with_ttl(),
            vec![("a.example", 90), ("b.example", 500)]
        );
    }

    #[test]
    fn address_records_of_a_middle_name_stop_there() {
        let mut msg = wire::response_ttls("a.example", &["b.example"], &[ip("192.0.2.3")], 60, 60);
        // Re-point the address record's owner at the query (offset 12).
        let n = msg.len();
        msg[n - 16] = 0xc0;
        msg[n - 15] = 12;
        let a = parse_response(&msg).unwrap();
        assert_eq!(a.len(), 1);
        assert!(a[0].aliases.is_empty());
        assert!(a[0].cname_ttls.is_empty());
    }

    #[test]
    fn rejects_malformed_messages() {
        let good = wire::response("a.example", &[], &[ip("192.0.2.1")], 60);
        for cut in 0..good.len() {
            let _ = parse_response(&good[..cut]);
        }
        assert!(parse_response(&good[..good.len() - 1]).is_none());
        let mut query = good.clone();
        query[2] = 0x01; // not a response
        assert!(parse_response(&query).is_none());
        let mut err = good.clone();
        err[3] = 0x83; // NXDOMAIN
        assert!(parse_response(&err).is_none());
        // A pointer loop.
        let mut lp = vec![0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        lp.extend_from_slice(&[0xc0, 12]);
        assert!(parse_response(&lp).is_none());
    }

    #[test]
    fn shared_map_expires() {
        let mut r = NameResolver::new(DnsSettings::default());
        let a = parse_response(&wire::response("a.example", &[], &[ip("192.0.2.1")], 60)).unwrap();
        r.observe(10, &a, 1_000);
        let (n, how) = r.names_for(99, Some(ip("192.0.2.1")), None, &NoReverse, 2_000);
        assert_eq!(
            (n, how),
            (vec!["a.example".to_owned()], Resolution::DnsResponse)
        );
        let (n, _) = r.names_for(99, Some(ip("192.0.2.1")), None, &NoReverse, 62_000);
        assert!(n.is_empty());
        // Mapped IPv4 is the same address.
        r.observe(10, &a, 70_000);
        let (n, _) = r.names_for(1, Some(ip("::ffff:192.0.2.1")), None, &NoReverse, 70_001);
        assert_eq!(n.len(), 1);
    }

    #[test]
    fn names_per_ip_are_bounded() {
        let mut r = NameResolver::new(DnsSettings::default());
        for i in 0_u64..20 {
            let q = format!("h{i}.example");
            let a = parse_response(&wire::response(&q, &[], &[ip("192.0.2.1")], 60)).unwrap();
            r.observe(1, &a, i);
        }
        let (n, _) = r.names_for(1, Some(ip("192.0.2.1")), None, &NoReverse, 100);
        assert_eq!(n.len(), MAX_NAMES_PER_IP);
    }

    #[test]
    fn multiple_hosts_same_ip_is_per_process() {
        let mut r = NameResolver::new(DnsSettings {
            multiple_hosts_same_ip: true,
            ..DnsSettings::default()
        });
        assert!(!r.ip_cache_enabled());
        let cdn = ip("198.51.100.80");
        let good = parse_response(&wire::response("app.example.com", &[], &[cdn], 60)).unwrap();
        let other = parse_response(&wire::response("bad.example.net", &[], &[cdn], 60)).unwrap();
        r.observe(100, &good, 0);
        r.observe(200, &other, 0);
        assert_eq!(r.shared_len(), 0);
        let (n, _) = r.names_for(100, Some(cdn), None, &NoReverse, 1);
        assert_eq!(n, vec!["app.example.com".to_owned()]);
        let (n, _) = r.names_for(200, Some(cdn), None, &NoReverse, 1);
        assert_eq!(n, vec!["bad.example.net".to_owned()]);
        let (n, _) = r.names_for(300, Some(cdn), None, &NoReverse, 1);
        assert!(n.is_empty());
        r.process_exited(100);
        assert!(
            r.names_for(100, Some(cdn), None, &NoReverse, 1)
                .0
                .is_empty()
        );
    }

    struct Cache;
    impl ResolverCache for Cache {
        fn entries(&self) -> Vec<DnsAnswer> {
            vec![DnsAnswer {
                query: "intranet.corp.example".into(),
                aliases: Vec::new(),
                ip: "10.1.1.1".parse().unwrap(),
                ttl: 300,
                cname_ttls: Vec::new(),
            }]
        }
    }

    #[test]
    fn dns_cache_mode() {
        let mut r = NameResolver::new(DnsSettings {
            mode: DnsMode::DnsCache,
            ..DnsSettings::default()
        });
        r.refresh_cache(&Cache, 0);
        let (n, how) = r.names_for(5, Some(ip("10.1.1.1")), None, &NoReverse, 1);
        assert_eq!(n, vec!["intranet.corp.example".to_owned()]);
        assert_eq!(how, Resolution::DnsCache);
    }

    struct CountingReverse(Cell<u32>);
    impl ReverseLookup for CountingReverse {
        fn reverse(&self, ip: IpAddr, _: Duration) -> Option<Vec<String>> {
            self.0.set(self.0.get() + 1);
            Some(vec![format!("host-{ip}.corp.example.").replace(':', "-")])
        }
    }

    #[test]
    fn reverse_dns_is_bounded_cached_and_listed_only() {
        let mut r = NameResolver::new(DnsSettings {
            mode: DnsMode::ReverseDns,
            reverse_ranges: vec!["10.0.0.0/24".into()],
            reverse_max_entries: 2,
            reverse_ttl_secs: 10,
            ..DnsSettings::default()
        });
        let lk = CountingReverse(Cell::new(0));
        let (n, how) = r.names_for(1, Some(ip("10.0.0.1")), None, &lk, 0);
        assert_eq!(n, vec!["host-10.0.0.1.corp.example".to_owned()]);
        assert_eq!(how, Resolution::ReverseDns);
        let _ = r.names_for(1, Some(ip("10.0.0.1")), None, &lk, 5_000);
        assert_eq!(lk.0.get(), 1, "cached");
        let _ = r.names_for(1, Some(ip("10.0.0.1")), None, &lk, 11_000);
        assert_eq!(lk.0.get(), 2, "expired");
        let _ = r.names_for(1, Some(ip("192.0.2.1")), None, &lk, 0);
        assert_eq!(lk.0.get(), 2, "not a listed range");
        for i in 2..10 {
            let _ = r.names_for(1, Some(ip(&format!("10.0.0.{i}"))), None, &lk, 0);
        }
        assert_eq!(r.reverse_len(), 2);
        // Answers are ignored in this mode.
        let a = parse_response(&wire::response("x.example", &[], &[ip("10.0.0.200")], 60)).unwrap();
        r.observe(1, &a, 0);
        assert_eq!(r.shared_len(), 0);
    }

    #[test]
    fn disable_lookup_uses_connect_host() {
        let mut r = NameResolver::new(DnsSettings {
            mode: DnsMode::DisableLookup,
            ..DnsSettings::default()
        });
        let a = parse_response(&wire::response("x.example", &[], &[ip("192.0.2.9")], 60)).unwrap();
        r.observe(1, &a, 0);
        assert!(
            r.names_for(1, Some(ip("192.0.2.9")), None, &NoReverse, 1)
                .0
                .is_empty()
        );
        let (n, how) = r.names_for(1, Some(ip("10.0.0.8")), Some("Example.ORG."), &NoReverse, 1);
        assert_eq!(
            (n, how),
            (vec!["example.org".to_owned()], Resolution::ProxyConnect)
        );
    }
}
