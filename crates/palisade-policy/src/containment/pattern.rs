//! Resource patterns and the tries that index them (#173).
//!
//! Each section compiles its exceptions into one index, so evaluating an
//! operation walks the resource once rather than testing every exception:
//!
//! - file, registry and image paths: a trie of path components, with
//!   literal children in a map, `*`/`?` components tried in turn, and `**`
//!   matching any number of components;
//! - network destinations: a binary trie per address family for CIDR
//!   blocks, a trie of reversed DNS labels for domains, and a short list
//!   for address classes;
//! - devices: a list of whole-string wildcards.
//!
//! Every index answers one question: the lowest exception index whose
//! pattern matches the resource and whose operations include the
//! requested one. That is the first match in section order.

use std::collections::BTreeMap;
use std::net::IpAddr;

use palisade_core::upcase;

use super::model::{NetworkClass, NetworkDestination, NetworkPattern, Operation, PortRange};
use crate::scope::text::{IpRange, dns_suffix};

/// A variable a path pattern may start with, resolved per process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathVar {
    /// `%APPDIR%`: the folder of the contained process's image.
    AppDir,
    /// `%TEMP%`: the process user's temporary folder.
    Temp,
    /// `%USERPROFILE%`: the process user's profile folder.
    UserProfile,
}

impl PathVar {
    const ALL: [Self; 3] = [Self::AppDir, Self::Temp, Self::UserProfile];

    const fn token(self) -> &'static str {
        match self {
            Self::AppDir => "%APPDIR%",
            Self::Temp => "%TEMP%",
            Self::UserProfile => "%USERPROFILE%",
        }
    }

    const fn slot(self) -> usize {
        self as usize
    }
}

/// The per-process values of the [`PathVar`]s, as raw paths.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathVars {
    /// The folder of the contained process's image.
    pub app_dir: Option<String>,
    /// The process user's temporary folder.
    pub temp: Option<String>,
    /// The process user's profile folder.
    pub user_profile: Option<String>,
}

impl PathVars {
    fn get(&self, var: PathVar) -> Option<&str> {
        match var {
            PathVar::AppDir => self.app_dir.as_deref(),
            PathVar::Temp => self.temp.as_deref(),
            PathVar::UserProfile => self.user_profile.as_deref(),
        }
    }
}

/// One component of a path pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Comp {
    /// A literal, upper-cased with the NTFS upcase table.
    Lit(String),
    /// A component with `*` or `?`, upper-cased.
    Wild(Vec<char>),
    /// `**`: any number of components, including none.
    Globstar,
}

/// A parsed path pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PathPattern {
    pub(crate) var: Option<PathVar>,
    pub(crate) comps: Vec<Comp>,
}

impl PathPattern {
    /// Parses a pattern. `registry` canonicalises the hive name.
    pub(crate) fn parse(raw: &str, registry: bool) -> Result<Self, String> {
        if raw.trim().is_empty() {
            return Err("a path pattern must not be empty".to_owned());
        }
        if raw.chars().any(char::is_control) {
            return Err("a path pattern must not contain control characters".to_owned());
        }
        let mut rest = raw;
        let mut var = None;
        for v in PathVar::ALL {
            if let Some(after) = strip_prefix_ascii_ci(raw, v.token()) {
                if !(after.is_empty() || after.starts_with(['\\', '/'])) {
                    return Err(format!("`{}` must be followed by `\\`", v.token()));
                }
                var = Some(v);
                rest = after;
                break;
            }
        }
        if rest.contains('%') {
            return Err(
                "only `%APPDIR%`, `%TEMP%` and `%USERPROFILE%` may be used, at the start"
                    .to_owned(),
            );
        }
        let texts = if var.is_some() {
            split_relative(rest)
        } else {
            split_components(rest, registry)
        };
        let mut comps = Vec::with_capacity(texts.len());
        for text in texts {
            if text == "." || text == ".." {
                return Err("`.` and `..` components are not allowed".to_owned());
            }
            if text == "**" {
                if comps.last() != Some(&Comp::Globstar) {
                    comps.push(Comp::Globstar);
                }
            } else if text.contains("**") {
                return Err("`**` must be a whole component".to_owned());
            } else if text.contains(['*', '?']) {
                comps.push(Comp::Wild(text.chars().collect()));
            } else {
                comps.push(Comp::Lit(text));
            }
        }
        if var.is_none() && comps.is_empty() {
            return Err("a path pattern needs at least one component".to_owned());
        }
        Ok(Self { var, comps })
    }

    /// The number of literal characters: how specific the pattern is.
    pub(crate) fn specificity(&self) -> u32 {
        let lit: usize = self
            .comps
            .iter()
            .map(|c| match c {
                Comp::Lit(s) => s.chars().count() + 1,
                Comp::Wild(w) => w.iter().filter(|c| !matches!(c, '*' | '?')).count(),
                Comp::Globstar => 0,
            })
            .sum();
        let var = if self.var.is_some() { 8 } else { 0 };
        u32::try_from(lit + var).unwrap_or(u32::MAX)
    }
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| s.get(prefix.len()..))
        .flatten()
}

fn split_relative(s: &str) -> Vec<String> {
    s.split(['\\', '/'])
        .filter(|c| !c.is_empty())
        .map(upcase::fold)
        .collect()
}

/// The marker component that starts a UNC path.
pub(crate) const UNC: &str = "\\\\";

/// Splits a file or registry path into upper-cased components. A UNC path
/// starts with the [`UNC`] marker; a registry path's hive is canonical
/// (`HKLM`, `HKCU`, `HKU`, `HKCR`).
pub(crate) fn split_components(s: &str, registry: bool) -> Vec<String> {
    let unc = !registry && (s.starts_with("\\\\") || s.starts_with("//"));
    let mut out: Vec<String> = Vec::new();
    if unc {
        out.push(UNC.to_owned());
    }
    out.extend(
        s.split(['\\', '/'])
            .filter(|c| !c.is_empty())
            .map(upcase::fold),
    );
    if registry {
        canonical_hive(&mut out);
    }
    out
}

fn canonical_hive(comps: &mut Vec<String>) {
    let Some(first) = comps.first() else {
        return;
    };
    let short = match first.as_str() {
        "HKEY_LOCAL_MACHINE" => Some("HKLM"),
        "HKEY_CURRENT_USER" => Some("HKCU"),
        "HKEY_USERS" => Some("HKU"),
        "HKEY_CLASSES_ROOT" => Some("HKCR"),
        _ => None,
    };
    if let Some(short) = short {
        comps[0] = short.to_owned();
        return;
    }
    // Kernel spellings: `\REGISTRY\MACHINE\...` and `\REGISTRY\USER\...`.
    if first == "REGISTRY" && comps.len() >= 2 {
        let hive = match comps[1].as_str() {
            "MACHINE" => Some("HKLM"),
            "USER" => Some("HKU"),
            _ => None,
        };
        if let Some(hive) = hive {
            comps.splice(0..2, [hive.to_owned()]);
        }
    }
}

/// Splits a file path for matching: normalised first, so two spellings of
/// one path compare equal.
pub(crate) fn file_components(raw: &str) -> Vec<String> {
    split_components(palisade_core::path::normalize(raw).as_str(), false)
}

/// Whether `text` matches the `*`/`?` pattern `pattern` (both upper-cased).
pub(crate) fn wild_match(pattern: &[char], text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < text.len() {
        match pattern.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(&c) if c == '?' || c == text[ti] => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern[pi.min(pattern.len())..].iter().all(|c| *c == '*')
}

/// An exception's position and the operations it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Term {
    pub(crate) index: usize,
    pub(crate) ops: u32,
}

impl Term {
    const fn covers(self, op: Operation) -> bool {
        self.ops & op.bit() != 0
    }
}

fn first_covering(terms: &[Term], op: Operation, best: &mut Option<usize>) {
    if let Some(t) = terms.iter().find(|t| t.covers(op))
        && best.is_none_or(|b| t.index < b)
    {
        *best = Some(t.index);
    }
}

/// A trie of path components.
#[derive(Clone, Debug, Default)]
pub(crate) struct PathTrie {
    lit: BTreeMap<String, PathTrie>,
    wild: Vec<(Vec<char>, PathTrie)>,
    globstar: Option<Box<PathTrie>>,
    /// Terms of patterns that end here, by ascending index.
    terms: Vec<Term>,
    /// The lowest index anywhere in this subtree, to prune the search.
    min_index: Option<usize>,
}

impl PathTrie {
    /// Inserts a pattern's components. Inserts must come in ascending
    /// `term.index` order.
    pub(crate) fn insert(&mut self, comps: &[Comp], term: Term) {
        if self.min_index.is_none() {
            self.min_index = Some(term.index);
        }
        let Some((first, rest)) = comps.split_first() else {
            self.terms.push(term);
            return;
        };
        let child = match first {
            Comp::Lit(s) => self.lit.entry(s.clone()).or_default(),
            Comp::Wild(w) => {
                let pos = match self.wild.iter().position(|(p, _)| p == w) {
                    Some(pos) => pos,
                    None => {
                        self.wild.push((w.clone(), Self::default()));
                        self.wild.len() - 1
                    }
                };
                &mut self.wild[pos].1
            }
            Comp::Globstar => self.globstar.get_or_insert_with(Box::default),
        };
        child.insert(rest, term);
    }

    /// The lowest index of a pattern that matches `comps` and covers `op`.
    pub(crate) fn lookup(&self, comps: &[String], op: Operation) -> Option<usize> {
        let mut best = None;
        self.walk(comps, op, &mut best, &mut BTreeMap::new());
        best
    }

    /// `tried` holds, for each `**` node, the longest rest of the path it was
    /// tried on. It was then tried on every shorter rest too, so each node
    /// meets each rest once, however many `**` lead to it.
    fn walk(
        &self,
        comps: &[String],
        op: Operation,
        best: &mut Option<usize>,
        tried: &mut BTreeMap<*const Self, usize>,
    ) {
        match (self.min_index, *best) {
            (None, _) => return,
            (Some(min), Some(b)) if min >= b => return,
            _ => {}
        }
        if comps.is_empty() {
            first_covering(&self.terms, op, best);
        }
        if let Some(g) = &self.globstar {
            let node: *const Self = &raw const **g;
            let done = tried.get(&node).copied();
            if done.is_none_or(|done| comps.len() > done) {
                tried.insert(node, comps.len());
                let new = done.map_or(comps.len() + 1, |done| comps.len() - done);
                for k in 0..new {
                    g.walk(&comps[k..], op, best, tried);
                }
            }
        }
        if let Some((first, rest)) = comps.split_first() {
            if let Some(child) = self.lit.get(first) {
                child.walk(rest, op, best, tried);
            }
            for (pattern, child) in &self.wild {
                if wild_match(pattern, first) {
                    child.walk(rest, op, best, tried);
                }
            }
        }
    }
}

/// The index of a section's path exceptions.
#[derive(Clone, Debug, Default)]
pub(crate) struct PathIndex {
    plain: PathTrie,
    vars: [Option<PathTrie>; 3],
    registry: bool,
}

impl PathIndex {
    pub(crate) fn new(registry: bool) -> Self {
        Self {
            registry,
            ..Self::default()
        }
    }

    pub(crate) fn insert(&mut self, pattern: &PathPattern, term: Term) {
        match pattern.var {
            None => self.plain.insert(&pattern.comps, term),
            Some(v) => self.vars[v.slot()]
                .get_or_insert_with(PathTrie::default)
                .insert(&pattern.comps, term),
        }
    }

    /// Splits a resource the way this index's patterns were split.
    pub(crate) fn split(&self, raw: &str) -> Vec<String> {
        if self.registry {
            split_components(raw, true)
        } else {
            file_components(raw)
        }
    }

    pub(crate) fn lookup(&self, comps: &[String], op: Operation, vars: &PathVars) -> Option<usize> {
        let mut best = self.plain.lookup(comps, op);
        for v in PathVar::ALL {
            let (Some(trie), Some(value)) = (&self.vars[v.slot()], vars.get(v)) else {
                continue;
            };
            let base = self.split(value);
            if base.is_empty() || !comps.starts_with(&base) {
                continue;
            }
            if let Some(i) = trie.lookup(&comps[base.len()..], op)
                && best.is_none_or(|b| i < b)
            {
                best = Some(i);
            }
        }
        best
    }
}

/// A network exception's position, operations and ports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetTerm {
    pub(crate) term: Term,
    pub(crate) ports: Vec<PortRange>,
}

impl NetTerm {
    fn covers(&self, op: Operation, port: u16) -> bool {
        self.term.covers(op)
            && (self.ports.is_empty() || self.ports.iter().any(|r| r.contains(port)))
    }
}

fn first_net(terms: &[NetTerm], op: Operation, port: u16, best: &mut Option<usize>) {
    if let Some(t) = terms.iter().find(|t| t.covers(op, port))
        && best.is_none_or(|b| t.term.index < b)
    {
        *best = Some(t.term.index);
    }
}

#[derive(Clone, Debug, Default)]
struct BitNode {
    child: [Option<usize>; 2],
    terms: Vec<NetTerm>,
}

/// A binary trie over address bits.
#[derive(Clone, Debug)]
struct BitTrie {
    nodes: Vec<BitNode>,
    bits: u32,
}

impl BitTrie {
    fn new(bits: u32) -> Self {
        Self {
            nodes: vec![BitNode::default()],
            bits,
        }
    }

    fn bit(&self, value: u128, depth: u32) -> usize {
        usize::from((value >> (self.bits - 1 - depth)) & 1 == 1)
    }

    fn insert(&mut self, value: u128, prefix: u32, term: NetTerm) {
        if prefix > self.bits {
            return;
        }
        let mut node = 0;
        for depth in 0..prefix {
            let b = self.bit(value, depth);
            node = match self.nodes[node].child[b] {
                Some(next) => next,
                None => {
                    self.nodes.push(BitNode::default());
                    let next = self.nodes.len() - 1;
                    self.nodes[node].child[b] = Some(next);
                    next
                }
            };
        }
        self.nodes[node].terms.push(term);
    }

    fn lookup(&self, value: u128, op: Operation, port: u16, best: &mut Option<usize>) {
        let mut node = 0;
        let mut depth = 0;
        loop {
            first_net(&self.nodes[node].terms, op, port, best);
            if depth == self.bits {
                return;
            }
            match self.nodes[node].child[self.bit(value, depth)] {
                Some(next) => node = next,
                None => return,
            }
            depth += 1;
        }
    }
}

#[derive(Clone, Debug, Default)]
struct DomainTrie {
    children: BTreeMap<String, DomainTrie>,
    terms: Vec<NetTerm>,
}

/// The index of a section's network exceptions.
#[derive(Clone, Debug)]
pub(crate) struct NetIndex {
    v4: BitTrie,
    v6: BitTrie,
    domains: DomainTrie,
    classes: Vec<(NetworkClass, NetTerm)>,
}

impl Default for NetIndex {
    fn default() -> Self {
        Self {
            v4: BitTrie::new(32),
            v6: BitTrie::new(128),
            domains: DomainTrie::default(),
            classes: Vec::new(),
        }
    }
}

/// A parsed network destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ParsedDest {
    Block { value: u128, prefix: u32, v6: bool },
    Domain(Vec<String>),
    Class(NetworkClass),
}

/// Parses a network destination.
pub(crate) fn parse_destination(dest: &NetworkDestination) -> Result<ParsedDest, String> {
    match dest {
        NetworkDestination::Cidr(s) => {
            let (addr, len) = s
                .split_once('/')
                .ok_or_else(|| format!("`{s}` is not an address block"))?;
            let addr: IpAddr = addr
                .parse()
                .map_err(|_| format!("`{addr}` is not an IP address"))?;
            let prefix: u32 = len
                .parse()
                .map_err(|_| format!("`/{len}` is not a prefix length"))?;
            if let IpAddr::V6(a) = addr
                && let Some(v4) = a.to_ipv4_mapped()
            {
                let Some(v4_prefix) = prefix.checked_sub(96) else {
                    return Err(format!(
                        "`{s}`: IPv4-mapped IPv6 CIDR requires prefix length 96..=128"
                    ));
                };
                IpRange::cidr(s)?;
                return Ok(ParsedDest::Block {
                    value: u128::from(u32::from(v4)),
                    prefix: v4_prefix,
                    v6: false,
                });
            }
            IpRange::cidr(s)?;
            let (value, v6) = split_addr(addr);
            Ok(ParsedDest::Block { value, prefix, v6 })
        }
        NetworkDestination::Domain(d) => {
            let d = dns_suffix(d)?;
            Ok(ParsedDest::Domain(
                d.split('.').rev().map(str::to_ascii_lowercase).collect(),
            ))
        }
        NetworkDestination::Class(c) => Ok(ParsedDest::Class(*c)),
    }
}

/// An address as `(value, is_v6)`, with IPv4-mapped IPv6 read as IPv4.
pub(crate) fn split_addr(addr: IpAddr) -> (u128, bool) {
    match addr {
        IpAddr::V4(a) => (u128::from(u32::from(a)), false),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => (u128::from(u32::from(v4)), false),
            None => (u128::from(a), true),
        },
    }
}

/// The class of an address.
#[must_use]
pub fn classify(addr: IpAddr) -> NetworkClass {
    let addr = match addr {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        IpAddr::V4(_) => addr,
    };
    match addr {
        IpAddr::V4(a) => {
            let o = a.octets();
            if a.is_loopback() {
                NetworkClass::Loopback
            } else if a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
            {
                NetworkClass::Intranet
            } else {
                NetworkClass::Internet
            }
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            if a.is_loopback() {
                NetworkClass::Loopback
            } else if a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
            {
                NetworkClass::Intranet
            } else {
                NetworkClass::Internet
            }
        }
    }
}

impl NetIndex {
    pub(crate) fn insert(&mut self, dest: &ParsedDest, term: NetTerm) {
        match dest {
            ParsedDest::Block { value, prefix, v6 } => {
                if *v6 {
                    self.v6.insert(*value, *prefix, term);
                } else {
                    self.v4.insert(*value, *prefix, term);
                }
            }
            ParsedDest::Domain(labels) => {
                let mut node = &mut self.domains;
                for label in labels {
                    node = node.children.entry(label.clone()).or_default();
                }
                node.terms.push(term);
            }
            ParsedDest::Class(c) => self.classes.push((*c, term)),
        }
    }

    pub(crate) fn lookup(
        &self,
        addr: Option<IpAddr>,
        host: Option<&str>,
        port: u16,
        op: Operation,
    ) -> Option<usize> {
        let mut best = None;
        if let Some(addr) = addr {
            match addr {
                IpAddr::V4(v4) => {
                    self.v4
                        .lookup(u128::from(u32::from(v4)), op, port, &mut best);
                    self.v6
                        .lookup(u128::from(v4.to_ipv6_mapped()), op, port, &mut best);
                }
                IpAddr::V6(v6) => {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        self.v4
                            .lookup(u128::from(u32::from(v4)), op, port, &mut best);
                    }
                    self.v6.lookup(u128::from(v6), op, port, &mut best);
                }
            }
            let class = classify(addr);
            for (c, t) in &self.classes {
                if *c == class && t.covers(op, port) && best.is_none_or(|b| t.term.index < b) {
                    best = Some(t.term.index);
                    break;
                }
            }
        }
        if let Some(host) = host {
            let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
            let mut node = &self.domains;
            for label in host.split('.').rev() {
                match node.children.get(label) {
                    Some(next) => {
                        node = next;
                        first_net(&node.terms, op, port, &mut best);
                    }
                    None => break,
                }
            }
        }
        best
    }
}

/// Builds a network term.
pub(crate) fn net_term(index: usize, ops: u32, pattern: &NetworkPattern) -> NetTerm {
    NetTerm {
        term: Term { index, ops },
        ports: pattern.ports.clone(),
    }
}

/// The index of a section's device exceptions.
#[derive(Clone, Debug, Default)]
pub(crate) struct DeviceIndex {
    entries: Vec<(Vec<char>, Term)>,
}

impl DeviceIndex {
    pub(crate) fn insert(&mut self, pattern: &str, term: Term) {
        self.entries
            .push((upcase::fold(pattern).chars().collect(), term));
    }

    pub(crate) fn lookup(&self, device: &str, op: Operation) -> Option<usize> {
        let device = upcase::fold(device);
        self.entries
            .iter()
            .find(|(p, t)| t.covers(op) && wild_match(p, &device))
            .map(|(_, t)| t.index)
    }
}

#[cfg(test)]
mod tests;
