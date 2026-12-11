//! The `network_app` containment section as written in a policy (#176).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::scope::NetworkRef;

/// Limits on a `network_app` section, used by validation.
pub mod limits {
    /// Most entries in one section.
    pub const MAX_ENTRIES: usize = 4096;
    /// Longest host, port and URL path together, in characters.
    pub const MAX_URL_CHARS: usize = 400;
    /// Longest entry value, in characters.
    pub const MAX_VALUE_CHARS: usize = 1024;
    /// Longest comment, in characters.
    pub const MAX_COMMENT_CHARS: usize = 512;
    /// Most location predicates on one entry or section.
    pub const MAX_LOCATION_TESTS: usize = 32;
    /// Longest notification template, in characters.
    pub const MAX_TEMPLATE_CHARS: usize = 1024;
    /// Longest DNS pend, in milliseconds.
    pub const MAX_PEND_MS: u32 = 5_000;
    /// Most reverse DNS cache entries.
    pub const MAX_REVERSE_ENTRIES: u32 = 65_536;
}

/// What a section does with a connection that no entry matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NetDefault {
    /// Allow, unless an entry denies.
    #[default]
    AllowAllExcept,
    /// Deny, unless an entry allows.
    DenyAllExcept,
}

/// Which connections a section governs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NetDirection {
    /// Connections the application makes.
    #[default]
    Outbound,
    /// Connections the application accepts.
    Inbound,
    /// Both.
    Both,
}

/// What an entry does with a matching connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NetAction {
    /// Let it through.
    Allow,
    /// Block it.
    Deny,
    /// Let it through and report it.
    Audit,
}

/// The transport protocol an entry matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NetProtocol {
    /// TCP and UDP (and ICMP, which has no ports).
    #[default]
    Any,
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
    /// ICMP and ICMPv6 only.
    Icmp,
}

/// How an entry's `value` is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DestKind {
    /// One IPv4 address.
    Ipv4,
    /// An inclusive IPv4 range, `a-b`.
    Ipv4Range,
    /// An IPv4 block, `10.0.0.0/8`.
    Cidr4,
    /// One IPv6 address.
    Ipv6,
    /// An IPv6 block, `fd00::/8`.
    Cidr6,
    /// A host name: exact, `*.example.com`, or `*` for every destination.
    Hostname,
    /// A share path, `\\server\share\path`, which may end in `*`.
    Unc,
    /// A server-maintained list of addresses and domains (#177).
    Tag,
    /// A dynamic group of managed devices (#177).
    Object,
    /// `internet`, `intranet`, `loopback` or `link_local`.
    Scope,
}

/// One exception or rule of a section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetEntry {
    /// What to do with a matching connection.
    pub action: NetAction,
    /// How `value` is read.
    pub dest_kind: DestKind,
    /// The destination.
    #[schemars(length(min = 1, max = 1024))]
    pub value: String,
    /// `hostname` only: also match names below `value`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub include_subdomains: bool,
    /// `unc` only: also match paths below `value`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub include_subdirs: bool,
    /// Remote ports: `443`, `1000-2000`, `80,443`, or presets such as
    /// `web` or `ftp`. Unset means every port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<String>,
    /// The transport protocol.
    #[serde(default, skip_serializing_if = "is_any")]
    pub protocol: NetProtocol,
    /// A plaintext HTTP path, such as `/downloads/*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_path: Option<String>,
    /// Lower numbers are evaluated first. Ties keep the written order.
    #[serde(default)]
    pub priority: i32,
    /// Free text for administrators.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Location predicates that must all hold for the entry to apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32))]
    pub location: Vec<NetLocation>,
}

fn is_any(p: &NetProtocol) -> bool {
    *p == NetProtocol::Any
}

/// A network-location predicate (E02).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum NetLocation {
    /// Whether a VPN adapter is connected.
    VpnConnected(bool),
    /// Whether a network has the domain profile.
    DomainProfile(bool),
    /// A wireless network name. Case-sensitive, as names are.
    Ssid(String),
    /// Any of the scope network tests: address ranges, DNS suffixes,
    /// gateways, location profiles.
    Network(NetworkRef),
}

/// When the user is told about a blocked connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotifyThrottle {
    /// Every blocked attempt.
    EveryAttempt,
    /// Once per application per logon session.
    #[default]
    OncePerAppPerSession,
    /// At most once in this many seconds, per application.
    AtMostEveryNSeconds(u32),
}

/// The blocked-connection message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetNotify {
    /// Whether to show a message at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How often.
    #[serde(default)]
    pub throttle: NotifyThrottle,
    /// The text, with `{app}`, `{destination}`, `{port}` and `{rule}`.
    #[serde(default = "default_template")]
    #[schemars(length(max = 1024))]
    pub template: String,
}

impl Default for NetNotify {
    fn default() -> Self {
        Self {
            enabled: true,
            throttle: NotifyThrottle::default(),
            template: default_template(),
        }
    }
}

const fn default_true() -> bool {
    true
}

/// The message shown when no template is set.
pub const DEFAULT_TEMPLATE: &str = "{app} was blocked from connecting to {destination}:{port}.";

fn default_template() -> String {
    DEFAULT_TEMPLATE.to_owned()
}

/// How the agent learns which host names an address belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Observe DNS answers and map their addresses to names for the TTL.
    #[default]
    DnsResponseParse,
    /// Read the resolver cache.
    DnsCache,
    /// Reverse lookups, for the listed ranges only.
    ReverseDns,
    /// No lookups; match the proxy `CONNECT` host when it is visible.
    DisableLookup,
}

/// Host name resolution settings, per tenant with per-group override.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsSettings {
    /// The strategy.
    #[serde(default)]
    pub mode: DnsMode,
    /// Turn off the address-to-name cache, for networks where many hosts
    /// share an address. Names then come only from the answers to the
    /// application's own queries and from the connection itself.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub multiple_hosts_same_ip: bool,
    /// `reverse_dns` only: the address ranges to look up (CIDR or `a-b`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reverse_ranges: Vec<String>,
    /// `reverse_dns` only: the most cached answers.
    #[serde(default = "default_reverse_entries")]
    pub reverse_max_entries: u32,
    /// `reverse_dns` only: how long an answer is kept, in seconds.
    #[serde(default = "default_reverse_ttl")]
    pub reverse_ttl_secs: u32,
    /// How long a first connection may wait for its DNS answer, in ms.
    #[serde(default = "default_pend_ms")]
    pub pend_ms: u32,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            mode: DnsMode::default(),
            multiple_hosts_same_ip: false,
            reverse_ranges: Vec::new(),
            reverse_max_entries: default_reverse_entries(),
            reverse_ttl_secs: default_reverse_ttl(),
            pend_ms: default_pend_ms(),
        }
    }
}

const fn default_reverse_entries() -> u32 {
    4096
}
const fn default_reverse_ttl() -> u32 {
    300
}
const fn default_pend_ms() -> u32 {
    250
}

/// The `network_app` containment section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkAppSection {
    /// What happens when no entry matches.
    #[serde(default)]
    pub default: NetDefault,
    /// Which connections the section governs.
    #[serde(default)]
    pub direction: NetDirection,
    /// The entries, ordered by `priority`; the first match wins.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub entries: Vec<NetEntry>,
    /// Location predicates that must all hold for the section to apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32))]
    pub location: Vec<NetLocation>,
    /// Block known encrypted-DNS endpoints (DoH, and DoT on port 853),
    /// so resolution falls back to observable DNS.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub block_encrypted_dns: bool,
    /// Extra encrypted-DNS endpoints, as addresses, blocks or host names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encrypted_dns_endpoints: Vec<String>,
    /// Block QUIC (UDP/443), so browsers fall back to TCP.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub block_quic: bool,
    /// The blocked-connection message.
    #[serde(default)]
    pub notify: NetNotify,
    /// Per-group override of the tenant's DNS settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsSettings>,
    /// Report allowed connections (`network.app.allowed`), one in
    /// `allowed_sample` of them. `0`, the default, turns them off.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub allowed_sample: u32,
}

const fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// The tenant's definition of `intranet`. `internet` is everything that
/// is not intranet, loopback or link-local.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntranetDefinition {
    /// Include the private ranges: `10.0.0.0/8`, `172.16.0.0/12`,
    /// `192.168.0.0/16` and `fc00::/7`. On by default.
    #[serde(default = "default_true")]
    pub private_ranges: bool,
    /// The organisation's own ranges (CIDR or `a-b`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<String>,
    /// Domain suffixes, such as `corp.example`. Names below them are
    /// intranet too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_suffixes: Vec<String>,
}

impl Default for IntranetDefinition {
    fn default() -> Self {
        Self {
            private_ranges: true,
            ranges: Vec::new(),
            domain_suffixes: Vec::new(),
        }
    }
}
