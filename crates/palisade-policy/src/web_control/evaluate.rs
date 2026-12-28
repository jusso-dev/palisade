//! Compiling and evaluating a [`WebPolicy`] (#184).
//!
//! # Which rule decides
//!
//! Every rule that applies to the request (its users, schedule and frame
//! type) and matches its address is a candidate. The winner is chosen by,
//! in order:
//!
//! 1. **`priority`**, higher first. It is an explicit override; leave it at
//!    0 and specificity decides.
//! 2. **Specificity**, most specific first. Match kinds rank, from most to
//!    least specific: `ip`; `url_regex`; host-based matches (`domain`,
//!    `url_prefix` and the entries of `tag` lists); `cidr`; `category`.
//!    Among host-based matches, a longer host beats a shorter one, an exact
//!    host beats one matched through `include_subdomains`, and for the same
//!    host a URL prefix beats a bare domain and a longer path prefix beats
//!    a shorter one. Among `cidr` rules, the longer prefix wins. So
//!    `deny example.com` with `allow example.com/docs/*` allows
//!    `https://example.com/docs/` and denies the rest of the site.
//! 3. **Ties go to the most restrictive action**: `deny`, then `redirect`,
//!    then `allow`.
//! 4. The rule ID, so the result never depends on rule order.
//!
//! No candidate: the policy's `default`.
//!
//! # Unknown facts
//!
//! When a rule names users and the user is not known, or has a schedule and
//! the agent's clock is not trusted or its time zone is not known, an
//! `allow` rule does not apply and a `deny` or `redirect` rule does: an
//! unknown fact never relaxes a decision. A category rule whose provider
//! has no answer does not match, whatever its action; use `default: deny`
//! to fail closed on unknown sites.

use std::collections::BTreeSet;
use std::net::IpAddr;

use regex_automata::meta::Regex;

use crate::model::TimeZoneBasis;
use crate::ops::net::IpRange;
use crate::scope::CompiledSchedule;
use crate::scope::facts::{ScopeFacts, TrustedTime};

use super::category::{CategoryLookup, UrlCategoryProvider, valid_category_name};
use super::model::{
    MAX_RULES, MAX_TAG_ENTRIES, MAX_VALUE_BYTES, MatchKind, WebAction, WebDefault, WebMode,
    WebPolicy, WebPolicyError, WebRule,
};
use super::url::{Host, ParsedUrl, domain_matches, merge_slashes, names_port};

/// The compiled-size limit of one `url_regex`, in bytes.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// What kind of load a request is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// A top-level navigation: what the address bar shows.
    #[default]
    TopLevel,
    /// An embedded frame.
    Subframe,
}

/// Where a decision was made, which bounds what it can see.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EnforcementLayer {
    /// The Palisade browser extension: the full address.
    #[default]
    Extension,
    /// The network layer (DNS-observed names and SNI): the host only.
    Network,
    /// The agent's DNS stub: the host only.
    Dns,
}

impl EnforcementLayer {
    /// Whether this layer sees only the host, not the path.
    #[must_use]
    pub const fn host_only(self) -> bool {
        matches!(self, Self::Network | Self::Dns)
    }
}

/// One request to decide.
#[derive(Clone, Debug, Default)]
pub struct WebRequest<'a> {
    /// The address. At the host-only layers, its path is ignored.
    pub url: Option<&'a ParsedUrl>,
    /// Top level or frame.
    pub frame: FrameType,
    /// The layer deciding.
    pub layer: EnforcementLayer,
    /// Addresses the host resolved to, for `ip` and `cidr` rules on named
    /// hosts.
    pub resolved: &'a [IpAddr],
    /// The user's SID.
    pub user_sid: Option<&'a str>,
    /// The user's account name, `DOMAIN\name`.
    pub user_name: Option<&'a str>,
    /// The user's group SIDs. `None` if not collected.
    pub user_groups: Option<&'a [String]>,
    /// The agent's time.
    pub time: Option<TrustedTime>,
    /// The device's IANA time zone.
    pub device_time_zone: Option<&'a str>,
    /// The session user's IANA time zone.
    pub session_time_zone: Option<&'a str>,
}

/// What happens to the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebVerdict {
    /// It loads.
    Allow,
    /// It is blocked and the block page is shown.
    Deny,
    /// The browser is sent elsewhere. `None` means the block page.
    Redirect(Option<String>),
}

impl WebVerdict {
    /// Whether the request does not load what it asked for.
    #[must_use]
    pub const fn restricts(&self) -> bool {
        !matches!(self, Self::Allow)
    }
}

/// Why the decision is what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WebReason {
    /// Web control is off.
    Off,
    /// A rule decided.
    Rule,
    /// No rule decided; the policy's default applied.
    Default,
    /// The address could not be parsed, so it is denied.
    Unparseable,
    /// The scheme is not one web control decides (`file`, `data`, and so on).
    NotWeb,
}

/// The rule that decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebRuleRef {
    /// Its ID.
    pub id: String,
    /// Its display name.
    pub name: String,
    /// Its match kind.
    pub match_kind: MatchKind,
}

/// The event a decision should raise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WebEventKind {
    /// `web.denied`.
    Denied,
    /// `web.redirected`.
    Redirected,
    /// `web.allowed` (only when sampled in).
    Allowed,
}

impl WebEventKind {
    /// The registered event type name.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::Denied => "web.denied",
            Self::Redirected => "web.redirected",
            Self::Allowed => "web.allowed",
        }
    }
}

/// The decision for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebDecision {
    /// What the agent does: in audit mode, always [`WebVerdict::Allow`].
    pub verdict: WebVerdict,
    /// What enforce mode would do.
    pub would_have_been: WebVerdict,
    /// The mode it was decided in.
    pub mode: WebMode,
    /// Why.
    pub reason: WebReason,
    /// The deciding rule, if one decided.
    pub rule: Option<WebRuleRef>,
    /// The category that matched, for a category rule, or the first of the
    /// address's categories.
    pub category: Option<String>,
    /// The event to raise, if any. Allowed requests raise none here: the
    /// caller samples them with [`CompiledWebPolicy::sample_allowed`].
    pub event: Option<WebEventKind>,
}

/// The specificity of one match; larger is more specific.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Specificity {
    class: u8,
    host: u32,
    path: u32,
}

const CLASS_CATEGORY: u8 = 1;
const CLASS_CIDR: u8 = 2;
const CLASS_HOST: u8 = 3;
const CLASS_REGEX: u8 = 4;
const CLASS_IP: u8 = 5;

/// A host-and-path pattern, from a `domain` or `url_prefix` rule or a tag
/// list entry.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HostPattern {
    scheme: Option<String>,
    host: Host,
    /// The port a prefix names. Without one, every port matches.
    port: Option<u16>,
    include_subdomains: bool,
    /// `None` for a bare domain.
    path_prefix: Option<String>,
}

impl HostPattern {
    fn parse_domain(value: &str, include_subdomains: bool) -> Result<Self, String> {
        let (name, wildcard) = match value.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (value, false),
        };
        let host = Host::parse(name).map_err(|e| e.to_string())?;
        if host.domain().is_none() {
            return Err("an address belongs in an `ip` rule".to_owned());
        }
        Ok(Self {
            scheme: None,
            host,
            port: None,
            include_subdomains: include_subdomains || wildcard,
            path_prefix: None,
        })
    }

    fn parse_prefix(value: &str, include_subdomains: bool) -> Result<Self, String> {
        let trimmed = value.strip_suffix('*').unwrap_or(value);
        let (scheme, rest) = match trimmed.split_once("://") {
            Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
            None => (None, trimmed),
        };
        let (host_part, wildcard) = match rest.strip_prefix("*.") {
            Some(r) => (r, true),
            None => (rest, false),
        };
        let full = format!("{}://{host_part}", scheme.as_deref().unwrap_or("https"));
        let parsed = ParsedUrl::parse(&full).map_err(|e| e.to_string())?;
        if parsed.query().is_some() {
            return Err("a URL prefix cannot have a query".to_owned());
        }
        Ok(Self {
            scheme,
            host: parsed.host().clone(),
            port: names_port(host_part)
                .then(|| parsed.effective_port())
                .flatten(),
            include_subdomains: include_subdomains || wildcard,
            path_prefix: Some(parsed.path().to_owned()),
        })
    }

    /// How specifically this pattern matches `url`, if it does. `restricts` is
    /// for a rule that denies or redirects: it also matches the paths a server
    /// that merges repeated slashes may resolve the address to.
    fn matches(&self, url: &ParsedUrl, host_only: bool, restricts: bool) -> Option<Specificity> {
        if let Some(scheme) = &self.scheme {
            let same = scheme == url.scheme()
                || matches!(
                    (scheme.as_str(), url.scheme()),
                    ("http", "ws") | ("https", "wss")
                );
            if !same {
                return None;
            }
        }
        if self.port.is_some() && self.port != url.effective_port() {
            return None;
        }
        let exact = match (&self.host, url.host()) {
            (Host::Domain(rule), Host::Domain(host)) => {
                if !domain_matches(host, rule, self.include_subdomains) {
                    return None;
                }
                host == rule
            }
            (Host::Ip(rule), Host::Ip(ip))
                if crate::ops::net::canonical(*rule) == crate::ops::net::canonical(*ip) =>
            {
                true
            }
            _ => return None,
        };
        let labels = match &self.host {
            Host::Domain(d) => u32::try_from(d.split('.').count()).unwrap_or(u32::MAX),
            Host::Ip(_) => 16,
        };
        let host_score = labels.saturating_mul(2).saturating_add(u32::from(exact));
        let path = match &self.path_prefix {
            None => 0,
            Some(prefix) if prefix == "/" => 1,
            // A path rule cannot be judged without the path. At the
            // host-only layers it is left to the extension.
            Some(_) if host_only => return None,
            Some(prefix) => {
                let hit = path_has_prefix(url.path(), prefix)
                    || (restricts && {
                        let prefix = merge_slashes(prefix);
                        url.merged_paths().any(|p| path_has_prefix(&p, &prefix))
                    });
                if !hit {
                    return None;
                }
                u32::try_from(prefix.len())
                    .unwrap_or(u32::MAX)
                    .saturating_add(1)
            }
        };
        Some(Specificity {
            class: CLASS_HOST,
            host: host_score,
            path,
        })
    }
}

/// Whether `path` starts with `prefix` at a segment boundary.
fn path_has_prefix(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        return path.starts_with(prefix) || path == prefix.trim_end_matches('/');
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[derive(Debug)]
enum Matcher {
    Host(HostPattern),
    Regex(Regex),
    Ip(IpAddr),
    Cidr(IpRange, u8),
    Category(String),
    Tag(String),
}

#[derive(Debug)]
struct CompiledRule {
    rule: WebRule,
    matcher: Matcher,
    schedule: Option<CompiledSchedule>,
    users: Vec<String>,
}

/// A web policy ready to evaluate.
#[derive(Debug)]
pub struct CompiledWebPolicy {
    mode: WebMode,
    default: WebDefault,
    rules: Vec<CompiledRule>,
    tag_lists: std::collections::BTreeMap<String, Vec<HostPattern>>,
    custom_categories: std::collections::BTreeMap<String, Vec<String>>,
    allowed_sample_rate: u32,
}

fn err(pointer: String, message: impl Into<String>) -> WebPolicyError {
    WebPolicyError {
        pointer,
        message: message.into(),
    }
}

fn compile_regex(pattern: &str) -> Result<Regex, String> {
    Regex::builder()
        .configure(
            Regex::config()
                .nfa_size_limit(Some(REGEX_SIZE_LIMIT))
                .backtrack(false),
        )
        .build(pattern)
        .map_err(|e| format!("not a supported regular expression: {e}"))
}

fn compile_tag_entry(entry: &str) -> Result<HostPattern, String> {
    if entry.contains('/') {
        HostPattern::parse_prefix(entry, false)
    } else {
        HostPattern::parse_domain(entry, false)
    }
}

fn check_redirect(target: &str) -> Result<(), String> {
    let parsed = ParsedUrl::parse(target).map_err(|e| e.to_string())?;
    let loopback = parsed.host().ip().is_some_and(|ip| ip.is_loopback())
        || parsed.host().domain() == Some("localhost");
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err("a redirect must be `https`, or `http` to a loopback address".to_owned()),
    }
}

impl CompiledWebPolicy {
    /// Validates and compiles a policy.
    ///
    /// # Errors
    ///
    /// Returns every problem found, each with its JSON Pointer.
    pub fn compile(policy: &WebPolicy) -> Result<Self, Vec<WebPolicyError>> {
        let mut errors = Vec::new();
        if policy.rules.len() > MAX_RULES {
            errors.push(err(
                "/rules".to_owned(),
                format!("{} rules; at most {MAX_RULES}", policy.rules.len()),
            ));
        }
        let mut tag_lists = std::collections::BTreeMap::new();
        for (name, entries) in &policy.tag_lists {
            let at = format!("/tag_lists/{name}");
            if !valid_category_name(name) {
                errors.push(err(at.clone(), "not a valid tag list name"));
            }
            if entries.len() > MAX_TAG_ENTRIES {
                errors.push(err(
                    at.clone(),
                    format!("at most {MAX_TAG_ENTRIES} entries"),
                ));
            }
            let mut patterns = Vec::with_capacity(entries.len());
            for (i, entry) in entries.iter().enumerate() {
                match compile_tag_entry(entry) {
                    Ok(p) => patterns.push(p),
                    Err(e) => errors.push(err(format!("{at}/{i}"), e)),
                }
            }
            tag_lists.insert(name.clone(), patterns);
        }
        for (name, lists) in &policy.custom_categories {
            let at = format!("/custom_categories/{name}");
            if !valid_category_name(name) {
                errors.push(err(at.clone(), "not a valid category name"));
            }
            if lists.is_empty() {
                errors.push(err(
                    at.clone(),
                    "a custom category names at least one tag list",
                ));
            }
            for (i, list) in lists.iter().enumerate() {
                if !policy.tag_lists.contains_key(list) {
                    errors.push(err(format!("{at}/{i}"), format!("no tag list `{list}`")));
                }
            }
        }
        if let Some(super::model::CategoriesProvider::Rest { endpoint, .. }) =
            &policy.categories_provider
            && !ParsedUrl::parse(endpoint).is_ok_and(|u| u.scheme() == "https")
        {
            errors.push(err(
                "/categories_provider/endpoint".to_owned(),
                "the lookup endpoint must be an `https` address",
            ));
        }
        let page = &policy.block_page;
        if let Some(colour) = &page.accent_colour
            && !super::block_page::valid_colour(colour)
        {
            errors.push(err(
                "/block_page/accent_colour".to_owned(),
                "expected `#rrggbb`",
            ));
        }
        if let Some(help) = &page.help_desk_url
            && super::block_page::safe_link(help).is_none()
        {
            errors.push(err(
                "/block_page/help_desk_url".to_owned(),
                "the help desk link must be `https` or `mailto`",
            ));
        }
        if let Some(logo) = &page.logo_url
            && super::block_page::safe_image(logo).is_none()
        {
            errors.push(err(
                "/block_page/logo_url".to_owned(),
                "the logo must be `https` or a base64 PNG, JPEG, GIF or WebP data address",
            ));
        }

        let mut ids = BTreeSet::new();
        let mut rules = Vec::with_capacity(policy.rules.len());
        for (index, rule) in policy.rules.iter().enumerate() {
            let at = |field: &str| format!("/rules/{index}/{field}");
            if rule.id.is_empty() || rule.id.len() > 128 {
                errors.push(err(at("id"), "an ID is 1 to 128 bytes"));
            }
            if !ids.insert(rule.id.as_str()) {
                errors.push(err(at("id"), format!("`{}` is used twice", rule.id)));
            }
            if rule.value.is_empty() || rule.value.len() > MAX_VALUE_BYTES {
                errors.push(err(
                    at("value"),
                    format!("a value is 1 to {MAX_VALUE_BYTES} bytes"),
                ));
                continue;
            }
            match (rule.action, &rule.redirect_url) {
                (WebAction::Redirect, Some(target)) => {
                    if let Err(e) = check_redirect(target) {
                        errors.push(err(at("redirect_url"), e));
                    }
                }
                (WebAction::Allow | WebAction::Deny, Some(_)) => {
                    errors.push(err(
                        at("redirect_url"),
                        "only a `redirect` rule has a redirect",
                    ));
                }
                _ => {}
            }
            if rule.include_subdomains
                && !matches!(rule.match_kind, MatchKind::Domain | MatchKind::UrlPrefix)
            {
                errors.push(err(
                    at("include_subdomains"),
                    "only `domain` and `url_prefix` rules include subdomains",
                ));
            }
            let value = rule.value.trim();
            let matcher =
                match rule.match_kind {
                    MatchKind::Domain => {
                        HostPattern::parse_domain(value, rule.include_subdomains).map(Matcher::Host)
                    }
                    MatchKind::UrlPrefix => {
                        HostPattern::parse_prefix(value, rule.include_subdomains).map(Matcher::Host)
                    }
                    MatchKind::UrlRegex => compile_regex(value).map(Matcher::Regex),
                    MatchKind::Ip => crate::ops::net::parse_ip(value)
                        .map(|ip| Matcher::Ip(crate::ops::net::canonical(ip)))
                        .ok_or_else(|| "not an IP address".to_owned()),
                    MatchKind::Cidr => IpRange::parse_cidr(value).map(|r| {
                        let bits = value
                            .rsplit_once('/')
                            .and_then(|(_, p)| p.parse::<u8>().ok())
                            .unwrap_or(0);
                        Matcher::Cidr(r, bits)
                    }),
                    MatchKind::Category => {
                        let name = value.to_ascii_lowercase();
                        if valid_category_name(&name) {
                            Ok(Matcher::Category(name))
                        } else {
                            Err("a rule names one category: lower-case letters, digits, `-` and `_`"
                            .to_owned())
                        }
                    }
                    MatchKind::Tag => {
                        if policy.tag_lists.contains_key(value) {
                            Ok(Matcher::Tag(value.to_owned()))
                        } else {
                            Err(format!("no tag list `{value}`"))
                        }
                    }
                };
            let schedule = rule.schedule.as_ref().map(|s| {
                let compiled = CompiledSchedule::compile(s, TimeZoneBasis::DeviceLocal);
                if !compiled.is_valid() {
                    errors.push(err(at("schedule"), "the schedule is not well formed"));
                }
                compiled
            });
            for (i, user) in rule.users.iter().enumerate() {
                if user.trim().is_empty() {
                    errors.push(err(format!("/rules/{index}/users/{i}"), "an empty user"));
                }
            }
            match matcher {
                Ok(matcher) => rules.push(CompiledRule {
                    rule: rule.clone(),
                    matcher,
                    schedule,
                    users: rule.users.iter().map(|u| u.trim().to_lowercase()).collect(),
                }),
                Err(e) => errors.push(err(at("value"), e)),
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(Self {
            mode: policy.mode,
            default: policy.default,
            rules,
            tag_lists,
            custom_categories: policy.custom_categories.clone(),
            allowed_sample_rate: policy.allowed_sample_rate,
        })
    }

    /// The mode.
    #[must_use]
    pub const fn mode(&self) -> WebMode {
        self.mode
    }

    /// Whether the allowed request with this sequence number is reported
    /// as `web.allowed`. Deterministic: every `rate`-th request.
    #[must_use]
    pub const fn sample_allowed(&self, sequence: u64) -> bool {
        self.allowed_sample_rate != 0 && sequence.is_multiple_of(self.allowed_sample_rate as u64)
    }

    /// The custom categories `url` is in, through their tag lists.
    fn custom_categories_of(
        &self,
        url: &ParsedUrl,
        host_only: bool,
        restricts: bool,
    ) -> BTreeSet<&str> {
        self.custom_categories
            .iter()
            .filter(|(_, lists)| {
                lists.iter().any(|list| {
                    self.tag_lists.get(list).is_some_and(|ps| {
                        ps.iter()
                            .any(|p| p.matches(url, host_only, restricts).is_some())
                    })
                })
            })
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// Decides one request.
    #[must_use]
    pub fn evaluate(
        &self,
        request: &WebRequest<'_>,
        categories: &dyn UrlCategoryProvider,
    ) -> WebDecision {
        if self.mode == WebMode::Off {
            return WebDecision {
                verdict: WebVerdict::Allow,
                would_have_been: WebVerdict::Allow,
                mode: self.mode,
                reason: WebReason::Off,
                rule: None,
                category: None,
                event: None,
            };
        }
        let Some(url) = request.url else {
            return self.finish(WebVerdict::Deny, WebReason::Unparseable, None, None);
        };
        if !url.is_web() {
            return self.finish(WebVerdict::Allow, WebReason::NotWeb, None, None);
        }
        let host_only = request.layer.host_only();
        let mut provided: Option<CategoryLookup> = None;
        let custom = self.custom_categories_of(url, host_only, false);
        let custom_restricting = self.custom_categories_of(url, host_only, true);

        let mut best: Option<(i32, Specificity, u8, &CompiledRule, Option<String>)> = None;
        for compiled in &self.rules {
            let rule = &compiled.rule;
            if request.frame == FrameType::Subframe && !rule.apply_to_subframes {
                continue;
            }
            if !self.applies(compiled, request) {
                continue;
            }
            let restricts = rule.action.restricts();
            let mut matched_category = None;
            let specificity = match &compiled.matcher {
                Matcher::Host(p) => p.matches(url, host_only, restricts),
                Matcher::Regex(re) => (!host_only
                    && (re.is_match(url.to_string().as_str())
                        || (restricts
                            && url.merged_paths().any(|p| {
                                p != url.path() && re.is_match(&render_url_with_path(url, &p))
                            }))))
                .then_some(Specificity {
                    class: CLASS_REGEX,
                    ..Specificity::default()
                }),
                Matcher::Ip(ip) => ip_candidates(url, request.resolved)
                    .any(|c| c == *ip)
                    .then_some(Specificity {
                        class: CLASS_IP,
                        ..Specificity::default()
                    }),
                Matcher::Cidr(range, bits) => ip_candidates(url, request.resolved)
                    .any(|c| range.contains(c))
                    .then_some(Specificity {
                        class: CLASS_CIDR,
                        host: u32::from(*bits),
                        path: 0,
                    }),
                Matcher::Tag(name) => self.tag_lists.get(name).and_then(|ps| {
                    ps.iter()
                        .filter_map(|p| p.matches(url, host_only, restricts))
                        .max()
                }),
                Matcher::Category(name) => {
                    let custom = if restricts {
                        &custom_restricting
                    } else {
                        &custom
                    };
                    let hit = custom.contains(name.as_str())
                        || matches!(
                            provided.get_or_insert_with(|| categories.categorise(url)),
                            CategoryLookup::Known(set) if set.contains(name)
                        );
                    if hit {
                        matched_category = Some(name.clone());
                    }
                    hit.then_some(Specificity {
                        class: CLASS_CATEGORY,
                        ..Specificity::default()
                    })
                }
            };
            let Some(specificity) = specificity else {
                continue;
            };
            let candidate = (
                rule.priority,
                specificity,
                rule.action.restrictiveness(),
                compiled,
                matched_category,
            );
            let better = match &best {
                None => true,
                Some((p, s, r, c, _)) => {
                    (candidate.0, candidate.1, candidate.2) > (*p, *s, *r)
                        || ((candidate.0, candidate.1, candidate.2) == (*p, *s, *r)
                            && compiled.rule.id < c.rule.id)
                }
            };
            if better {
                best = Some(candidate);
            }
        }
        let first_category = |provided: &mut Option<CategoryLookup>| {
            custom.iter().next().map(|s| (*s).to_owned()).or_else(|| {
                match provided.get_or_insert_with(|| categories.categorise(url)) {
                    CategoryLookup::Known(set) => set.iter().next().cloned(),
                    CategoryLookup::Unknown => None,
                }
            })
        };
        match best {
            Some((_, _, _, compiled, matched)) => {
                let rule = &compiled.rule;
                let verdict = match rule.action {
                    WebAction::Allow => WebVerdict::Allow,
                    WebAction::Deny => WebVerdict::Deny,
                    WebAction::Redirect => WebVerdict::Redirect(rule.redirect_url.clone()),
                };
                let category = matched.or_else(|| first_category(&mut provided));
                self.finish(
                    verdict,
                    WebReason::Rule,
                    Some(WebRuleRef {
                        id: rule.id.clone(),
                        name: rule.display_name().to_owned(),
                        match_kind: rule.match_kind,
                    }),
                    category,
                )
            }
            None => {
                let verdict = match self.default {
                    WebDefault::Allow => WebVerdict::Allow,
                    WebDefault::Deny => WebVerdict::Deny,
                };
                let category = first_category(&mut provided);
                self.finish(verdict, WebReason::Default, None, category)
            }
        }
    }

    fn finish(
        &self,
        would_have_been: WebVerdict,
        reason: WebReason,
        rule: Option<WebRuleRef>,
        category: Option<String>,
    ) -> WebDecision {
        let event = match &would_have_been {
            WebVerdict::Deny => Some(WebEventKind::Denied),
            WebVerdict::Redirect(_) => Some(WebEventKind::Redirected),
            WebVerdict::Allow => None,
        };
        let verdict = if self.mode == WebMode::Enforce {
            would_have_been.clone()
        } else {
            WebVerdict::Allow
        };
        WebDecision {
            verdict,
            would_have_been,
            mode: self.mode,
            reason,
            rule,
            category,
            event,
        }
    }

    /// Whether a rule applies to this request's user and time. Unknown
    /// facts keep an allow out and a restricting rule in.
    fn applies(&self, compiled: &CompiledRule, request: &WebRequest<'_>) -> bool {
        let restricts = compiled.rule.action.restricts();
        if !compiled.users.is_empty() {
            match user_in(&compiled.users, request) {
                Some(true) => {}
                Some(false) => return false,
                None if restricts => {}
                None => return false,
            }
        }
        if let Some(schedule) = &compiled.schedule {
            let facts = ScopeFacts {
                time: request.time,
                device_time_zone: request.device_time_zone.map(str::to_owned),
                session_time_zone: request.session_time_zone.map(str::to_owned),
                ..ScopeFacts::EMPTY
            };
            let active = match (request.time, schedule.zone(&facts)) {
                (Some(time), Ok((tz, _))) if time.trusted => {
                    schedule.is_active(time.unix_secs, &tz)
                }
                _ => None,
            };
            match active {
                Some(true) => {}
                Some(false) => return false,
                None if restricts => {}
                None => return false,
            }
        }
        true
    }
}

/// Whether the request's user is one of `users` (lower-case). `None` if
/// the user is unknown.
fn user_in(users: &[String], request: &WebRequest<'_>) -> Option<bool> {
    let sid = request.user_sid.map(str::to_lowercase);
    let name = request.user_name.map(str::to_lowercase);
    if sid.is_none() && name.is_none() {
        return None;
    }
    let direct = users
        .iter()
        .any(|u| Some(u) == sid.as_ref() || Some(u) == name.as_ref());
    if direct {
        return Some(true);
    }
    let groups = request.user_groups;
    if groups
        .iter()
        .flat_map(|gs| gs.iter())
        .any(|g| users.iter().any(|u| u.eq_ignore_ascii_case(g)))
    {
        return Some(true);
    }
    // A SID may be the user's or a group's, and a name only the user's: an
    // entry whose fact was not collected cannot be ruled out.
    let undecided = users.iter().any(|u| {
        if u.starts_with("s-1-") {
            sid.is_none() || groups.is_none()
        } else {
            name.is_none()
        }
    });
    (!undecided).then_some(false)
}

fn render_url_with_path(url: &ParsedUrl, path: &str) -> String {
    use std::fmt::Write as _;

    let mut out = format!("{}://{}", url.scheme(), url.host());
    if let Some(port) = url.port() {
        let _ = write!(out, ":{port}");
    }
    out.push_str(path);
    if let Some(q) = url.query() {
        out.push('?');
        out.push_str(q);
    }
    out
}

fn ip_candidates<'a>(
    url: &'a ParsedUrl,
    resolved: &'a [IpAddr],
) -> impl Iterator<Item = IpAddr> + 'a {
    url.host()
        .ip()
        .into_iter()
        .chain(resolved.iter().copied())
        .map(crate::ops::net::canonical)
}
