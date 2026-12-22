//! The web control policy model (#184).
//!
//! A [`WebPolicy`] is read with strict serde: unknown fields are refused,
//! and enums are `snake_case` strings. [`WebPolicy::validate`] reports
//! every problem in one pass; [`super::CompiledWebPolicy::compile`] runs it
//! first.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::scope::model::Schedule;

/// The most rules one web policy may hold.
pub const MAX_RULES: usize = 10_000;
/// The longest rule value, in bytes.
pub const MAX_VALUE_BYTES: usize = 2048;
/// The most entries in one tag list.
pub const MAX_TAG_ENTRIES: usize = 50_000;

/// Whether web control runs, and whether it blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebMode {
    /// Web control does nothing.
    #[default]
    Off,
    /// Decisions are made and reported, but nothing is blocked or redirected.
    Audit,
    /// Decisions are enforced.
    Enforce,
}

/// What happens to an address no rule decides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebDefault {
    /// Allowed (a blocklist).
    #[default]
    Allow,
    /// Denied (an allowlist).
    Deny,
}

/// What a rule does to the addresses it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebAction {
    /// Let the request through.
    Allow,
    /// Block it and show the block page.
    Deny,
    /// Send the browser to `redirect_url`, or to the block page if unset.
    Redirect,
}

impl WebAction {
    /// The rank used to break ties between equally specific rules: the
    /// most restrictive action wins.
    #[must_use]
    pub const fn restrictiveness(self) -> u8 {
        match self {
            Self::Deny => 2,
            Self::Redirect => 1,
            Self::Allow => 0,
        }
    }

    /// Whether the action stops the request from loading what it asked for.
    #[must_use]
    pub const fn restricts(self) -> bool {
        !matches!(self, Self::Allow)
    }
}

/// How a rule's `value` is matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// A DNS name, such as `example.com`. With `include_subdomains`, every
    /// name under it too.
    Domain,
    /// A host and path prefix, such as `example.com/docs/*` or
    /// `https://example.com/docs/`. A trailing `*` is optional. With no
    /// scheme, `http` and `https` both match. With a port, only that port
    /// matches. The prefix ends at a path
    /// segment: `/docs` matches `/docs` and `/docs/x`, not `/docsx`.
    UrlPrefix,
    /// A regular expression over the whole normalised address. Linear-time
    /// engine: look-around and backreferences are refused.
    UrlRegex,
    /// One IP address.
    Ip,
    /// An IP block, such as `10.0.0.0/8`.
    Cidr,
    /// A category from the category provider, or a custom category.
    Category,
    /// A named tag list in the policy's `tag_lists`.
    Tag,
}

/// One web rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebRule {
    /// Stable identifier, unique in the policy.
    pub id: String,
    /// Display name, shown on the block page as `{rule}`. Defaults to the ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What the rule does.
    pub action: WebAction,
    /// How `value` is matched.
    pub match_kind: MatchKind,
    /// The domain, prefix, expression, address, block, category or tag
    /// list name. One category per rule.
    pub value: String,
    /// Domain and URL-prefix rules: also match every name under the host.
    #[serde(default)]
    pub include_subdomains: bool,
    /// Also apply to embedded frames. Rules apply to top-level navigation
    /// only by default, so embedded content from another site may need its
    /// own allow with this set.
    #[serde(default)]
    pub apply_to_subframes: bool,
    /// For `redirect`: where to send the browser. Must be `https` (or
    /// `http` to a loopback address). Unset means the block page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
    /// An explicit override: a higher priority wins over any lower one,
    /// whatever their specificity. Leave it at 0 to let specificity decide.
    #[serde(default)]
    pub priority: i32,
    /// Only for these users: SIDs (`S-1-5-...`) or account names
    /// (`DOMAIN\name`, case-insensitive). Empty means everyone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// Only while this schedule is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
}

impl WebRule {
    /// The display name, or the ID.
    #[must_use]
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }
}

/// Where the category provider's data comes from. No provider is bundled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CategoriesProvider {
    /// An offline list file in the example CSV format
    /// (`super::category::CsvCategoryProvider`).
    Csv {
        /// The file, on the device.
        path: String,
    },
    /// A REST lookup service, implemented by the integrator.
    Rest {
        /// The lookup endpoint. Must be `https`.
        endpoint: String,
        /// Seconds to cache an answer.
        #[serde(default = "default_cache_secs")]
        cache_secs: u32,
    },
}

const fn default_cache_secs() -> u32 {
    3600
}

/// The branded block page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlockPage {
    /// The page title. Defaults to "Page blocked".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The organisation name shown on the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation: Option<String>,
    /// The logo: an `https` address, or a `data:image/png`, `jpeg`, `gif`
    /// or `webp` base64 address. Anything else is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    /// The message, as plain text, with the variables `{url}`, `{rule}`,
    /// `{category}`, `{user}` and `{host}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The help desk link. Must be `https` or `mailto`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_desk_url: Option<String>,
    /// The accent colour, `#rrggbb`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_colour: Option<String>,
}

/// Whether Palisade manages a browser setting or leaves it alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Management {
    /// Palisade sets the browser policy.
    Manage,
    /// Palisade does not touch it; another tool may manage it.
    #[default]
    Leave,
}

/// How QUIC (HTTP/3 over UDP/443) is handled, so that hostnames stay
/// observable at the network layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuicHandling {
    /// Leave QUIC alone.
    #[default]
    Leave,
    /// Turn QUIC off with the browser policy where the browser has one.
    DisableByPolicy,
    /// Turn it off by policy, and block UDP/443 for managed browsers at the
    /// network layer too.
    DisableAndBlockUdp,
}

/// What happens to browsers with no connected Palisade extension when
/// `require_extension` is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequireExtensionAction {
    /// The browser runs but has no network access until its extension
    /// connects.
    #[default]
    DenyNetwork,
    /// The browser is not allowed to start while the extension is not
    /// installed by policy.
    BlockLaunch,
}

/// The web control policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebPolicy {
    /// Off, audit or enforce.
    #[serde(default)]
    pub mode: WebMode,
    /// What happens when no rule decides.
    #[serde(default)]
    pub default: WebDefault,
    /// The rules.
    #[serde(default)]
    pub rules: Vec<WebRule>,
    /// Where categories come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories_provider: Option<CategoriesProvider>,
    /// Named lists of domains (`example.com`, `*.example.com` for the name
    /// and every name under it) or URL prefixes (`example.com/path/*`),
    /// matched by `tag` rules and used by custom categories.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tag_lists: BTreeMap<String, Vec<String>>,
    /// Custom categories: each is the union of the tag lists it names.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_categories: BTreeMap<String, Vec<String>>,
    /// The block page.
    #[serde(default)]
    pub block_page: BlockPage,
    /// Whether the block page has a request button.
    #[serde(default)]
    pub allow_request: bool,
    /// Whether to disable the browsers' private windows.
    #[serde(default)]
    pub private_browsing: Management,
    /// Whether to manage the browsers' encrypted DNS policy, keeping DNS
    /// observable by the agent.
    #[serde(default)]
    pub doh: Management,
    /// QUIC handling.
    #[serde(default)]
    pub quic: QuicHandling,
    /// Browsers without a connected Palisade extension are denied (fail
    /// closed).
    #[serde(default)]
    pub require_extension: bool,
    /// What `require_extension` does.
    #[serde(default)]
    pub require_extension_action: RequireExtensionAction,
    /// Enforce at the agent's local DNS stub too, answering denied names
    /// with the block page address.
    #[serde(default)]
    pub dns_enforce: bool,
    /// Report one in this many allowed requests as `web.allowed`. 0, the
    /// default, reports none.
    #[serde(default)]
    pub allowed_sample_rate: u32,
}

/// A problem in a web policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebPolicyError {
    /// JSON Pointer of the field.
    pub pointer: String,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for WebPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.pointer, self.message)
    }
}

impl std::error::Error for WebPolicyError {}

impl WebPolicy {
    /// Reads a policy from JSON, strictly.
    ///
    /// # Errors
    ///
    /// Returns the serde error.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Checks the policy and reports every problem.
    ///
    /// # Errors
    ///
    /// Returns every problem found.
    pub fn validate(&self) -> Result<(), Vec<WebPolicyError>> {
        super::evaluate::CompiledWebPolicy::compile(self).map(|_| ())
    }
}
