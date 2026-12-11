//! Web and URL control, and browser governance (#184).
//!
//! - [`model`]: [`WebPolicy`] and its rules (`allow`, `deny`, `redirect` by
//!   domain, URL prefix, URL regular expression, IP, CIDR block, category
//!   or tag), the block page settings and the browser-facing toggles
//!   (private browsing, encrypted DNS, QUIC, `require_extension`).
//! - [`url`]: parsing and normalising web addresses, so that two spellings
//!   of one address meet the same rules.
//! - [`evaluate`]: [`CompiledWebPolicy`], which decides one request. The
//!   most specific match wins and ties go to deny, so `deny example.com`
//!   with `allow example.com/docs/*` allows only the docs.
//! - [`category`]: the pluggable [`UrlCategoryProvider`] and the example
//!   CSV provider. No category data is bundled.
//! - [`block_page`]: the branded, escaped block page.
//! - [`browser`]: extension control, approved browsers and versions,
//!   portable and retired copies and the legacy OS browser engine.
//!
//! Web content filtering supports the Essential Eight user application
//! hardening controls (ISM-1654, ISM-1485); it is not application control.
//!
//! Evaluation is pure: no network, file system or clock access. The agent
//! collects the facts and applies the decisions
//! (`palisade_agent::enforce::web_control`).

#![forbid(unsafe_code)]

pub mod block_page;
pub mod browser;
pub mod category;
pub mod evaluate;
pub mod model;
pub mod url;

pub use category::{CategoryLookup, CsvCategoryProvider, NoCategories, UrlCategoryProvider};
pub use evaluate::{
    CompiledWebPolicy, EnforcementLayer, FrameType, WebDecision, WebEventKind, WebReason,
    WebRequest, WebRuleRef, WebVerdict,
};
pub use model::{
    BlockPage, CategoriesProvider, Management, MatchKind, QuicHandling, RequireExtensionAction,
    WebAction, WebDefault, WebMode, WebPolicy, WebPolicyError, WebRule,
};
pub use url::{Host, ParsedUrl, UrlError};

#[cfg(test)]
mod tests;
