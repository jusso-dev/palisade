//! Brokered service control rules and pure evaluator (#153).
//!
//! Service control rules target `service_action` requests, matching service
//! name wildcards, display name wildcards, binary identity (SHA-256 /
//! publisher / product / image path), and action.
//!
//! Security invariants enforced at evaluation time:
//! 1. **Hard-coded `binPath` ban**: changing a service's image path (`binPath`)
//!    is never permitted via brokered configure, even under `configure_all` or
//!    with a support token.
//! 2. **Self-protection**: Palisade's own services, the OS firewall, event log,
//!    time service, and tenant `protected_services` cannot be stopped, paused,
//!    restarted, or reconfigured — even by local administrators — without a
//!    verified, non-expired [`SupportToken`].
//! 3. **Admin-inclusive blocks**: rules with [`ServiceRuleScope::AllUsers`]
//!    apply to local administrators as well as standard users.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{PromptConfig, events};
use crate::exceptions::windows::wildcard_fold_match;
use crate::ops::fold;

/// Default temporary DACL grant lifetime in seconds (5 minutes).
pub const DEFAULT_DACL_TTL_SECONDS: u32 = 300;
/// Maximum temporary DACL grant lifetime in seconds (1 hour).
pub const MAX_DACL_TTL_SECONDS: u32 = 3_600;

/// Built-in protected services that cannot be stopped, paused, restarted, or
/// reconfigured without a verified support token.
///
/// Covers Palisade services, OS firewall (`MpsSvc`, `BFE`), Event Log
/// (`EventLog`), and Windows Time (`W32Time`).
pub const BUILTIN_PROTECTED_SERVICES: [&str; 7] = [
    "PalisadeAgent",
    "PalisadeWatchdog",
    "PalisadeMiniFilter",
    "MpsSvc",
    "BFE",
    "EventLog",
    "W32Time",
];

/// Returns `true` if `service_name` matches a built-in protected service
/// (case-insensitively).
#[must_use]
pub fn is_builtin_protected_service(service_name: &str) -> bool {
    BUILTIN_PROTECTED_SERVICES
        .iter()
        .any(|s| s.eq_ignore_ascii_case(service_name.trim()))
}

/// Service control operation targeted by a `service_action` rule.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ServiceControlAction {
    /// Start a stopped service.
    Start,
    /// Stop a running service.
    Stop,
    /// Pause a running service.
    Pause,
    /// Resume a paused service.
    Resume,
    /// Restart a service (stop followed by start).
    Restart,
    /// Configure startup type only (`start_type`).
    ConfigureStartup,
    /// Configure permitted non-`binPath` service metadata fields.
    ConfigureAll,
}

impl ServiceControlAction {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Restart => "restart",
            Self::ConfigureStartup => "configure_startup",
            Self::ConfigureAll => "configure_all",
        }
    }

    /// Returns `true` for configuration-mutating actions.
    #[must_use]
    pub const fn is_configure(self) -> bool {
        matches!(self, Self::ConfigureStartup | Self::ConfigureAll)
    }

    /// Returns `true` for actions that stop, pause, restart, or reconfigure a
    /// service (blocked on protected services unless a support token is active).
    #[must_use]
    pub const fn is_disruptive(self) -> bool {
        matches!(
            self,
            Self::Stop | Self::Pause | Self::Restart | Self::ConfigureStartup | Self::ConfigureAll
        )
    }
}

/// Policy action taken when a `service_action` rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRuleAction {
    /// Perform the operation via the broker (or temporary DACL mode).
    AllowBrokered,
    /// Refuse the operation.
    Block,
    /// Prompt the user (or authoriser) before allowing (#156).
    Prompt,
    /// Audit the request without performing privileged execution or blocking.
    Passive,
}

impl ServiceRuleAction {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowBrokered => "allow_brokered",
            Self::Block => "block",
            Self::Prompt => "prompt",
            Self::Passive => "passive",
        }
    }

    /// Restrictiveness rank used to break specificity ties (`Block` wins).
    const fn restrictiveness(self) -> u8 {
        match self {
            Self::Passive => 0,
            Self::AllowBrokered => 1,
            Self::Prompt => 2,
            Self::Block => 3,
        }
    }
}

/// Delivery mode for an allowed service control rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceDeliveryMode {
    /// Broker executes the SCM operation as SYSTEM with no ACL modification (default).
    #[default]
    Brokered,
    /// Temporarily grant `SERVICE_START | SERVICE_STOP` DACL rights and journal for rollback.
    Dacl,
}

impl ServiceDeliveryMode {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Brokered => "brokered",
            Self::Dacl => "dacl",
        }
    }
}

/// Which callers a service control rule applies to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRuleScope {
    /// Applies only to standard (non-administrator) users (default).
    #[default]
    StandardUsers,
    /// Applies to all users, including local administrators.
    AllUsers,
}

/// Service configuration fields that a `configure_*` action may request.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ServiceConfigField {
    /// Service start type (automatic, manual, disabled). Allowed by default.
    StartType,
    /// Human-readable display name.
    DisplayName,
    /// Service description text.
    Description,
    /// Recovery / failure actions.
    FailureActions,
    /// Delayed auto-start flag.
    DelayedAutoStart,
    /// Service dependency list.
    Dependencies,
    /// Executable image path (`binPath`). Hard-coded forbidden via brokered configure.
    BinPath,
}

impl ServiceConfigField {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StartType => "start_type",
            Self::DisplayName => "display_name",
            Self::Description => "description",
            Self::FailureActions => "failure_actions",
            Self::DelayedAutoStart => "delayed_auto_start",
            Self::Dependencies => "dependencies",
            Self::BinPath => "bin_path",
        }
    }
}

/// Identity facts for a service's executable binary (E03).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceBinaryInfo {
    /// Normalised path to the service binary image.
    pub image_path: String,
    /// Hex-encoded SHA-256 digest of the binary, if computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified Authenticode publisher, if signed and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Product name from the PE version resource, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Whether the binary has a verified signature.
    #[serde(default)]
    pub signed: bool,
}

/// Matcher against a service's executable binary identity (E03).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceBinaryMatcher {
    /// Expected SHA-256 hex digest (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Expected verified publisher (trimmed, Unicode case-folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Expected product name (trimmed, Unicode case-folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Wildcard pattern against the service image path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    /// Require a valid signature on the service binary.
    #[serde(default)]
    pub require_signed: bool,
}

impl ServiceBinaryMatcher {
    /// Returns `true` when no binary criteria are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sha256.is_none()
            && self.publisher.is_none()
            && self.product.is_none()
            && self.path_pattern.is_none()
            && !self.require_signed
    }

    /// Evaluates whether `info` satisfies every criterion in this matcher.
    #[must_use]
    pub fn matches(&self, info: &ServiceBinaryInfo) -> bool {
        if self.require_signed && !info.signed {
            return false;
        }
        if let Some(want_sha) = &self.sha256 {
            let matched = info
                .sha256
                .as_ref()
                .is_some_and(|have| have.eq_ignore_ascii_case(want_sha.trim()));
            if !matched {
                return false;
            }
        }
        if let Some(want_pub) = &self.publisher {
            if !info.signed {
                return false;
            }
            let matched = info
                .publisher
                .as_ref()
                .is_some_and(|have| fold(have.trim(), false) == fold(want_pub.trim(), false));
            if !matched {
                return false;
            }
        }
        if let Some(want_prod) = &self.product {
            let matched = info
                .product
                .as_ref()
                .is_some_and(|have| fold(have.trim(), false) == fold(want_prod.trim(), false));
            if !matched {
                return false;
            }
        }
        if let Some(pat) = &self.path_pattern
            && !wildcard_fold_match(pat, &info.image_path)
        {
            return false;
        }
        true
    }

    /// Specificity contribution for tie-breaking among matching rules.
    #[must_use]
    fn specificity(&self) -> usize {
        let mut score = 0usize;
        if self.sha256.is_some() {
            score += 64;
        }
        if let Some(p) = &self.publisher {
            score += p.trim().len();
        }
        if let Some(p) = &self.product {
            score += p.trim().len();
        }
        if let Some(p) = &self.path_pattern {
            score += literal_len(p);
        }
        score
    }
}

/// Default allowed configuration fields for `configure_*` rules (`start_type` only).
fn default_allowed_config_fields() -> Vec<ServiceConfigField> {
    vec![ServiceConfigField::StartType]
}

/// One `service_action` policy rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceControlRule {
    /// Stable rule identifier.
    pub id: String,
    /// Optional wildcard pattern matching the service key name (`service.name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Optional wildcard pattern matching the service display name (`service.display_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Optional matcher against the service binary identity (`service.binary`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<ServiceBinaryMatcher>,
    /// Service control actions this rule matches.
    pub actions: Vec<ServiceControlAction>,
    /// Action taken when this rule wins.
    pub outcome: ServiceRuleAction,
    /// Delivery mechanism (`brokered` by default, or temporary `dacl`).
    #[serde(default)]
    pub delivery_mode: ServiceDeliveryMode,
    /// Caller scope (`standard_users` by default; `all_users` includes admins).
    #[serde(default)]
    pub scope: ServiceRuleScope,
    /// Permitted configuration fields for `configure_*` actions (defaults to `[start_type]`).
    /// `bin_path` is always forbidden regardless of this list.
    #[serde(default = "default_allowed_config_fields")]
    pub allowed_config_fields: Vec<ServiceConfigField>,
    /// Optional lifetime in seconds for temporary DACL grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dacl_ttl_seconds: Option<u32>,
    /// Optional prompt settings when `outcome` is `prompt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<PromptConfig>,
    /// Optional user name or SID wildcards; empty means any user within `scope`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
}

impl ServiceControlRule {
    /// Returns the effective non-`binPath` config fields permitted for `action`.
    #[must_use]
    pub fn permitted_config_fields(&self, action: ServiceControlAction) -> Vec<ServiceConfigField> {
        match action {
            ServiceControlAction::ConfigureStartup => vec![ServiceConfigField::StartType],
            ServiceControlAction::ConfigureAll => self
                .allowed_config_fields
                .iter()
                .copied()
                .filter(|f| *f != ServiceConfigField::BinPath)
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// Policy section for brokered service control.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceControlPolicy {
    /// Ordered `service_action` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ServiceControlRule>,
    /// Additional tenant-protected service names or wildcards that cannot be
    /// stopped, paused, restarted, or reconfigured without a support token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_services: Vec<String>,
}

/// Verified time-limited support token that overrides service self-protection (#18).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SupportToken {
    /// Unique identifier of the support token (recorded in audit events).
    pub token_id: String,
    /// Wildcard pattern naming which service(s) the token unlocks.
    pub service_pattern: String,
    /// Expiry timestamp in UTC seconds (exclusive).
    pub expires_at: i64,
    /// Whether the agent cryptographically verified the token signature.
    pub verified: bool,
}

impl SupportToken {
    /// Returns `true` if the token is verified, unexpired at `now`, and covers `service_name`.
    #[must_use]
    pub fn covers(&self, service_name: &str, now: i64) -> bool {
        self.verified
            && now < self.expires_at
            && !self.service_pattern.trim().is_empty()
            && wildcard_fold_match(&self.service_pattern, service_name)
    }
}

/// Input to [`evaluate_service_control`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceControlRequest {
    /// Service key name (for example, `"Spooler"`).
    pub service_name: String,
    /// Service display name (for example, `"Print Spooler"`).
    pub display_name: String,
    /// Optional verified binary metadata for the service image.
    pub binary: Option<ServiceBinaryInfo>,
    /// Requested service control action.
    pub action: ServiceControlAction,
    /// Configuration fields requested when `action` is `configure_*`.
    pub requested_config_fields: Vec<ServiceConfigField>,
    /// Whether the calling user is a local administrator.
    pub caller_is_admin: bool,
    /// Calling user name (`DOMAIN\user`), if known.
    pub user_name: Option<String>,
    /// Calling user SID (`S-1-5-21-...`), if known.
    pub user_sid: Option<String>,
    /// Current evaluation time in UTC seconds.
    pub now: i64,
}

/// Outcome verdict produced by [`evaluate_service_control`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceControlVerdict {
    /// Perform the operation directly in the SYSTEM broker (no ACL change).
    AllowBrokered,
    /// Grant temporary DACL rights (`SERVICE_START | SERVICE_STOP`) with rollback journal.
    AllowDacl,
    /// Refuse the operation.
    Block,
    /// Prompt the user (or authoriser) before executing (#156).
    Prompt,
    /// Audit only without executing or blocking.
    Passive,
}

/// Why [`evaluate_service_control`] reached its verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceDecisionReason {
    /// Changing `binPath` is hard-coded forbidden via brokered configure.
    BinPathForbidden,
    /// Built-in self-protection blocked a disruptive action on a critical service.
    SelfProtected,
    /// Tenant `protected_services` blocked a disruptive action.
    TenantProtected,
    /// A verified support token overrode service self-protection.
    SupportTokenOverride,
    /// One or more requested configuration fields are not permitted by the rule.
    ConfigFieldForbidden,
    /// A policy rule matched and determined the verdict.
    RuleMatched,
    /// No rule matched the request (fail closed).
    NoRuleMatched,
}

/// Pure evaluation result for a service control request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceControlDecision {
    /// Resulting verdict.
    pub verdict: ServiceControlVerdict,
    /// Reason the verdict was chosen.
    pub reason: ServiceDecisionReason,
    /// Delivery mode when allowed or prompted.
    pub delivery_mode: Option<ServiceDeliveryMode>,
    /// Winning rule ID, if a rule matched.
    pub matched_rule_id: Option<String>,
    /// Audit event kind associated with this decision.
    pub event_kind: &'static str,
    /// Active support token ID if self-protection was overridden.
    pub support_token_id: Option<String>,
    /// Effective temporary DACL TTL when `delivery_mode == Some(Dacl)`.
    pub dacl_ttl_seconds: Option<u32>,
    /// Prompt configuration when `verdict == Prompt`.
    pub prompt: Option<PromptConfig>,
    /// Whether this decision enforces even against local administrators.
    pub enforced_for_admins: bool,
}

fn literal_len(pattern: &str) -> usize {
    pattern.chars().filter(|c| !matches!(c, '*' | '?')).count()
}

fn user_matches(users: &[String], req: &ServiceControlRequest) -> bool {
    users.is_empty()
        || users.iter().any(|pat| {
            req.user_name
                .as_deref()
                .is_some_and(|n| wildcard_fold_match(pat, n))
                || req
                    .user_sid
                    .as_deref()
                    .is_some_and(|s| wildcard_fold_match(pat, s))
        })
}

fn match_rule_specificity(rule: &ServiceControlRule, req: &ServiceControlRequest) -> Option<usize> {
    if rule.scope == ServiceRuleScope::StandardUsers && req.caller_is_admin {
        return None;
    }
    if !rule.actions.contains(&req.action) || !user_matches(&rule.users, req) {
        return None;
    }
    if rule.service_name.is_none() && rule.display_name.is_none() && rule.binary.is_none() {
        return None;
    }
    let mut specificity = 0usize;
    if let Some(pat) = &rule.service_name {
        if !wildcard_fold_match(pat, &req.service_name) {
            return None;
        }
        specificity += literal_len(pat);
    }
    if let Some(pat) = &rule.display_name {
        if !wildcard_fold_match(pat, &req.display_name) {
            return None;
        }
        specificity += literal_len(pat);
    }
    if let Some(bin_matcher) = &rule.binary {
        let info = req.binary.as_ref()?;
        if !bin_matcher.matches(info) {
            return None;
        }
        specificity += bin_matcher.specificity();
    }
    Some(specificity)
}

/// Evaluates a service control request against `policy` and active `support_tokens`.
#[must_use]
pub fn evaluate_service_control(
    policy: &ServiceControlPolicy,
    req: &ServiceControlRequest,
    support_tokens: &[SupportToken],
) -> ServiceControlDecision {
    // 1. Hard-coded ban: changing binPath is NEVER allowed via brokered configure.
    if req.action.is_configure()
        && req
            .requested_config_fields
            .contains(&ServiceConfigField::BinPath)
    {
        return ServiceControlDecision {
            verdict: ServiceControlVerdict::Block,
            reason: ServiceDecisionReason::BinPathForbidden,
            delivery_mode: None,
            matched_rule_id: None,
            event_kind: events::SERVICE_CONTROL_BLOCKED,
            support_token_id: None,
            dacl_ttl_seconds: None,
            prompt: None,
            enforced_for_admins: true,
        };
    }

    // 2. Self-protection & tenant protected_services check (applies even to admins).
    let builtin_protected = is_builtin_protected_service(&req.service_name);
    let tenant_protected = !builtin_protected
        && policy
            .protected_services
            .iter()
            .any(|pat| wildcard_fold_match(pat, &req.service_name));

    let mut active_token_id: Option<String> = None;
    if req.action.is_disruptive() && (builtin_protected || tenant_protected) {
        if let Some(token) = support_tokens
            .iter()
            .find(|t| t.covers(&req.service_name, req.now))
        {
            active_token_id = Some(token.token_id.clone());
        } else {
            return ServiceControlDecision {
                verdict: ServiceControlVerdict::Block,
                reason: if builtin_protected {
                    ServiceDecisionReason::SelfProtected
                } else {
                    ServiceDecisionReason::TenantProtected
                },
                delivery_mode: None,
                matched_rule_id: None,
                event_kind: events::SERVICE_CONTROL_BLOCKED,
                support_token_id: None,
                dacl_ttl_seconds: None,
                prompt: None,
                enforced_for_admins: true,
            };
        }
    }

    // 3. Rule evaluation: most specific wins; ties break to most restrictive, then earlier rule.
    let best_rule = policy
        .rules
        .iter()
        .enumerate()
        .filter_map(|(idx, rule)| {
            match_rule_specificity(rule, req)
                .map(|spec| (spec, rule.outcome.restrictiveness(), idx, rule))
        })
        .max_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| b.2.cmp(&a.2)))
        .map(|(_, _, _, rule)| rule);

    let Some(rule) = best_rule else {
        if let Some(token_id) = active_token_id {
            return ServiceControlDecision {
                verdict: ServiceControlVerdict::AllowBrokered,
                reason: ServiceDecisionReason::SupportTokenOverride,
                delivery_mode: Some(ServiceDeliveryMode::Brokered),
                matched_rule_id: None,
                event_kind: events::SERVICE_CONTROL_ALLOWED,
                support_token_id: Some(token_id),
                dacl_ttl_seconds: None,
                prompt: None,
                enforced_for_admins: false,
            };
        }
        return ServiceControlDecision {
            verdict: ServiceControlVerdict::Block,
            reason: ServiceDecisionReason::NoRuleMatched,
            delivery_mode: None,
            matched_rule_id: None,
            event_kind: events::SERVICE_CONTROL_BLOCKED,
            support_token_id: None,
            dacl_ttl_seconds: None,
            prompt: None,
            enforced_for_admins: false,
        };
    };

    // 4. Validate requested configuration fields on allow/prompt configure rules.
    if req.action.is_configure()
        && matches!(
            rule.outcome,
            ServiceRuleAction::AllowBrokered | ServiceRuleAction::Prompt
        )
    {
        let permitted = rule.permitted_config_fields(req.action);
        if req
            .requested_config_fields
            .iter()
            .any(|f| !permitted.contains(f))
        {
            return ServiceControlDecision {
                verdict: ServiceControlVerdict::Block,
                reason: ServiceDecisionReason::ConfigFieldForbidden,
                delivery_mode: None,
                matched_rule_id: Some(rule.id.clone()),
                event_kind: events::SERVICE_CONTROL_BLOCKED,
                support_token_id: active_token_id,
                dacl_ttl_seconds: None,
                prompt: None,
                enforced_for_admins: rule.scope == ServiceRuleScope::AllUsers,
            };
        }
    }

    let dacl_ttl = (rule.delivery_mode == ServiceDeliveryMode::Dacl).then(|| {
        rule.dacl_ttl_seconds
            .unwrap_or(DEFAULT_DACL_TTL_SECONDS)
            .clamp(1, MAX_DACL_TTL_SECONDS)
    });

    let reason = if active_token_id.is_some() && rule.outcome != ServiceRuleAction::Block {
        ServiceDecisionReason::SupportTokenOverride
    } else {
        ServiceDecisionReason::RuleMatched
    };

    match rule.outcome {
        ServiceRuleAction::AllowBrokered => ServiceControlDecision {
            verdict: match rule.delivery_mode {
                ServiceDeliveryMode::Brokered => ServiceControlVerdict::AllowBrokered,
                ServiceDeliveryMode::Dacl => ServiceControlVerdict::AllowDacl,
            },
            reason,
            delivery_mode: Some(rule.delivery_mode),
            matched_rule_id: Some(rule.id.clone()),
            event_kind: events::SERVICE_CONTROL_ALLOWED,
            support_token_id: active_token_id,
            dacl_ttl_seconds: dacl_ttl,
            prompt: None,
            enforced_for_admins: rule.scope == ServiceRuleScope::AllUsers,
        },
        ServiceRuleAction::Block => ServiceControlDecision {
            verdict: ServiceControlVerdict::Block,
            reason: ServiceDecisionReason::RuleMatched,
            delivery_mode: None,
            matched_rule_id: Some(rule.id.clone()),
            event_kind: events::SERVICE_CONTROL_BLOCKED,
            support_token_id: active_token_id,
            dacl_ttl_seconds: None,
            prompt: None,
            enforced_for_admins: rule.scope == ServiceRuleScope::AllUsers,
        },
        ServiceRuleAction::Prompt => ServiceControlDecision {
            verdict: ServiceControlVerdict::Prompt,
            reason,
            delivery_mode: Some(rule.delivery_mode),
            matched_rule_id: Some(rule.id.clone()),
            event_kind: events::SERVICE_CONTROL_ALLOWED,
            support_token_id: active_token_id,
            dacl_ttl_seconds: dacl_ttl,
            prompt: rule.prompt.clone(),
            enforced_for_admins: rule.scope == ServiceRuleScope::AllUsers,
        },
        ServiceRuleAction::Passive => ServiceControlDecision {
            verdict: ServiceControlVerdict::Passive,
            reason,
            delivery_mode: None,
            matched_rule_id: Some(rule.id.clone()),
            event_kind: events::SERVICE_CONTROL_ALLOWED,
            support_token_id: active_token_id,
            dacl_ttl_seconds: None,
            prompt: None,
            enforced_for_admins: rule.scope == ServiceRuleScope::AllUsers,
        },
    }
}
