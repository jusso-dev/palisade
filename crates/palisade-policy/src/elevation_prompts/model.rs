//! Data model for reusable elevation prompt definitions and step trees (#156).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Default prompt timeout in seconds (2 minutes; timeout cancels elevation).
pub const DEFAULT_TIMEOUT_SECS: u32 = 120;
/// Maximum permitted prompt timeout in seconds (1 hour).
pub const MAX_TIMEOUT_SECS: u32 = 3_600;
/// Maximum suppression window in minutes (12 hours, #156).
pub const MAX_SUPPRESS_MINUTES: u16 = 720;
/// Default minimum length for free-text justification.
pub const DEFAULT_JUSTIFICATION_MIN_LEN: usize = 10;
/// Default minimum length when the user selects "Other" as their reason.
pub const DEFAULT_OTHER_MIN_LEN: usize = 30;
/// Default maximum justification length in characters.
pub const DEFAULT_JUSTIFICATION_MAX_LEN: usize = 1_000;
/// Hard ceiling on configured justification length limits.
pub const MAX_JUSTIFICATION_LIMIT: usize = 1_000;
/// Maximum allowed nesting depth for `all_of` / `any_of` step trees.
pub const MAX_STEP_TREE_DEPTH: usize = 16;

/// Visual presentation kind of an elevation prompt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptKind {
    /// Blocking modal dialog requiring explicit user interaction.
    #[default]
    Modal,
    /// Informational toast notification.
    ToastInfo,
}

/// Visual emphasis style for the prompt dialog header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderStyle {
    /// Standard neutral header.
    #[default]
    Standard,
    /// Branded accent header.
    Accent,
    /// Caution / elevated-risk header.
    Warning,
    /// High-risk / administrative action header.
    Critical,
}

/// Customisable primary and cancel button labels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptButtons {
    /// Label for the primary / confirm action (`Enter`).
    pub ok_label: String,
    /// Label for the cancel action (`Esc`).
    pub cancel_label: String,
}

impl Default for PromptButtons {
    fn default() -> Self {
        Self {
            ok_label: "Approve".to_owned(),
            cancel_label: "Cancel".to_owned(),
        }
    }
}

/// Localised text overrides for a single BCP-47 language tag (E11 localisation).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptLocale {
    /// Localised dialog title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Localised body template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Localised primary button label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok_label: Option<String>,
    /// Localised cancel button label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_label: Option<String>,
}

/// Resolved, localised prompt text after applying a language tag and template
/// parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPromptText {
    /// Effective title.
    pub title: String,
    /// Effective body with `{param}` placeholders substituted.
    pub body: String,
    /// Effective primary button label.
    pub ok_label: String,
    /// Effective cancel button label.
    pub cancel_label: String,
}

/// Reusable elevation prompt definition referenced by elevation rules (#156).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptDefinition {
    /// Stable unique identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Modal dialog or informational toast.
    #[serde(default)]
    pub kind: PromptKind,
    /// Dialog title in the default language.
    pub title: String,
    /// Header visual emphasis style.
    #[serde(default)]
    pub header_style: HeaderStyle,
    /// Body template supporting `{parameter}` substitution.
    pub body: String,
    /// Primary and cancel button labels.
    #[serde(default)]
    pub buttons: PromptButtons,
    /// Timeout in seconds (default 120; expiry cancels elevation).
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u32,
    /// Render the prompt on an isolated Windows secure desktop.
    #[serde(default)]
    pub secure_desktop: bool,
    /// Localised text overrides keyed by BCP-47 language tag (for example `"fr-CA"` or `"fr"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub languages: BTreeMap<String, PromptLocale>,
    /// Minutes (`0..=720`) to suppress re-prompting MFA or re-auth for the same
    /// user, application hash, and rule. Cached in agent memory only.
    #[serde(default)]
    pub suppress_for_minutes: u16,
    /// Boolean expression tree (`all_of` / `any_of`) of required prompt steps.
    pub steps: PromptStepExpr,
}

const fn default_timeout_seconds() -> u32 {
    DEFAULT_TIMEOUT_SECS
}

impl PromptDefinition {
    /// Resolves title, body, and button labels for an optional BCP-47 language
    /// tag (falling back from region-qualified tags such as `"fr-CA"` to `"fr"`
    /// and finally to the prompt's default strings) and expands `{key}`
    /// placeholders in the body.
    #[must_use]
    pub fn resolve_text(
        &self,
        lang: Option<&str>,
        params: &BTreeMap<String, String>,
    ) -> ResolvedPromptText {
        let locale = lang.and_then(|tag| {
            self.languages.get(tag).or_else(|| {
                tag.split_once(['-', '_'])
                    .and_then(|(primary, _)| self.languages.get(primary))
            })
        });
        let title = locale
            .and_then(|l| l.title.as_deref())
            .unwrap_or(&self.title)
            .to_owned();
        let body_template = locale.and_then(|l| l.body.as_deref()).unwrap_or(&self.body);
        let ok_label = locale
            .and_then(|l| l.ok_label.as_deref())
            .unwrap_or(&self.buttons.ok_label)
            .to_owned();
        let cancel_label = locale
            .and_then(|l| l.cancel_label.as_deref())
            .unwrap_or(&self.buttons.cancel_label)
            .to_owned();

        ResolvedPromptText {
            title,
            body: render_template(body_template, params),
            ok_label,
            cancel_label,
        }
    }
}

/// Renders `{key}` placeholders in `template` using `params`. Unknown keys are
/// left intact so typos remain visible during review.
#[must_use]
pub fn render_template(template: &str, params: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let key = &after_open[..close];
            if let Some(val) = params.get(key) {
                out.push_str(val);
            } else {
                out.push('{');
                out.push_str(key);
                out.push('}');
            }
            rest = &after_open[close + 1..];
        } else {
            out.push('{');
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

/// Recursive `all_of` / `any_of` expression tree over prompt steps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptStepExpr {
    /// Every child expression must be satisfied.
    AllOf(Vec<PromptStepExpr>),
    /// At least one child expression must be satisfied.
    AnyOf(Vec<PromptStepExpr>),
    /// A single leaf prompt step.
    Step(PromptStep),
}

impl PromptStepExpr {
    /// Returns the nesting depth of this expression tree (a single leaf has
    /// depth 1).
    #[must_use]
    pub fn depth(&self) -> usize {
        match self {
            Self::Step(_) => 1,
            Self::AllOf(children) | Self::AnyOf(children) => {
                1 + children.iter().map(Self::depth).max().unwrap_or(0)
            }
        }
    }

    /// Visits every leaf [`PromptStep`] in pre-order traversal.
    pub fn visit_steps(&self, f: &mut impl FnMut(&PromptStep)) {
        match self {
            Self::Step(step) => f(step),
            Self::AllOf(children) | Self::AnyOf(children) => {
                for child in children {
                    child.visit_steps(f);
                }
            }
        }
    }
}

/// Individual interactive or cryptographic verification step inside a prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PromptStep {
    /// Explicit Yes/No confirmation.
    Confirm(ConfirmStep),
    /// Business justification capture.
    Justification(JustificationStep),
    /// Re-authentication of the active session user.
    UserReauth(UserReauthStep),
    /// Over-the-shoulder authorisation by a designated user or group member.
    DesignatedAuthoriser(DesignatedAuthoriserStep),
    /// Step-up MFA via an external OIDC identity provider.
    MfaOidc(MfaOidcStep),
    /// Step-up MFA via a RADIUS server (PAP or MS-CHAPv2).
    MfaRadius(MfaRadiusStep),
    /// Offline RFC 6238 TOTP verification for disconnected devices.
    TotpOffline(TotpOfflineStep),
    /// Challenge/response delegation (#159).
    ChallengeResponse(ChallengeResponseStep),
}

impl PromptStep {
    /// Canonical `snake_case` identifier for this step type.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Confirm(_) => "confirm",
            Self::Justification(_) => "justification",
            Self::UserReauth(_) => "user_reauth",
            Self::DesignatedAuthoriser(_) => "designated_authoriser",
            Self::MfaOidc(_) => "mfa_oidc",
            Self::MfaRadius(_) => "mfa_radius",
            Self::TotpOffline(_) => "totp_offline",
            Self::ChallengeResponse(_) => "challenge_response",
        }
    }

    /// Whether this step may be skipped during an active `suppress_for_minutes`
    /// window (MFA and user re-authentication steps only).
    #[must_use]
    pub const fn is_suppressible(&self) -> bool {
        matches!(
            self,
            Self::UserReauth(_) | Self::MfaOidc(_) | Self::MfaRadius(_) | Self::TotpOffline(_)
        )
    }
}

/// Simple Yes/No confirmation step.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmStep {
    /// Optional step-specific confirmation message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_text: Option<String>,
}

/// How the user provides a business justification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JustificationMode {
    /// Free-form text entry.
    #[default]
    FreeText,
    /// Selection from a predefined list of reasons.
    ReasonsList,
    /// Selection from predefined reasons, or "Other" with free-text detail.
    ReasonsListPlusOther,
}

/// Whether optional contact fields (email or phone) are shown or required.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactCapture {
    /// Field is not shown.
    #[default]
    Hidden,
    /// Field is shown and validated if non-empty.
    Optional,
    /// Field is shown and must be provided.
    Required,
}

/// One predefined business reason entry with optional localised labels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredefinedReason {
    /// Stable reason identifier recorded in audit logs.
    pub id: String,
    /// Default display label.
    pub label: String,
    /// Localised labels keyed by BCP-47 language tag.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels_by_lang: BTreeMap<String, String>,
}

impl PredefinedReason {
    /// Resolves the localised label for `lang`, falling back to `self.label`.
    #[must_use]
    pub fn localized_label(&self, lang: Option<&str>) -> &str {
        lang.and_then(|tag| {
            self.labels_by_lang.get(tag).or_else(|| {
                tag.split_once(['-', '_'])
                    .and_then(|(primary, _)| self.labels_by_lang.get(primary))
            })
        })
        .map_or(self.label.as_str(), String::as_str)
    }
}

/// Business justification step configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JustificationStep {
    /// Entry mode (`free_text`, `reasons_list`, or `reasons_list_plus_other`).
    #[serde(default)]
    pub mode: JustificationMode,
    /// Minimum character count for free-text mode (default 10, range 0–1000).
    #[serde(default = "default_justification_min_len")]
    pub min_length: usize,
    /// Minimum character count when "Other" is selected (default 30, range 0–1000).
    #[serde(default = "default_other_min_len")]
    pub other_min_length: usize,
    /// Maximum character count (default 1000).
    #[serde(default = "default_justification_max_len")]
    pub max_length: usize,
    /// Predefined reasons for dropdown modes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<PredefinedReason>,
    /// Remember the user's reason per application hash (with expiry).
    #[serde(default)]
    pub remember_per_app: bool,
    /// Optional expiry in hours for remembered per-app reasons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_ttl_hours: Option<u32>,
    /// Require a ticketing/change reference matching `ticket_ref_pattern`.
    #[serde(default)]
    pub require_ticket_ref: bool,
    /// Optional linear-time regular expression validating the ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref_pattern: Option<String>,
    /// Email capture setting.
    #[serde(default)]
    pub capture_email: ContactCapture,
    /// Phone number capture setting.
    #[serde(default)]
    pub capture_phone: ContactCapture,
}

const fn default_justification_min_len() -> usize {
    DEFAULT_JUSTIFICATION_MIN_LEN
}

const fn default_other_min_len() -> usize {
    DEFAULT_OTHER_MIN_LEN
}

const fn default_justification_max_len() -> usize {
    DEFAULT_JUSTIFICATION_MAX_LEN
}

impl Default for JustificationStep {
    fn default() -> Self {
        Self {
            mode: JustificationMode::FreeText,
            min_length: DEFAULT_JUSTIFICATION_MIN_LEN,
            other_min_length: DEFAULT_OTHER_MIN_LEN,
            max_length: DEFAULT_JUSTIFICATION_MAX_LEN,
            reasons: Vec::new(),
            remember_per_app: false,
            remember_ttl_hours: None,
            require_ticket_ref: false,
            ticket_ref_pattern: None,
            capture_email: ContactCapture::Hidden,
            capture_phone: ContactCapture::Hidden,
        }
    }
}

/// Allowed methods for re-authenticating the active session user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReauthMethod {
    /// OS password logon (`LogonUserW` / `LsaLogonUser`).
    Password,
    /// OS smart-card credential provider.
    SmartCard,
    /// OS biometric or PIN user consent verifier.
    OsBiometricPin,
}

/// Re-authentication of the session user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserReauthStep {
    /// Allowed re-authentication methods.
    pub methods: Vec<ReauthMethod>,
}

/// Scope of a designated authoriser principal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalScope {
    /// Local machine user or group.
    #[default]
    Local,
    /// On-premises directory (Active Directory) user or group.
    Directory,
    /// Cloud directory user or group.
    Cloud,
}

/// A user or group principal permitted to authorise an elevation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoriserPrincipal {
    /// Security identifier (SID) of the authorised user or group.
    pub sid: String,
    /// Principal directory scope.
    #[serde(default)]
    pub scope: PrincipalScope,
    /// Optional display label for console readability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// How an elevation authorised by a designated principal executes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthoriserMode {
    /// App runs under the requesting user's identity (recommended).
    #[default]
    AuthoriseOnly,
    /// App runs under the authoriser's logon token (breaks HKCU and attribution).
    RunAsAuthoriser,
}

/// Over-the-shoulder authorisation by a designated user or group member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesignatedAuthoriserStep {
    /// Permitted authoriser users or groups by SID.
    pub principals: Vec<AuthoriserPrincipal>,
    /// Whether to run as the user (`authorise_only`) or as the authoriser
    /// (`run_as_authoriser`).
    #[serde(default)]
    pub mode: AuthoriserMode,
}

/// OIDC authentication flow mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcFlow {
    /// Authorization Code + PKCE via loopback redirect (`http://127.0.0.1:<port>`).
    #[default]
    AuthorizationCodePkce,
    /// RFC 8628 Device Authorization Grant (compatible with `secure_desktop = true`).
    DeviceCode,
}

/// Step-up MFA through an external OIDC identity provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaOidcStep {
    /// HTTPS issuer / authority URL.
    pub authority: String,
    /// Registered OIDC client identifier.
    pub client_id: String,
    /// OIDC flow (`authorization_code_pkce` or `device_code`).
    #[serde(default)]
    pub flow: OidcFlow,
    /// Use an embedded webview instead of the system browser (only allowed when
    /// `secure_desktop = false`).
    #[serde(default)]
    pub use_embedded_webview: bool,
    /// Requested scopes (for example `["openid", "profile"]`).
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// Requested `acr_values` (Authentication Context Class References).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acr_values: Vec<String>,
    /// Maximum acceptable authentication age in seconds (`max_age`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_secs: Option<u64>,
    /// Pass the session user's UPN as `login_hint`.
    #[serde(default = "default_true")]
    pub send_login_hint: bool,
    /// Optional explicit HTTP proxy URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Claims that must be present and match on the verified ID token.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_claims: BTreeMap<String, String>,
    /// Allow an identity different from the session user (delegated approver).
    #[serde(default)]
    pub allow_different_identity: bool,
}

fn default_oidc_scopes() -> Vec<String> {
    vec!["openid".to_owned()]
}

const fn default_true() -> bool {
    true
}

/// RADIUS server endpoint configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusServerConfig {
    /// Hostname or IP address.
    pub host: String,
    /// UDP port (default 1812).
    #[serde(default = "default_radius_port")]
    pub port: u16,
}

const fn default_radius_port() -> u16 {
    1812
}

/// RADIUS authentication mechanism.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadiusAuthProtocol {
    /// Password Authentication Protocol (RFC 2865 §5.2).
    Pap,
    /// MS-CHAPv2 (RFC 2548).
    #[default]
    MsChapV2,
}

/// Step-up MFA via one or more RADIUS servers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaRadiusStep {
    /// Ordered failover list of RADIUS servers.
    pub servers: Vec<RadiusServerConfig>,
    /// Reference to the DPAPI-machine sealed shared secret (never plaintext).
    pub secret_ref: String,
    /// Authentication protocol (`pap` or `mschapv2`).
    #[serde(default)]
    pub protocol: RadiusAuthProtocol,
    /// Per-attempt network timeout in seconds (default 5).
    #[serde(default = "default_radius_timeout")]
    pub timeout_seconds: u16,
    /// Retry count per server (default 2).
    #[serde(default = "default_radius_retries")]
    pub retries: u8,
}

const fn default_radius_timeout() -> u16 {
    5
}

const fn default_radius_retries() -> u8 {
    2
}

/// HMAC digest algorithm for RFC 6238 offline TOTP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotpAlgorithm {
    /// HMAC-SHA-1 (RFC 6238 default for authenticator-app interoperability).
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// Offline RFC 6238 TOTP verification step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpOfflineStep {
    /// HMAC digest algorithm (`sha1`, `sha256`, or `sha512`).
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
    /// Number of decimal digits (`6..=8`, default 6).
    #[serde(default = "default_totp_digits")]
    pub digits: u8,
    /// Time-step period in seconds (default 30).
    #[serde(default = "default_totp_period")]
    pub period_seconds: u32,
    /// Accepted clock-skew window in time steps (`±skew_steps`, default 1).
    #[serde(default = "default_totp_skew")]
    pub skew_steps: u8,
}

const fn default_totp_digits() -> u8 {
    6
}

const fn default_totp_period() -> u32 {
    30
}

const fn default_totp_skew() -> u8 {
    1
}

impl Default for TotpOfflineStep {
    fn default() -> Self {
        Self {
            algorithm: TotpAlgorithm::Sha1,
            digits: default_totp_digits(),
            period_seconds: default_totp_period(),
            skew_steps: default_totp_skew(),
        }
    }
}

/// Challenge/response step delegating to #159.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeResponseStep {
    /// Allow offline challenge/response codes when disconnected.
    #[serde(default = "default_true")]
    pub allow_offline: bool,
    /// Optional helpdesk contact guidance shown in the dialog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helpdesk_contact: Option<String>,
}

impl Default for ChallengeResponseStep {
    fn default() -> Self {
        Self {
            allow_offline: true,
            helpdesk_contact: None,
        }
    }
}
