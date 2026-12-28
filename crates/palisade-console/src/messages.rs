//! Customisable endpoint block/prompt messages, variable substitution,
//! conditional template rendering, precedence resolution, and designer linting
//! (#147).
//!
//! **Audit-logging invariant (ISM-1660):** Silent mode suppresses only the
//! interactive endpoint UI notification. It **never** suppresses audit or
//! execution event logging on the agent or server.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::branding::{WCAG_AA_NORMAL_RATIO, contrast_ratio, is_valid_asset_uri};
use crate::html::{
    Html, MAX_MARKDOWN_CHARS, expand_url_template, is_trusted_url_placeholder,
    render_restricted_markdown_with_vars, sanitize_markdown_url, strip_ascii_prefix_ignore_case,
    url_encode,
};

/// Maximum number of action buttons allowed on a single message dialog (#147).
pub const MAX_ACTION_BUTTONS: usize = 4;

/// Maximum number of language variants allowed on a single message template.
pub const MAX_TEMPLATE_LANGUAGES: usize = 32;

/// Maximum template name length in Unicode scalar values.
pub const MAX_TEMPLATE_NAME_CHARS: usize = 128;

/// Maximum localised dialog title length in Unicode scalar values.
pub const MAX_TEMPLATE_TITLE_CHARS: usize = 256;

/// Maximum unsigned-publisher label length in Unicode scalar values.
pub const MAX_UNSIGNED_PUBLISHER_LABEL_CHARS: usize = 128;

/// Maximum action button label length in Unicode scalar values.
pub const MAX_BUTTON_LABEL_CHARS: usize = 64;

/// Maximum action button target template length in Unicode scalar values.
pub const MAX_BUTTON_TARGET_CHARS: usize = 2_048;

/// Maximum `mailto:` subject template length in Unicode scalar values.
pub const MAX_MAILTO_SUBJECT_CHARS: usize = 256;

/// Maximum `mailto:` body template length in Unicode scalar values.
pub const MAX_MAILTO_BODY_CHARS: usize = 2_000;

/// Maximum number of diagnostics emitted by [`lint_template`].
pub const MAX_LINT_DIAGNOSTICS: usize = 64;

/// Maximum substituted variable value length before truncation with `…` (#147).
pub const MAX_VAR_VALUE_CHARS: usize = 260;

/// Maximum banner image width in pixels (#147).
pub const MAX_BANNER_IMAGE_WIDTH: u32 = 600;

/// Maximum banner image height in pixels (#147).
pub const MAX_BANNER_IMAGE_HEIGHT: u32 = 80;

/// Maximum banner image byte size (256 KiB per #147).
pub const MAX_BANNER_IMAGE_BYTES: usize = 256 * 1024;

/// Maximum nesting depth for conditional template blocks to prevent stack/CPU abuse.
const MAX_TEMPLATE_DEPTH: usize = 16;

/// All user-facing and admin-notice message types supported by the designer (#147).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    /// Execution, script, DLL, or installer blocked.
    Block,
    /// Admin-only driver block log text (no interactive UI).
    BlockDriverAdminNotice,
    /// Optional audit-mode notice ("this would be blocked"; off by default).
    AuditNotice,
    /// Interactive allow/block prompt (#143).
    Prompt,
    /// Self-approval authorisation dialog (#143).
    SelfApproval,
    /// Challenge/response authorisation code dialog (#121).
    ChallengeResponse,
    /// Armed / triggered install mode notification (#123).
    ArmedInstall,
    /// Maintenance window active banner.
    MaintenanceBanner,
    /// Temporary override active banner.
    OverrideActive,
    /// End-user request submission form (#140).
    RequestForm,
    /// Confirmation that a request was submitted.
    RequestSubmitted,
    /// Approval request approved notification.
    RequestResultApproved,
    /// Approval request rejected notification.
    RequestResultRejected,
    /// Approver requested more information.
    RequestMoreInfo,
    /// One-click run-now notification after approval.
    RunNow,
    /// Elevation confirmation dialog.
    ElevationConfirm,
    /// Elevation justification prompt.
    ElevationReason,
    /// Elevation granted notice.
    ElevationGranted,
    /// Elevation expiring warning.
    ElevationExpiring,
    /// Elevation denied notice.
    ElevationDenied,
    /// Temporary grant expiring warning.
    GrantExpiring,
    /// Temporary grant expired notice.
    GrantExpired,
    /// Removable storage access blocked.
    StorageBlock,
    /// Network destination blocked.
    NetworkBlock,
    /// Process containment action blocked.
    ContainmentBlock,
    /// Install window started notification.
    InstallWindowStarted,
    /// Install window ended notification.
    InstallWindowEnded,
    /// Offline override code prompt (#9).
    OfflineOverridePrompt,
    /// Self-service catalogue alternative suggestion.
    CatalogueSuggestion,
    /// Tamper protection notice when a user attempts to stop/uninstall the agent.
    TamperNotice,
    /// Support log collection consent dialog.
    LogCollectionConsent,
}

impl MessageType {
    /// Human-readable display name for console dropdowns and tables.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Block => "Block (Execution / Script / Library)",
            Self::BlockDriverAdminNotice => "Driver Block (Admin Log Notice)",
            Self::AuditNotice => "Audit Notice (Would Block)",
            Self::Prompt => "Prompt (User Decision)",
            Self::SelfApproval => "Self-Approval",
            Self::ChallengeResponse => "Challenge / Response",
            Self::ArmedInstall => "Armed Install Mode",
            Self::MaintenanceBanner => "Maintenance Banner",
            Self::OverrideActive => "Override Active Banner",
            Self::RequestForm => "Request Form",
            Self::RequestSubmitted => "Request Submitted",
            Self::RequestResultApproved => "Request Approved",
            Self::RequestResultRejected => "Request Rejected",
            Self::RequestMoreInfo => "Request More Info",
            Self::RunNow => "Run Now",
            Self::ElevationConfirm => "Elevation Confirm",
            Self::ElevationReason => "Elevation Reason",
            Self::ElevationGranted => "Elevation Granted",
            Self::ElevationExpiring => "Elevation Expiring",
            Self::ElevationDenied => "Elevation Denied",
            Self::GrantExpiring => "Grant Expiring",
            Self::GrantExpired => "Grant Expired",
            Self::StorageBlock => "Storage Block",
            Self::NetworkBlock => "Network Block",
            Self::ContainmentBlock => "Containment Block",
            Self::InstallWindowStarted => "Install Window Started",
            Self::InstallWindowEnded => "Install Window Ended",
            Self::OfflineOverridePrompt => "Offline Override Prompt",
            Self::CatalogueSuggestion => "Catalogue Suggestion",
            Self::TamperNotice => "Tamper Protection Notice",
            Self::LogCollectionConsent => "Log Collection Consent",
        }
    }

    /// Stable machine identifier (`snake_case`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::BlockDriverAdminNotice => "block_driver_admin_notice",
            Self::AuditNotice => "audit_notice",
            Self::Prompt => "prompt",
            Self::SelfApproval => "self_approval",
            Self::ChallengeResponse => "challenge_response",
            Self::ArmedInstall => "armed_install",
            Self::MaintenanceBanner => "maintenance_banner",
            Self::OverrideActive => "override_active",
            Self::RequestForm => "request_form",
            Self::RequestSubmitted => "request_submitted",
            Self::RequestResultApproved => "request_result_approved",
            Self::RequestResultRejected => "request_result_rejected",
            Self::RequestMoreInfo => "request_more_info",
            Self::RunNow => "run_now",
            Self::ElevationConfirm => "elevation_confirm",
            Self::ElevationReason => "elevation_reason",
            Self::ElevationGranted => "elevation_granted",
            Self::ElevationExpiring => "elevation_expiring",
            Self::ElevationDenied => "elevation_denied",
            Self::GrantExpiring => "grant_expiring",
            Self::GrantExpired => "grant_expired",
            Self::StorageBlock => "storage_block",
            Self::NetworkBlock => "network_block",
            Self::ContainmentBlock => "containment_block",
            Self::InstallWindowStarted => "install_window_started",
            Self::InstallWindowEnded => "install_window_ended",
            Self::OfflineOverridePrompt => "offline_override_prompt",
            Self::CatalogueSuggestion => "catalogue_suggestion",
            Self::TamperNotice => "tamper_notice",
            Self::LogCollectionConsent => "log_collection_consent",
        }
    }

    /// Default WCAG-AA-compliant `(background, foreground)` banner colours (#147).
    #[must_use]
    pub const fn default_banner_colours(self) -> (&'static str, &'static str) {
        match self {
            Self::Block
            | Self::BlockDriverAdminNotice
            | Self::RequestResultRejected
            | Self::ElevationDenied
            | Self::GrantExpired
            | Self::StorageBlock
            | Self::NetworkBlock
            | Self::ContainmentBlock
            | Self::TamperNotice => ("#991b1b", "#ffffff"),
            Self::AuditNotice
            | Self::Prompt
            | Self::SelfApproval
            | Self::ChallengeResponse
            | Self::MaintenanceBanner
            | Self::OverrideActive
            | Self::RequestMoreInfo
            | Self::ElevationExpiring
            | Self::GrantExpiring
            | Self::OfflineOverridePrompt => ("#92400e", "#ffffff"),
            Self::ElevationConfirm
            | Self::ElevationReason
            | Self::ElevationGranted
            | Self::ArmedInstall
            | Self::InstallWindowStarted
            | Self::InstallWindowEnded
            | Self::RequestForm
            | Self::RequestSubmitted
            | Self::CatalogueSuggestion
            | Self::LogCollectionConsent => ("#1e40af", "#ffffff"),
            Self::RequestResultApproved | Self::RunNow => ("#166534", "#ffffff"),
        }
    }
}

/// Visual presentation style of an endpoint message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageStyle {
    /// Non-blocking desktop toast notification.
    Toast,
    /// Modal dialog window.
    Modal,
    /// Silent / no UI notification (audit logging is ALWAYS preserved).
    None,
}

/// Semantic header icon style.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderType {
    /// No header icon.
    None,
    /// Informational icon.
    Info,
    /// Warning icon.
    Warning,
    /// Error / block icon.
    Error,
    /// Question / prompt icon.
    Question,
}

/// Header banner appearance (solid colour or constrained PNG image).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BannerConfig {
    /// Solid `#RRGGBB` banner background with contrast-checked foreground text.
    Solid {
        /// Background hex colour (`#RRGGBB`).
        background_hex: String,
        /// Foreground/header text hex colour (`#RRGGBB`).
        text_hex: String,
    },
    /// Content-addressed PNG banner image (max 600x80 px, <= 256 KiB).
    Image {
        /// Validated asset URI.
        uri: String,
        /// Image width in pixels.
        width_px: u32,
        /// Image height in pixels.
        height_px: u32,
        /// Payload size in bytes.
        size_bytes: usize,
        /// Header text hex colour overlaid or below the banner.
        text_hex: String,
    },
}

/// Automatic metadata lines inserted above custom body text (#147).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoLine {
    /// Executable or script file name.
    ProgramName,
    /// Authenticode publisher (or custom unsigned string).
    Publisher,
    /// Full file path (rendered LTR isolated).
    FilePath,
    /// File version metadata.
    FileVersion,
    /// Blocking rule name / reason.
    ReasonBlocked,
    /// Associated approval request number.
    RequestNumber,
}

/// Action button kind (#147).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonKind {
    /// Dismiss the dialog.
    Close,
    /// Open the approval request workflow.
    Request,
    /// Trigger prompt-mode self-approval.
    SelfApprove,
    /// Allow execution once.
    Allow,
    /// Confirm block.
    Block,
    /// Treat file as an installer.
    TreatAsInstaller,
    /// Run newly approved application immediately.
    RunNow,
    /// Open an `https://` help or portal link.
    Link,
    /// Launch a `mailto:` support message with templated subject/body.
    Mailto,
    /// Open the self-service application catalogue.
    Catalogue,
    /// Suppress future toasts for the same file in this session.
    DontShowAgain,
    /// Toggle technical details expander (hash, signer, rule, policy version).
    Details,
}

/// Configurable dialog action button (up to 4 per message).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionButton {
    /// Semantic button action.
    pub kind: ButtonKind,
    /// Visible button label.
    pub label: String,
    /// Whether this button is displayed.
    pub visible: bool,
    /// Whether this button is the primary/default action (at most one per message).
    pub is_default: bool,
    /// Optional URL or email target template (for `Link` and `Mailto`).
    pub target_template: Option<String>,
    /// Optional email subject template (for `Mailto`).
    pub mailto_subject_template: Option<String>,
    /// Optional email body template (for `Mailto`).
    pub mailto_body_template: Option<String>,
}

/// Justification / reason capture configuration (#140, #147).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCaptureMode {
    /// No justification field displayed.
    None,
    /// Optional justification field.
    Optional,
    /// Justification required before submitting.
    Required,
}

/// Input control style for justification capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonInputKind {
    /// Free-text input.
    Text,
    /// Predefined dropdown only.
    Dropdown,
    /// Predefined dropdown with an "Other" free-text box.
    DropdownWithOther,
}

/// Reason capture block embedded in prompt/self-approval/request/elevation dialogs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasonCaptureConfig {
    /// Whether reason capture is none, optional, or required.
    pub mode: ReasonCaptureMode,
    /// Input widget type.
    pub input: ReasonInputKind,
    /// Predefined business justifications.
    pub predefined: Vec<String>,
    /// Minimum character count when free text is entered.
    pub min_chars: usize,
    /// Maximum character count when free text is entered.
    pub max_chars: usize,
    /// Remember the user's previous justification per application.
    pub remember_per_app: bool,
}

impl Default for ReasonCaptureConfig {
    fn default() -> Self {
        Self {
            mode: ReasonCaptureMode::None,
            input: ReasonInputKind::DropdownWithOther,
            predefined: vec![
                "Required for daily role".to_owned(),
                "Software update / patch".to_owned(),
                "Incident response / troubleshooting".to_owned(),
            ],
            min_chars: 10,
            max_chars: 500,
            remember_per_app: false,
        }
    }
}

/// Per-language localised copy for a [`MessageTemplate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalisedMessageCopy {
    /// Dialog or toast title (supports `{namespace.field}` substitution).
    pub title: String,
    /// Restricted-Markdown body template (max 4,000 chars).
    pub body_markdown: String,
    /// Custom string shown when a file has no valid publisher signature.
    pub unsigned_publisher_label: String,
}

/// Behavioural options for an endpoint message (#147).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageOptions {
    /// Show the technical details expander (SHA-256, signer, rule, policy rev).
    pub show_details_expander: bool,
    /// Optional auto-dismiss timeout in seconds (`0` = no timeout).
    pub timeout_seconds: u32,
    /// Action taken when `timeout_seconds` expires (e.g. `"close"`, `"block"`).
    pub timeout_action: String,
    /// Display the tenant or product logo.
    pub show_logo: bool,
    /// Render elevation prompt on the Windows secure desktop.
    pub secure_desktop: bool,
    /// Play a subtle OS notification chime.
    pub play_sound: bool,
    /// Silent mode: suppresses ONLY interactive UI notifications.
    ///
    /// **Invariant (ISM-1660):** Silent mode NEVER suppresses audit or execution
    /// event logging.
    pub silent_ui_only: bool,
}

impl Default for MessageOptions {
    fn default() -> Self {
        Self {
            show_details_expander: true,
            timeout_seconds: 0,
            timeout_action: "close".to_owned(),
            show_logo: true,
            secure_desktop: false,
            play_sound: false,
            silent_ui_only: false,
        }
    }
}

/// Complete customisable message template authored in the dialog designer (#147).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageTemplate {
    /// Stable message identifier.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Human-readable template name.
    pub name: String,
    /// Message scenario type.
    pub message_type: MessageType,
    /// Presentation style (`toast`, `modal`, `none`).
    pub style: MessageStyle,
    /// Semantic header icon type.
    pub header_type: HeaderType,
    /// Header banner colour or image.
    pub banner: BannerConfig,
    /// Default fallback language tag (e.g. `"en-AU"`).
    pub default_language: String,
    /// Per-language copy keyed by BCP-47 tag.
    pub languages: BTreeMap<String, LocalisedMessageCopy>,
    /// Automatic metadata lines rendered before the custom body.
    pub auto_lines: Vec<AutoLine>,
    /// Up to 4 configurable action buttons.
    pub buttons: Vec<ActionButton>,
    /// Optional justification capture configuration.
    pub reason_capture: ReasonCaptureConfig,
    /// Behavioural options (including UI-only silent mode).
    pub options: MessageOptions,
}

impl MessageTemplate {
    /// Always returns `false`: Palisade message templates and silent mode NEVER
    /// suppress execution or audit event logging (ISM-1660, #147).
    #[must_use]
    pub const fn suppresses_audit_logging(&self) -> bool {
        false
    }

    /// Returns `true` if interactive UI is suppressed for this template.
    #[must_use]
    pub const fn is_ui_silent(&self) -> bool {
        self.options.silent_ui_only || matches!(self.style, MessageStyle::None)
    }

    /// Selects the localised copy for `locale`, falling back to parent language,
    /// `default_language`, and finally `en-AU`.
    #[must_use]
    pub fn copy_for_locale(&self, locale: &str) -> Option<&LocalisedMessageCopy> {
        let chain = crate::i18n::fallback_chain(locale, &self.default_language);
        for candidate in chain {
            if let Some((_, copy)) = self
                .languages
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&candidate))
            {
                return Some(copy);
            }
        }
        self.languages.values().next()
    }

    /// Returns a built-in, WCAG-AA-compliant default template for `message_type`.
    #[must_use]
    pub fn builtin_default(message_type: MessageType) -> Self {
        let (bg, fg) = message_type.default_banner_colours();
        let (style, header_type, title, body, buttons, reason_mode) = match message_type {
            MessageType::Block => (
                MessageStyle::Modal,
                HeaderType::Error,
                "{brand.product_name}: Application Blocked",
                "**{file.name}** was blocked by policy **{policy.name}** (`{rule.name}`).\n\n{{#if request.enabled}}If you need this application for work, select **Request Access** below.{{else}}Contact your IT administrator at [{brand.support_email}](mailto:{brand.support_email}) for assistance.{{/if}}",
                vec![
                    ActionButton {
                        kind: ButtonKind::Request,
                        label: "Request Access".to_owned(),
                        visible: true,
                        is_default: true,
                        target_template: None,
                        mailto_subject_template: None,
                        mailto_body_template: None,
                    },
                    ActionButton {
                        kind: ButtonKind::Close,
                        label: "Close".to_owned(),
                        visible: true,
                        is_default: false,
                        target_template: None,
                        mailto_subject_template: None,
                        mailto_body_template: None,
                    },
                ],
                ReasonCaptureMode::None,
            ),
            MessageType::Prompt | MessageType::SelfApproval => (
                MessageStyle::Modal,
                HeaderType::Question,
                "{brand.product_name}: Confirm Application Execution",
                "You are about to run **{file.name}** ({file.publisher}). Provide a business justification to continue.",
                vec![
                    ActionButton {
                        kind: ButtonKind::SelfApprove,
                        label: "Allow & Log".to_owned(),
                        visible: true,
                        is_default: true,
                        target_template: None,
                        mailto_subject_template: None,
                        mailto_body_template: None,
                    },
                    ActionButton {
                        kind: ButtonKind::Block,
                        label: "Block".to_owned(),
                        visible: true,
                        is_default: false,
                        target_template: None,
                        mailto_subject_template: None,
                        mailto_body_template: None,
                    },
                ],
                ReasonCaptureMode::Required,
            ),
            MessageType::ChallengeResponse | MessageType::OfflineOverridePrompt => (
                MessageStyle::Modal,
                HeaderType::Warning,
                "{brand.product_name}: Authorisation Code Required",
                "Provide the challenge code displayed below to your administrator and enter the signed response code to authorise **{file.name}**.",
                vec![
                    ActionButton {
                        kind: ButtonKind::Allow,
                        label: "Verify Code".to_owned(),
                        visible: true,
                        is_default: true,
                        target_template: None,
                        mailto_subject_template: None,
                        mailto_body_template: None,
                    },
                    ActionButton {
                        kind: ButtonKind::Close,
                        label: "Cancel".to_owned(),
                        visible: true,
                        is_default: false,
                        target_template: None,
                        mailto_subject_template: None,
                        mailto_body_template: None,
                    },
                ],
                ReasonCaptureMode::Optional,
            ),
            MessageType::ArmedInstall => (
                MessageStyle::Toast,
                HeaderType::Info,
                "{brand.product_name}: Armed Install Ready",
                "Triggered install mode is armed for **{file.name}**. Re-run the installer within **{duration}**.",
                vec![ActionButton {
                    kind: ButtonKind::RunNow,
                    label: "Run Installer".to_owned(),
                    visible: true,
                    is_default: true,
                    target_template: None,
                    mailto_subject_template: None,
                    mailto_body_template: None,
                }],
                ReasonCaptureMode::None,
            ),
            MessageType::MaintenanceBanner | MessageType::OverrideActive => (
                MessageStyle::Toast,
                HeaderType::Warning,
                "{brand.product_name}: Temporary Window Active",
                "Temporary authorisation window is active on **{computer.name}** until **{expiry}** ({expiry.relative}). All executions continue to be logged.",
                vec![ActionButton {
                    kind: ButtonKind::Close,
                    label: "Dismiss".to_owned(),
                    visible: true,
                    is_default: true,
                    target_template: None,
                    mailto_subject_template: None,
                    mailto_body_template: None,
                }],
                ReasonCaptureMode::None,
            ),
            MessageType::BlockDriverAdminNotice => (
                MessageStyle::None,
                HeaderType::None,
                "Driver blocked: {file.name}",
                "Kernel driver `{file.path}` (`{file.sha256}`) blocked by rule `{rule.name}`.",
                Vec::new(),
                ReasonCaptureMode::None,
            ),
            _ => (
                MessageStyle::Toast,
                HeaderType::Info,
                "{brand.product_name}: Policy Notification",
                "Policy **{policy.name}** applied action **{decision}** to **{file.name}**.",
                vec![ActionButton {
                    kind: ButtonKind::Close,
                    label: "OK".to_owned(),
                    visible: true,
                    is_default: true,
                    target_template: None,
                    mailto_subject_template: None,
                    mailto_body_template: None,
                }],
                ReasonCaptureMode::None,
            ),
        };

        let mut languages = BTreeMap::new();
        languages.insert(
            "en-AU".to_owned(),
            LocalisedMessageCopy {
                title: title.to_owned(),
                body_markdown: body.to_owned(),
                unsigned_publisher_label: "Unverified publisher".to_owned(),
            },
        );

        Self {
            id: format!("builtin-{}", message_type.as_str()),
            tenant_id: "default".to_owned(),
            name: format!("Default {}", message_type.label()),
            message_type,
            style,
            header_type,
            banner: BannerConfig::Solid {
                background_hex: bg.to_owned(),
                text_hex: fg.to_owned(),
            },
            default_language: "en-AU".to_owned(),
            languages,
            auto_lines: vec![
                AutoLine::ProgramName,
                AutoLine::Publisher,
                AutoLine::FilePath,
                AutoLine::ReasonBlocked,
            ],
            buttons,
            reason_capture: ReasonCaptureConfig {
                mode: reason_mode,
                ..ReasonCaptureConfig::default()
            },
            options: MessageOptions {
                silent_ui_only: matches!(message_type, MessageType::BlockDriverAdminNotice),
                secure_desktop: matches!(
                    message_type,
                    MessageType::ElevationConfirm | MessageType::ElevationReason
                ),
                ..MessageOptions::default()
            },
        }
    }
}

/// Rule-level message override (#147).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RuleMessageOverride {
    /// Inherit from policy -> group -> tenant -> built-in default.
    Default,
    /// Use a specific custom template ID.
    Custom {
        /// Identifier of the custom [`MessageTemplate`].
        message_id: String,
    },
    /// Suppress UI notification only. **Never** suppresses audit/event logging.
    Silent,
}

impl RuleMessageOverride {
    /// Resolves the effective message across the precedence chain:
    /// `rule -> policy -> computer group -> tenant default -> built-in default` (#147).
    ///
    /// Returns `(template, ui_suppressed)`. Audit logging is always enabled.
    #[must_use]
    pub fn resolve(
        message_type: MessageType,
        rule_override: Option<&RuleMessageOverride>,
        policy_id: Option<&str>,
        group_id: Option<&str>,
        tenant_id: Option<&str>,
        catalogue: &BTreeMap<String, MessageTemplate>,
    ) -> (MessageTemplate, bool) {
        if let Some(RuleMessageOverride::Silent) = rule_override {
            let mut silent = MessageTemplate::builtin_default(message_type);
            silent.style = MessageStyle::None;
            silent.options.silent_ui_only = true;
            return (silent, true);
        }

        let candidate_ids = [
            match rule_override {
                Some(RuleMessageOverride::Custom { message_id }) => Some(message_id.as_str()),
                _ => None,
            },
            policy_id,
            group_id,
            tenant_id,
        ];

        for id in candidate_ids.into_iter().flatten() {
            if let Some(tpl) = catalogue.get(id)
                && tpl.message_type == message_type
            {
                let silent = tpl.is_ui_silent();
                return (tpl.clone(), silent);
            }
        }

        let fallback = MessageTemplate::builtin_default(message_type);
        let silent = fallback.is_ui_silent();
        (fallback, silent)
    }
}

/// Descriptor for a documented template variable in the designer variable picker (#147).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VariableSpec {
    /// Variable key without braces (e.g. `"file.name"`).
    pub key: &'static str,
    /// Category label for picker grouping.
    pub category: &'static str,
    /// Short description shown in the designer.
    pub description: &'static str,
    /// Example value used in picker previews.
    pub sample: &'static str,
    /// Whether this variable requires tenant opt-in `allow_sensitive_vars`.
    pub sensitive: bool,
}

/// Complete published variable catalogue for #147 dialogs.
pub const VARIABLE_CATALOGUE: &[VariableSpec] = &[
    // File
    VariableSpec {
        key: "file.name",
        category: "File",
        description: "File basename",
        sample: "setup.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "file.path",
        category: "File",
        description: "Full file path",
        sample: "C:\\Users\\alex\\Downloads\\setup.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "file.dir",
        category: "File",
        description: "Parent directory",
        sample: "C:\\Users\\alex\\Downloads",
        sensitive: false,
    },
    VariableSpec {
        key: "file.ext",
        category: "File",
        description: "File extension",
        sample: ".exe",
        sensitive: false,
    },
    VariableSpec {
        key: "file.original_name",
        category: "File",
        description: "PE OriginalFilename",
        sample: "installer.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "file.sha256",
        category: "File",
        description: "SHA-256 digest",
        sample: "e3b0c44298fc1c149afbf4c8996fb924",
        sensitive: false,
    },
    VariableSpec {
        key: "file.sha1",
        category: "File",
        description: "SHA-1 digest",
        sample: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        sensitive: false,
    },
    VariableSpec {
        key: "file.md5",
        category: "File",
        description: "MD5 digest",
        sample: "d41d8cd98f00b204e9800998ecf8427e",
        sensitive: false,
    },
    VariableSpec {
        key: "file.size",
        category: "File",
        description: "Formatted file size",
        sample: "4.2 MiB",
        sensitive: false,
    },
    VariableSpec {
        key: "file.version",
        category: "File",
        description: "PE FileVersion",
        sample: "2.4.1.0",
        sensitive: false,
    },
    VariableSpec {
        key: "file.product",
        category: "File",
        description: "PE ProductName",
        sample: "Acme Sync Tool",
        sensitive: false,
    },
    VariableSpec {
        key: "file.company",
        category: "File",
        description: "PE CompanyName",
        sample: "Acme Software Pty Ltd",
        sensitive: false,
    },
    VariableSpec {
        key: "file.description",
        category: "File",
        description: "PE FileDescription",
        sample: "Acme Sync Installer",
        sensitive: false,
    },
    VariableSpec {
        key: "file.publisher",
        category: "File",
        description: "Authenticode signer subject",
        sample: "Acme Software Pty Ltd",
        sensitive: false,
    },
    VariableSpec {
        key: "file.signer_issuer",
        category: "File",
        description: "Signing certificate issuer",
        sample: "DigiCert Trusted G4 Code Signing",
        sensitive: false,
    },
    VariableSpec {
        key: "file.signed",
        category: "File",
        description: "Whether validly signed (yes/no)",
        sample: "yes",
        sensitive: false,
    },
    VariableSpec {
        key: "file.owner",
        category: "File",
        description: "NTFS file owner",
        sample: "CORP\\alex",
        sensitive: false,
    },
    VariableSpec {
        key: "file.created",
        category: "File",
        description: "Creation timestamp",
        sample: "2026-12-06 10:15 AEST",
        sensitive: false,
    },
    VariableSpec {
        key: "file.origin_url",
        category: "File",
        description: "Mark-of-the-Web download URL",
        sample: "https://downloads.example.com/setup.exe",
        sensitive: true,
    },
    VariableSpec {
        key: "file.origin_domain",
        category: "File",
        description: "Download origin domain",
        sample: "downloads.example.com",
        sensitive: false,
    },
    VariableSpec {
        key: "file.zone",
        category: "File",
        description: "Zone.Identifier security zone",
        sample: "Internet",
        sensitive: false,
    },
    VariableSpec {
        key: "file.network_location",
        category: "File",
        description: "UNC share location",
        sample: "\\\\files01\\software",
        sensitive: false,
    },
    VariableSpec {
        key: "file.drive_type",
        category: "File",
        description: "Volume drive type",
        sample: "Fixed",
        sensitive: false,
    },
    // Process
    VariableSpec {
        key: "process.name",
        category: "Process",
        description: "Process image name",
        sample: "setup.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "process.path",
        category: "Process",
        description: "Process image path",
        sample: "C:\\Users\\alex\\Downloads\\setup.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "process.cmdline",
        category: "Process",
        description: "Process command line (sensitive)",
        sample: "setup.exe /quiet",
        sensitive: true,
    },
    VariableSpec {
        key: "process.pid",
        category: "Process",
        description: "Process identifier",
        sample: "8420",
        sensitive: false,
    },
    VariableSpec {
        key: "parent.name",
        category: "Process",
        description: "Parent process name",
        sample: "explorer.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "parent.path",
        category: "Process",
        description: "Parent process path",
        sample: "C:\\Windows\\explorer.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "parent.publisher",
        category: "Process",
        description: "Parent process signer",
        sample: "OS Vendor",
        sensitive: false,
    },
    VariableSpec {
        key: "grandparent.name",
        category: "Process",
        description: "Grandparent process name",
        sample: "userinit.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "interpreter.name",
        category: "Process",
        description: "Script interpreter name",
        sample: "pwsh.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "script.path",
        category: "Process",
        description: "Script file path",
        sample: "C:\\Scripts\\deploy.ps1",
        sensitive: false,
    },
    // User & device
    VariableSpec {
        key: "user.name",
        category: "User & Device",
        description: "Username",
        sample: "alex",
        sensitive: false,
    },
    VariableSpec {
        key: "user.domain",
        category: "User & Device",
        description: "User domain",
        sample: "CORP",
        sensitive: false,
    },
    VariableSpec {
        key: "user.upn",
        category: "User & Device",
        description: "User principal name",
        sample: "alex@corp.example.com",
        sensitive: false,
    },
    VariableSpec {
        key: "user.display_name",
        category: "User & Device",
        description: "User display name",
        sample: "Alex Rivera",
        sensitive: false,
    },
    VariableSpec {
        key: "session.id",
        category: "User & Device",
        description: "Windows session ID",
        sample: "2",
        sensitive: false,
    },
    VariableSpec {
        key: "session.type",
        category: "User & Device",
        description: "Session type (Console/RDP)",
        sample: "Console",
        sensitive: false,
    },
    VariableSpec {
        key: "client.name",
        category: "User & Device",
        description: "Remote client hostname",
        sample: "LAPTOP-04",
        sensitive: false,
    },
    VariableSpec {
        key: "client.ip",
        category: "User & Device",
        description: "Remote client IP (sensitive)",
        sample: "10.24.0.42",
        sensitive: true,
    },
    VariableSpec {
        key: "computer.name",
        category: "User & Device",
        description: "Computer hostname",
        sample: "WKSTN-MEL-014",
        sensitive: false,
    },
    VariableSpec {
        key: "computer.fqdn",
        category: "User & Device",
        description: "Computer FQDN",
        sample: "wkstn-mel-014.corp.example.com",
        sensitive: false,
    },
    VariableSpec {
        key: "computer.domain",
        category: "User & Device",
        description: "Computer domain",
        sample: "corp.example.com",
        sensitive: false,
    },
    VariableSpec {
        key: "computer.ip",
        category: "User & Device",
        description: "Computer IP address",
        sample: "100.64.12.14",
        sensitive: false,
    },
    VariableSpec {
        key: "computer.os",
        category: "User & Device",
        description: "Operating system version",
        sample: "Windows 11 24H2",
        sensitive: false,
    },
    VariableSpec {
        key: "device.id",
        category: "User & Device",
        description: "Palisade device UUID",
        sample: "0194b8c0-1111-7000-8000-000000000014",
        sensitive: false,
    },
    // Policy
    VariableSpec {
        key: "policy.name",
        category: "Policy",
        description: "Applied policy name",
        sample: "Workstations — E8 L2",
        sensitive: false,
    },
    VariableSpec {
        key: "policy.version",
        category: "Policy",
        description: "Applied policy revision",
        sample: "rev-42",
        sensitive: false,
    },
    VariableSpec {
        key: "group.name",
        category: "Policy",
        description: "Computer group name",
        sample: "Melbourne Workstations",
        sensitive: false,
    },
    VariableSpec {
        key: "tenant.name",
        category: "Policy",
        description: "Tenant display name",
        sample: "Acme Australia",
        sensitive: false,
    },
    VariableSpec {
        key: "rule.name",
        category: "Policy",
        description: "Matching rule name",
        sample: "Block unsigned downloads",
        sensitive: false,
    },
    VariableSpec {
        key: "rule.id",
        category: "Policy",
        description: "Matching rule ID",
        sample: "rule-0018",
        sensitive: false,
    },
    VariableSpec {
        key: "rule.type",
        category: "Policy",
        description: "Rule type",
        sample: "deny_path",
        sensitive: false,
    },
    VariableSpec {
        key: "decision",
        category: "Policy",
        description: "Evaluation decision (block/allow/prompt/audit)",
        sample: "block",
        sensitive: false,
    },
    VariableSpec {
        key: "mode",
        category: "Policy",
        description: "Enforcement mode (enforce/audit)",
        sample: "enforce",
        sensitive: false,
    },
    VariableSpec {
        key: "operation",
        category: "Policy",
        description: "Intercepted operation",
        sample: "execute",
        sensitive: false,
    },
    VariableSpec {
        key: "target.name",
        category: "Policy",
        description: "Target resource name",
        sample: "USB Drive (E:)",
        sensitive: false,
    },
    VariableSpec {
        key: "target.path",
        category: "Policy",
        description: "Target resource path",
        sample: "E:\\tool.exe",
        sensitive: false,
    },
    VariableSpec {
        key: "target.device",
        category: "Policy",
        description: "Target device ID",
        sample: "USBSTOR\\DISK",
        sensitive: false,
    },
    VariableSpec {
        key: "target.share",
        category: "Policy",
        description: "Target network share",
        sample: "\\\\nas\\drops",
        sensitive: false,
    },
    VariableSpec {
        key: "target.host",
        category: "Policy",
        description: "Target remote host",
        sample: "downloads.example.com",
        sensitive: false,
    },
    VariableSpec {
        key: "target.port",
        category: "Policy",
        description: "Target remote port",
        sample: "443",
        sensitive: false,
    },
    // Request
    VariableSpec {
        key: "request.enabled",
        category: "Request",
        description: "Whether requests are enabled (true/false)",
        sample: "true",
        sensitive: false,
    },
    VariableSpec {
        key: "request.number",
        category: "Request",
        description: "Approval request number",
        sample: "REQ-2026-00412",
        sensitive: false,
    },
    VariableSpec {
        key: "request.status",
        category: "Request",
        description: "Current request status",
        sample: "pending",
        sensitive: false,
    },
    VariableSpec {
        key: "request.url",
        category: "Request",
        description: "Console URL for request",
        sample: "https://palisade.example.com/approvals/REQ-2026-00412",
        sensitive: false,
    },
    VariableSpec {
        key: "approver.name",
        category: "Request",
        description: "Approver display name",
        sample: "Jordan Lee",
        sensitive: false,
    },
    VariableSpec {
        key: "approver.note",
        category: "Request",
        description: "Approver comment",
        sample: "Approved for 24 hours",
        sensitive: false,
    },
    VariableSpec {
        key: "expiry",
        category: "Request",
        description: "Grant expiry timestamp",
        sample: "2026-12-07 11:00 AEST",
        sensitive: false,
    },
    VariableSpec {
        key: "expiry.relative",
        category: "Request",
        description: "Relative time until expiry",
        sample: "in 24 hours",
        sensitive: false,
    },
    VariableSpec {
        key: "duration",
        category: "Request",
        description: "Grant or window duration",
        sample: "30 minutes",
        sensitive: false,
    },
    VariableSpec {
        key: "elevation.method",
        category: "Request",
        description: "Elevation mechanism",
        sample: "jit_token",
        sensitive: false,
    },
    VariableSpec {
        key: "auth.methods",
        category: "Request",
        description: "Required auth methods",
        sample: "TOTP",
        sensitive: false,
    },
    // Branding & catalogue
    VariableSpec {
        key: "brand.product_name",
        category: "Branding",
        description: "Tenant product name",
        sample: "Palisade",
        sensitive: false,
    },
    VariableSpec {
        key: "brand.support_email",
        category: "Branding",
        description: "Support email address",
        sample: "helpdesk@example.com",
        sensitive: false,
    },
    VariableSpec {
        key: "brand.support_url",
        category: "Branding",
        description: "Support portal URL",
        sample: "https://helpdesk.example.com",
        sensitive: false,
    },
    VariableSpec {
        key: "brand.support_phone",
        category: "Branding",
        description: "Support phone number",
        sample: "+61 3 9000 0100",
        sensitive: false,
    },
    VariableSpec {
        key: "catalogue.alternatives",
        category: "Branding",
        description: "Approved catalogue alternatives",
        sample: "Acme Sync 2.5 (Approved)",
        sensitive: false,
    },
];

/// Returns `true` if `key` is a known variable name or valid `env:NAME` key.
#[must_use]
pub fn is_known_variable(key: &str) -> bool {
    if let Some(env_name) = key.strip_prefix("env:") {
        return !env_name.is_empty()
            && env_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    VARIABLE_CATALOGUE.iter().any(|v| v.key == key)
}

/// Returns `true` if `key` is a sensitive variable requiring tenant opt-in (#147).
#[must_use]
pub fn is_sensitive_variable(key: &str) -> bool {
    matches!(key, "process.cmdline" | "client.ip" | "file.origin_url")
}

/// Substitution context populated from a decision event or preview scenario (#147).
#[derive(Clone, Debug, Default)]
pub struct VariableContext {
    values: BTreeMap<String, String>,
    env_values: BTreeMap<String, String>,
    env_allowlist: BTreeSet<String>,
    /// Whether `process.cmdline`, `client.ip`, and `file.origin_url` may be expanded.
    pub allow_sensitive_vars: bool,
}

impl VariableContext {
    /// Creates an empty [`VariableContext`] with sensitive variables disabled by default.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a standard variable value (e.g. `"file.name"`, `"setup.exe"`).
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.values.insert(key.into(), value.into());
    }

    /// Allow-lists and sets an environment variable (`{env:NAME}`).
    pub fn set_allowed_env(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let key = name.into();
        self.env_allowlist.insert(key.clone());
        self.env_values.insert(key, value.into());
    }

    /// Looks up a variable, enforcing sensitive-variable opt-in, env allow-list,
    /// and 260-character truncation with `…`.
    #[must_use]
    pub fn get(&self, key: &str) -> String {
        if is_sensitive_variable(key) && !self.allow_sensitive_vars {
            return String::new();
        }
        let raw = if let Some(env_name) = key.strip_prefix("env:") {
            if !self.env_allowlist.contains(env_name) {
                return String::new();
            }
            self.env_values.get(env_name).map_or("", String::as_str)
        } else {
            self.values.get(key).map_or("", String::as_str)
        };
        truncate_with_ellipsis(raw, MAX_VAR_VALUE_CHARS)
    }

    /// Evaluates whether a variable value is truthy in `{{#if field}}`.
    #[must_use]
    pub fn is_truthy(&self, key: &str) -> bool {
        let val = self.get(key);
        let lower = val.trim().to_ascii_lowercase();
        !lower.is_empty() && lower != "false" && lower != "no" && lower != "0"
    }

    /// Returns a built-in sample context for the dialog designer live preview (#147).
    #[must_use]
    pub fn sample_scenario(scenario: PreviewScenario) -> Self {
        let mut ctx = Self::new();
        for spec in VARIABLE_CATALOGUE {
            ctx.set(spec.key, spec.sample);
        }
        match scenario {
            PreviewScenario::SignedExeBlock => {
                ctx.set("file.name", "sync-client.exe");
                ctx.set("file.signed", "yes");
                ctx.set("file.publisher", "Acme Software Pty Ltd");
                ctx.set("decision", "block");
                ctx.set("mode", "enforce");
                ctx.set("request.enabled", "true");
            }
            PreviewScenario::UnsignedScriptBlock => {
                ctx.set("file.name", "cleanup.ps1");
                ctx.set("file.path", "C:\\Users\\alex\\Downloads\\cleanup.ps1");
                ctx.set("file.signed", "no");
                ctx.set("file.publisher", "");
                ctx.set("interpreter.name", "pwsh.exe");
                ctx.set("decision", "block");
                ctx.set("mode", "enforce");
                ctx.set("rule.name", "Block unsigned PowerShell scripts");
            }
            PreviewScenario::DriverBlock => {
                ctx.set("file.name", "legacy_io.sys");
                ctx.set("file.path", "C:\\Windows\\System32\\drivers\\legacy_io.sys");
                ctx.set("rule.name", "Vulnerable driver blocklist");
                ctx.set("decision", "block");
                ctx.set("mode", "enforce");
                ctx.set("request.enabled", "false");
            }
            PreviewScenario::AuditModeNotice => {
                ctx.set("file.name", "report-gen.exe");
                ctx.set("decision", "audit");
                ctx.set("mode", "audit");
                ctx.set("rule.name", "Default Deny (Audit)");
            }
            PreviewScenario::ApprovedRequest => {
                ctx.set("file.name", "acme-cli.exe");
                ctx.set("decision", "allow");
                ctx.set("request.status", "approved");
                ctx.set("approver.name", "Jordan Lee");
                ctx.set(
                    "approver.note",
                    "Approved for engineering workstation group",
                );
            }
        }
        ctx
    }
}

/// Built-in sample preview scenarios for the Message & Dialog Designer (#147).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewScenario {
    /// Block of a signed executable.
    SignedExeBlock,
    /// Block of an unsigned script.
    UnsignedScriptBlock,
    /// Block of a vulnerable kernel driver.
    DriverBlock,
    /// Audit-mode "would block" notice.
    AuditModeNotice,
    /// Approved access request result.
    ApprovedRequest,
}

impl PreviewScenario {
    /// All built-in preview scenarios.
    pub const ALL: &'static [Self] = &[
        Self::SignedExeBlock,
        Self::UnsignedScriptBlock,
        Self::DriverBlock,
        Self::AuditModeNotice,
        Self::ApprovedRequest,
    ];

    /// Human-readable label for the designer selector.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SignedExeBlock => "Blocked signed executable",
            Self::UnsignedScriptBlock => "Blocked unsigned script",
            Self::DriverBlock => "Blocked kernel driver",
            Self::AuditModeNotice => "Audit mode (would block)",
            Self::ApprovedRequest => "Approved request",
        }
    }
}

/// Escaping context applied when substituting variables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeContext {
    /// Plain text / Markdown source (later HTML-escaped by [`crate::html::render_restricted_markdown`]).
    PlainText,
    /// URL query parameter / `mailto:` subject or body (percent-encoded).
    UrlParam,
}

/// Renders a template string with conditional blocks (`{{#if ...}}`,
/// `{{#unless ...}}`, `{{else}}`, `{{#block}}`, `{{#prompt}}`, `{{#approve}}`,
/// `{{#restrict}}`) and `{namespace.field}` / `{env:NAME}` substitutions (#147).
///
/// Bounded and panic-free on arbitrary malformed input.
#[must_use]
pub fn render_template(template: &str, ctx: &VariableContext, escape: EscapeContext) -> String {
    let bounded: String = template.chars().take(MAX_MARKDOWN_CHARS * 2).collect();
    let evaluated = eval_blocks(&bounded, ctx, 0);
    substitute_variables(&evaluated, ctx, escape)
}

/// Fully rendered dialog ready for preview or display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedMessage {
    /// Rendered plain-text title.
    pub title: String,
    /// Rendered safe HTML body (restricted Markdown subset).
    pub body_html: Html,
    /// Rendered visible action buttons (with `request` hidden if disabled).
    pub buttons: Vec<RenderedButton>,
    /// Whether interactive UI is suppressed (audit logging still occurs).
    pub ui_silent: bool,
}

/// Rendered button with expanded label and sanitised optional href.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedButton {
    /// Semantic kind.
    pub kind: ButtonKind,
    /// Expanded button label.
    pub label: String,
    /// Whether this is the primary/default button.
    pub is_default: bool,
    /// Sanitised `https:` or `mailto:` URI when applicable.
    pub href: Option<String>,
}

/// Renders a [`MessageTemplate`] in `locale` with `ctx` into a safe [`RenderedMessage`].
#[must_use]
pub fn render_message(
    tpl: &MessageTemplate,
    locale: &str,
    ctx: &VariableContext,
    requests_enabled: bool,
) -> RenderedMessage {
    let copy = tpl.copy_for_locale(locale);
    let (raw_title, raw_body) = match copy {
        Some(c) => (c.title.as_str(), c.body_markdown.as_str()),
        None => (tpl.name.as_str(), ""),
    };

    let bounded_title: String = raw_title.chars().take(MAX_TEMPLATE_TITLE_CHARS).collect();
    let title = render_template(&bounded_title, ctx, EscapeContext::PlainText);
    // Evaluate conditional template blocks first, then parse Markdown structure
    // BEFORE substituting untrusted variables ({file.name}, {file.path},
    // {process.cmdline}) so endpoint-controlled values can never inject
    // phishing links or break out of code/emphasis spans.
    let bounded_body: String = raw_body.chars().take(MAX_MARKDOWN_CHARS * 2).collect();
    let evaluated_body = eval_blocks(&bounded_body, ctx, 0);
    let resolver = |key: &str| ctx.get(key);
    let body_html = render_restricted_markdown_with_vars(&evaluated_body, Some(&resolver));

    let mut buttons = Vec::new();
    for btn in tpl.buttons.iter().take(MAX_ACTION_BUTTONS) {
        if !btn.visible {
            continue;
        }
        // Hide-request rule (#147): if policy disables requests, always hide Request button.
        if !requests_enabled && btn.kind == ButtonKind::Request {
            continue;
        }
        let bounded_label: String = btn.label.chars().take(MAX_BUTTON_LABEL_CHARS).collect();
        let label = render_template(&bounded_label, ctx, EscapeContext::PlainText);
        let href = build_button_href(btn, ctx);
        buttons.push(RenderedButton {
            kind: btn.kind,
            label,
            is_default: btn.is_default,
            href,
        });
    }

    RenderedMessage {
        title,
        body_html,
        buttons,
        ui_silent: tpl.is_ui_silent(),
    }
}

fn build_button_href(btn: &ActionButton, ctx: &VariableContext) -> Option<String> {
    let resolver = |key: &str| ctx.get(key);
    match btn.kind {
        ButtonKind::Link => {
            let target = btn.target_template.as_deref()?;
            let bounded: String = target.chars().take(MAX_BUTTON_TARGET_CHARS).collect();
            let evaluated = eval_blocks(&bounded, ctx, 0);
            let expanded = expand_url_template(&evaluated, Some(&resolver))?;
            strip_ascii_prefix_ignore_case(&expanded, "https://")
                .is_some()
                .then_some(expanded)
        }
        ButtonKind::Mailto => {
            let target = btn.target_template.as_deref()?;
            let bounded: String = target.chars().take(MAX_BUTTON_TARGET_CHARS).collect();
            let evaluated = eval_blocks(&bounded, ctx, 0);
            let trimmed = evaluated.trim();
            let mailto_tpl = if strip_ascii_prefix_ignore_case(trimmed, "mailto:").is_some() {
                trimmed.to_owned()
            } else {
                format!("mailto:{trimmed}")
            };
            let base = expand_url_template(&mailto_tpl, Some(&resolver))?;
            strip_ascii_prefix_ignore_case(&base, "mailto:")?;
            let mut query_parts = Vec::new();
            if let Some(subj) = &btn.mailto_subject_template {
                let bounded_subj: String = subj.chars().take(MAX_MAILTO_SUBJECT_CHARS).collect();
                let s = url_encode(&render_template(
                    &bounded_subj,
                    ctx,
                    EscapeContext::PlainText,
                ));
                query_parts.push(format!("subject={s}"));
            }
            if let Some(body) = &btn.mailto_body_template {
                let bounded_body: String = body.chars().take(MAX_MAILTO_BODY_CHARS).collect();
                let b = url_encode(&render_template(
                    &bounded_body,
                    ctx,
                    EscapeContext::PlainText,
                ));
                query_parts.push(format!("body={b}"));
            }
            let full = if query_parts.is_empty() {
                base
            } else {
                let sep = if base.contains('?') { '&' } else { '?' };
                format!("{base}{sep}{}", query_parts.join("&"))
            };
            sanitize_markdown_url(&full).map(str::to_owned)
        }
        _ => None,
    }
}

/// Severity of a message template linter finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Prevents saving/publishing the template.
    Error,
    /// Advisory warning shown in the designer.
    Warning,
}

/// Single diagnostic reported by [`lint_template`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateLintDiagnostic {
    /// Error or warning severity.
    pub severity: LintSeverity,
    /// Machine code (e.g. `"unknown_variable"`, `"contrast_too_low"`).
    pub code: &'static str,
    /// Human-readable description.
    pub message: String,
}

fn exceeds_max_chars(s: &str, max_chars: usize) -> bool {
    s.chars().nth(max_chars).is_some()
}

fn push_diag(diags: &mut Vec<TemplateLintDiagnostic>, diag: TemplateLintDiagnostic) {
    if diags.len() < MAX_LINT_DIAGNOSTICS {
        diags.push(diag);
    } else if diag.severity == LintSeverity::Error
        && let Some(pos) = diags
            .iter()
            .rposition(|d| d.severity == LintSeverity::Warning)
    {
        diags[pos] = diag;
    }
}

/// Lints a [`MessageTemplate`] for unknown variables, disallowed URL schemes,
/// contrast failures, missing required fields, oversized banner images, and
/// button/body constraints (#147).
#[must_use]
pub fn lint_template(tpl: &MessageTemplate) -> Vec<TemplateLintDiagnostic> {
    let mut diags = Vec::new();

    if tpl.name.trim().is_empty() {
        push_diag(
            &mut diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "missing_name",
                message: "Template name is required".to_owned(),
            },
        );
    } else if exceeds_max_chars(&tpl.name, MAX_TEMPLATE_NAME_CHARS) {
        push_diag(
            &mut diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "name_too_long",
                message: format!("Template name exceeds {MAX_TEMPLATE_NAME_CHARS} characters"),
            },
        );
    }

    if tpl.languages.is_empty() {
        push_diag(
            &mut diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "missing_languages",
                message: "Template must include at least one language variant".to_owned(),
            },
        );
    } else if tpl.languages.len() > MAX_TEMPLATE_LANGUAGES {
        push_diag(
            &mut diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "too_many_languages",
                message: format!(
                    "At most {MAX_TEMPLATE_LANGUAGES} language variants are permitted"
                ),
            },
        );
    }

    // Banner checks
    match &tpl.banner {
        BannerConfig::Solid {
            background_hex,
            text_hex,
        } => match contrast_ratio(text_hex, background_hex) {
            None => push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "invalid_colour",
                    message: "Banner background and text colours must be valid #RRGGBB hex codes"
                        .to_owned(),
                },
            ),
            Some(ratio) if ratio < WCAG_AA_NORMAL_RATIO => push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "contrast_too_low",
                    message: format!(
                        "Banner contrast ratio {ratio:.2}:1 is below WCAG AA ({WCAG_AA_NORMAL_RATIO:.1}:1)"
                    ),
                },
            ),
            Some(_) => {}
        },
        BannerConfig::Image {
            uri,
            width_px,
            height_px,
            size_bytes,
            text_hex,
        } => {
            if !is_valid_asset_uri(uri) {
                push_diag(
                    &mut diags,
                    TemplateLintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "invalid_banner_uri",
                        message: "Banner image URI must be /assets/... or https://".to_owned(),
                    },
                );
            }
            if *width_px > MAX_BANNER_IMAGE_WIDTH || *height_px > MAX_BANNER_IMAGE_HEIGHT {
                push_diag(
                    &mut diags,
                    TemplateLintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "banner_dimensions_exceeded",
                        message: format!(
                            "Banner image {width_px}x{height_px} exceeds {MAX_BANNER_IMAGE_WIDTH}x{MAX_BANNER_IMAGE_HEIGHT} px limit"
                        ),
                    },
                );
            }
            if *size_bytes > MAX_BANNER_IMAGE_BYTES {
                push_diag(
                    &mut diags,
                    TemplateLintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "banner_size_exceeded",
                        message: format!(
                            "Banner image size ({size_bytes} bytes) exceeds {MAX_BANNER_IMAGE_BYTES} byte limit"
                        ),
                    },
                );
            }
            if crate::branding::parse_hex_color(text_hex).is_none() {
                push_diag(
                    &mut diags,
                    TemplateLintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "invalid_colour",
                        message: "Header text colour must be a valid #RRGGBB hex code".to_owned(),
                    },
                );
            }
        }
    }

    // Buttons checks
    if tpl.buttons.len() > MAX_ACTION_BUTTONS {
        push_diag(
            &mut diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "too_many_buttons",
                message: format!("At most {MAX_ACTION_BUTTONS} action buttons are permitted"),
            },
        );
    }
    let default_count = tpl
        .buttons
        .iter()
        .take(MAX_ACTION_BUTTONS)
        .filter(|b| b.visible && b.is_default)
        .count();
    if default_count > 1 {
        push_diag(
            &mut diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "multiple_default_buttons",
                message: "At most one visible button may be marked as default".to_owned(),
            },
        );
    }
    for btn in tpl.buttons.iter().take(MAX_ACTION_BUTTONS) {
        if btn.visible && btn.label.trim().is_empty() {
            push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "empty_button_label",
                    message: "Visible action buttons must have a non-empty label".to_owned(),
                },
            );
        } else if exceeds_max_chars(&btn.label, MAX_BUTTON_LABEL_CHARS) {
            push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "button_label_too_long",
                    message: format!("Button label exceeds {MAX_BUTTON_LABEL_CHARS} characters"),
                },
            );
        } else {
            check_unknown_vars(&btn.label, &mut diags);
        }

        if matches!(btn.kind, ButtonKind::Link | ButtonKind::Mailto) {
            match btn.target_template.as_deref() {
                None => push_diag(
                    &mut diags,
                    TemplateLintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "missing_button_target",
                        message: format!(
                            "Button '{}' ({:?}) requires a target URL or email",
                            truncate_with_ellipsis(&btn.label, MAX_BUTTON_LABEL_CHARS),
                            btn.kind
                        ),
                    },
                ),
                Some(raw_target) if exceeds_max_chars(raw_target, MAX_BUTTON_TARGET_CHARS) => {
                    push_diag(
                        &mut diags,
                        TemplateLintDiagnostic {
                            severity: LintSeverity::Error,
                            code: "button_target_too_long",
                            message: format!(
                                "Button target template exceeds {MAX_BUTTON_TARGET_CHARS} characters"
                            ),
                        },
                    );
                }
                Some(raw_target) => {
                    let target = raw_target.trim();
                    if target.is_empty() {
                        push_diag(
                            &mut diags,
                            TemplateLintDiagnostic {
                                severity: LintSeverity::Error,
                                code: "missing_button_target",
                                message: format!(
                                    "Button '{}' ({:?}) requires a target URL or email",
                                    truncate_with_ellipsis(&btn.label, MAX_BUTTON_LABEL_CHARS),
                                    btn.kind
                                ),
                            },
                        );
                    } else {
                        check_target_scheme(target, btn.kind, &mut diags);
                        check_unknown_vars(target, &mut diags);
                    }
                }
            }
        } else if let Some(t) = &btn.target_template
            && exceeds_max_chars(t, MAX_BUTTON_TARGET_CHARS)
        {
            push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "button_target_too_long",
                    message: format!(
                        "Button target template exceeds {MAX_BUTTON_TARGET_CHARS} characters"
                    ),
                },
            );
        }

        if let Some(s) = &btn.mailto_subject_template {
            if exceeds_max_chars(s, MAX_MAILTO_SUBJECT_CHARS) {
                push_diag(
                    &mut diags,
                    TemplateLintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "mailto_subject_too_long",
                        message: format!(
                            "Mailto subject template exceeds {MAX_MAILTO_SUBJECT_CHARS} characters"
                        ),
                    },
                );
            } else {
                check_unknown_vars(s, &mut diags);
            }
        }
        if let Some(b) = &btn.mailto_body_template {
            if exceeds_max_chars(b, MAX_MAILTO_BODY_CHARS) {
                push_diag(
                    &mut diags,
                    TemplateLintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "mailto_body_too_long",
                        message: format!(
                            "Mailto body template exceeds {MAX_MAILTO_BODY_CHARS} characters"
                        ),
                    },
                );
            } else {
                check_unknown_vars(b, &mut diags);
            }
        }
    }

    // Per-language copy checks (bounded to MAX_TEMPLATE_LANGUAGES)
    for (lang, copy) in tpl.languages.iter().take(MAX_TEMPLATE_LANGUAGES) {
        let safe_lang = truncate_with_ellipsis(lang, 35);
        if copy.title.trim().is_empty() {
            push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "missing_title",
                    message: format!("Title is required for locale '{safe_lang}'"),
                },
            );
        } else if exceeds_max_chars(&copy.title, MAX_TEMPLATE_TITLE_CHARS) {
            push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "title_too_long",
                    message: format!(
                        "Title for locale '{safe_lang}' exceeds {MAX_TEMPLATE_TITLE_CHARS} characters"
                    ),
                },
            );
        } else {
            check_unknown_vars(&copy.title, &mut diags);
        }

        if exceeds_max_chars(
            &copy.unsigned_publisher_label,
            MAX_UNSIGNED_PUBLISHER_LABEL_CHARS,
        ) {
            push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "unsigned_publisher_label_too_long",
                    message: format!(
                        "Unsigned publisher label for locale '{safe_lang}' exceeds {MAX_UNSIGNED_PUBLISHER_LABEL_CHARS} characters"
                    ),
                },
            );
        }

        if exceeds_max_chars(&copy.body_markdown, MAX_MARKDOWN_CHARS) {
            push_diag(
                &mut diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "body_too_long",
                    message: format!(
                        "Body for locale '{safe_lang}' exceeds {MAX_MARKDOWN_CHARS} characters"
                    ),
                },
            );
        } else {
            check_unknown_vars(&copy.body_markdown, &mut diags);
            check_markdown_links(&copy.body_markdown, &mut diags);
        }
    }

    if tpl.options.silent_ui_only {
        push_diag(
            &mut diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Warning,
                code: "silent_ui_notice",
                message: "Silent mode suppresses endpoint UI only; audit and execution events are always logged (ISM-1660).".to_owned(),
            },
        );
    }

    diags
}

fn check_target_scheme(target: &str, kind: ButtonKind, diags: &mut Vec<TemplateLintDiagnostic>) {
    let lower = target.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("file:")
        || lower.starts_with("vbscript:")
    {
        push_diag(
            diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "disallowed_url_scheme",
                message: format!(
                    "Disallowed URL scheme in button target: {}",
                    truncate_with_ellipsis(target, 128)
                ),
            },
        );
        return;
    }
    if kind == ButtonKind::Link
        && !lower.starts_with("https://")
        && !is_trusted_url_placeholder(target)
    {
        push_diag(
            diags,
            TemplateLintDiagnostic {
                severity: LintSeverity::Error,
                code: "disallowed_url_scheme",
                message:
                    "Link button targets must start with https:// or be a trusted URL variable"
                        .to_owned(),
            },
        );
    }
}

fn check_markdown_links(body: &str, diags: &mut Vec<TemplateLintDiagnostic>) {
    let mut rest = body;
    while let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        let Some(close) = after.find(')') else {
            break;
        };
        let url = after[..close].trim();
        let lower = url.to_ascii_lowercase();
        let allowed = lower.starts_with("https://")
            || lower.starts_with("mailto:")
            || is_trusted_url_placeholder(url);
        if !allowed {
            push_diag(
                diags,
                TemplateLintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "disallowed_url_scheme",
                    message: format!(
                        "Disallowed link scheme in Markdown body (only https: and mailto: allowed): {}",
                        truncate_with_ellipsis(url, 128)
                    ),
                },
            );
        }
        rest = &after[close + 1..];
    }
}

fn check_unknown_vars(text: &str, diags: &mut Vec<TemplateLintDiagnostic>) {
    let mut i = 0usize;
    let bytes = text.as_bytes();
    while i < bytes.len() && diags.len() < MAX_LINT_DIAGNOSTICS {
        let rest = &text[i..];
        if rest.starts_with("{{") {
            if let Some(end) = rest.find("}}") {
                i += end + 2;
                continue;
            }
            break;
        }
        if let Some(after) = rest.strip_prefix('{') {
            let Some(end) = after.find('}') else {
                break;
            };
            let key = after[..end].trim();
            if !key.is_empty() && !key.starts_with('#') && !key.starts_with('/') {
                if !is_known_variable(key) {
                    push_diag(
                        diags,
                        TemplateLintDiagnostic {
                            severity: LintSeverity::Warning,
                            code: "unknown_variable",
                            message: format!(
                                "Unknown template variable '{{{}}}' renders as empty",
                                truncate_with_ellipsis(key, 64)
                            ),
                        },
                    );
                } else if is_sensitive_variable(key) {
                    push_diag(
                        diags,
                        TemplateLintDiagnostic {
                            severity: LintSeverity::Warning,
                            code: "sensitive_variable",
                            message: format!(
                                "Sensitive variable '{{{key}}}' renders only when tenant enables allow_sensitive_vars"
                            ),
                        },
                    );
                }
            }
            i += 1 + end + 1;
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
}

fn truncate_with_ellipsis(input: &str, max_chars: usize) -> String {
    let count = input.chars().count();
    if count <= max_chars {
        return input.to_owned();
    }
    let mut out: String = input.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn eval_blocks(input: &str, ctx: &VariableContext, depth: usize) -> String {
    if depth >= MAX_TEMPLATE_DEPTH {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(open_idx) = rest.find("{{#") {
        out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + 3..];
        let Some(tag_end) = after_open.find("}}") else {
            out.push_str(&rest[open_idx..]);
            return out;
        };
        let header = after_open[..tag_end].trim();
        let after_header = &after_open[tag_end + 2..];

        let (block_name, cond_true) = evaluate_block_header(header, ctx);
        let close_tag = format!("{{{{/{block_name}}}}}");
        let Some((inner, remainder)) = split_matching_block(after_header, block_name, &close_tag)
        else {
            // Unclosed block: emit literally rather than panicking.
            out.push_str(&rest[open_idx..open_idx + 3 + tag_end + 2]);
            rest = after_header;
            continue;
        };

        let (then_branch, else_branch) = split_top_level_else(inner);
        let chosen = if cond_true { then_branch } else { else_branch };
        out.push_str(&eval_blocks(chosen, ctx, depth + 1));
        rest = remainder;
    }

    out.push_str(rest);
    out
}

fn evaluate_block_header<'a>(header: &'a str, ctx: &VariableContext) -> (&'a str, bool) {
    if let Some(expr) = header.strip_prefix("if ") {
        return ("if", eval_condition(expr.trim(), ctx));
    }
    if let Some(expr) = header.strip_prefix("unless ") {
        return ("unless", !eval_condition(expr.trim(), ctx));
    }
    match header {
        "block" => ("block", ctx.get("decision").eq_ignore_ascii_case("block")),
        "prompt" => ("prompt", ctx.get("decision").eq_ignore_ascii_case("prompt")),
        "approve" => (
            "approve",
            ctx.get("decision").eq_ignore_ascii_case("allow")
                || ctx.get("request.status").eq_ignore_ascii_case("approved"),
        ),
        "restrict" => (
            "restrict",
            ctx.get("decision").eq_ignore_ascii_case("restrict"),
        ),
        other => (other, false),
    }
}

fn eval_condition(expr: &str, ctx: &VariableContext) -> bool {
    if let Some((lhs, rhs)) = expr.split_once("==") {
        let left = ctx.get(lhs.trim());
        let right = unquote(rhs.trim());
        return left == right;
    }
    if let Some((lhs, rhs)) = expr.split_once("!=") {
        let left = ctx.get(lhs.trim());
        let right = unquote(rhs.trim());
        return left != right;
    }
    ctx.is_truthy(expr)
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(s)
}

fn split_matching_block<'a>(
    input: &'a str,
    block_name: &str,
    close_tag: &str,
) -> Option<(&'a str, &'a str)> {
    let open_prefix = format!("{{{{#{block_name}");
    let mut depth = 1usize;
    let mut i = 0usize;
    while i < input.len() {
        let rest = &input[i..];
        if rest.starts_with(&open_prefix) {
            let next_byte = rest.as_bytes().get(open_prefix.len()).copied();
            if matches!(next_byte, Some(b' ' | b'}')) {
                depth += 1;
                i += open_prefix.len();
                continue;
            }
        }
        if rest.starts_with(close_tag) {
            depth -= 1;
            if depth == 0 {
                return Some((&input[..i], &input[i + close_tag.len()..]));
            }
            i += close_tag.len();
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    None
}

fn split_top_level_else(inner: &str) -> (&str, &str) {
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < inner.len() {
        let rest = &inner[i..];
        if rest.starts_with("{{#") {
            depth += 1;
            i += 3;
            continue;
        }
        if rest.starts_with("{{/") {
            depth = depth.saturating_sub(1);
            i += 3;
            continue;
        }
        if depth == 0 && rest.starts_with("{{else}}") {
            return (&inner[..i], &inner[i + 8..]);
        }
        if let Some(ch) = rest.chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (inner, "")
}

fn substitute_variables(input: &str, ctx: &VariableContext, escape: EscapeContext) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let rest = &input[i..];
        if let Some(after) = rest.strip_prefix('{')
            && !after.starts_with('{')
        {
            let Some(end) = after.find('}') else {
                out.push_str(rest);
                break;
            };
            let key = after[..end].trim();
            if !key.is_empty() && !key.contains(char::is_whitespace) {
                let val = ctx.get(key);
                match escape {
                    EscapeContext::PlainText => out.push_str(&val),
                    EscapeContext::UrlParam => out.push_str(&url_encode(&val)),
                }
                i += 1 + end + 1;
                continue;
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}
