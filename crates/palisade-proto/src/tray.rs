//! Versioned length-prefixed framed IPC codec for the per-session tray named
//! pipe (`\\.\pipe\palisade-tray-<sessionId>`, #146).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::approvals::challenge_response::{ChallengeAction, EndpointShortId};
use crate::approvals::model::{
    ReasonMode, RequestStatus, RequestStatusUpdate, RequestType, SubmitRequest, WithdrawRequest,
};

/// Named-pipe prefix for per-session tray IPC (#146).
pub const TRAY_PIPE_PREFIX: &str = r"\\.\pipe\palisade-tray-";
/// Per-session single-instance Windows mutex name (#146).
pub const TRAY_MUTEX_NAME: &str = r"Local\PalisadeTray";
/// Current tray IPC wire protocol version.
pub const TRAY_PROTOCOL_VERSION: u32 = 1;
/// Hard ceiling on a single framed tray IPC message payload (256 KiB).
pub const MAX_TRAY_FRAME_BYTES: usize = 256 * 1024;
/// Maximum number of admin-configured custom links in the tray menu (#146).
pub const MAX_CUSTOM_MENU_LINKS: usize = 5;

/// Computes the per-session named pipe path `\\.\pipe\palisade-tray-<sessionId>`.
#[must_use]
pub fn tray_pipe_name(session_id: u32) -> String {
    format!("{TRAY_PIPE_PREFIX}{session_id}")
}

/// Errors raised while encoding or decoding a framed tray IPC message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayFrameError {
    /// Declared frame length is zero or exceeds [`MAX_TRAY_FRAME_BYTES`].
    InvalidLength(usize),
    /// Frame header or body is truncated or contains trailing bytes.
    Truncated,
    /// Protocol major version is unsupported (`0` or newer than supported).
    UnsupportedVersion(u32),
    /// Payload JSON could not be encoded or decoded.
    MalformedPayload,
}

crate::impl_display_error!(TrayFrameError, |s, f| match s {
    Self::InvalidLength(len) => write!(
        f,
        "tray IPC frame length {len} outside 1..={MAX_TRAY_FRAME_BYTES}"
    ),
    Self::Truncated => f.write_str("tray IPC frame truncated or has trailing bytes"),
    Self::UnsupportedVersion(v) => write!(f, "unsupported tray IPC protocol version {v}"),
    Self::MalformedPayload => f.write_str("malformed tray IPC payload"),
});

/// Notification presentation style configurable per message type (#146).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStyle {
    /// Windows app toast notification.
    #[default]
    Toast,
    /// Modal dialog rendered by the tray.
    Modal,
    /// Suppress visual output (events are still logged).
    None,
}

/// Challenge/response data attached to a block notification when C/R is enabled (#121, #146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengePromptData {
    /// Challenge nonce ID.
    pub request_id: u64,
    /// 8-digit challenge code (`NNNN-NNNN`).
    pub challenge_code: String,
    /// 6-character endpoint short ID.
    pub endpoint_short_id: EndpointShortId,
    /// Optional sealed long-request blob (`PLR1.<b64>`) for QR or copy-paste.
    pub sealed_long_request: Option<String>,
    /// Requested action (`Run` or `Elevate`).
    pub action: ChallengeAction,
    /// Configurable helpdesk contact text.
    pub helpdesk_contact: Option<String>,
}

/// Block notification pushed from the service to the user's tray (#146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockNotificationPayload {
    /// Originating block event ID.
    pub block_event_id: String,
    /// File basename.
    pub file_name: String,
    /// Full file path.
    pub file_path: String,
    /// Lowercase hex SHA-256.
    pub file_sha256: String,
    /// Blocking rule ID.
    pub rule_id: String,
    /// Blocking rule name (shown only when `show_rule_names` is enabled).
    pub rule_name: Option<String>,
    /// Suggested request type for this block.
    pub request_type: RequestType,
    /// Presentation style (`Toast | Modal | None`).
    pub style: NotificationStyle,
    /// Whether "Request access" is enabled.
    pub allow_request_access: bool,
    /// Whether "Approve for myself" is offered (#143).
    pub allow_self_approve: bool,
    /// Whether "Don't show again" is allowed for this block.
    pub allow_dont_show_again: bool,
    /// Optional challenge/response prompt context (#121).
    pub challenge: Option<ChallengePromptData>,
    /// Coalesced repeat count (1 for initial notification).
    pub repeat_count: u32,
    /// Event timestamp (Unix seconds UTC).
    pub occurred_at_unix_secs: i64,
}

/// Remember-decision option in prompt mode (#143).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RememberScope {
    /// This execution instance only.
    ThisInstance,
    /// Until the current logon session ends.
    ThisSession,
    /// Remember permanently on this device (capped at 14 days on network/removable shares).
    Permanently,
}

/// User choice in a prompt-mode dialog (#143).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptChoice {
    /// Allow execution.
    Allow,
    /// Block execution.
    Block,
    /// Allow and open an installer window.
    TreatAsInstaller,
}

/// Prompt-mode modal dialog request pushed from service to tray (#143, #146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptDialogPayload {
    /// Unique prompt ID correlated by the service.
    pub prompt_id: String,
    /// File basename.
    pub file_name: String,
    /// Full file path.
    pub file_path: String,
    /// Lowercase hex SHA-256.
    pub file_sha256: String,
    /// Whether this prompt is for a DLL load (triggers restart warning).
    pub is_dll: bool,
    /// Whether "Treat as installer" is offered.
    pub allow_treat_as_installer: bool,
    /// Justification requirement on the prompt dialog.
    pub justification_mode: ReasonMode,
    /// Allowed "Remember my decision" options.
    pub remember_options: Vec<RememberScope>,
    /// Seconds until automatic timeout (default 60).
    pub timeout_seconds: u16,
    /// Whether to bypass Focus Assist / quiet hours.
    pub ignore_quiet_hours: bool,
    /// Prompt creation timestamp (Unix seconds UTC).
    pub created_at_unix_secs: i64,
}

/// Category of active time-boxed window/grant displayed as a countdown (#146).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveWindowKind {
    /// Active installation window.
    Install,
    /// Armed install window waiting for re-run (#123).
    ArmedInstall,
    /// Active learning window.
    Learning,
    /// Active audit window.
    Audit,
    /// Active elevation grant.
    Elevation,
    /// Active JIT admin session.
    JitAdmin,
    /// Active self-approval permit (#143).
    SelfApproval,
    /// Active break-glass override session.
    Override,
}

/// Countdown state for an active window or grant (#146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveWindowState {
    /// Unique window/grant identifier.
    pub window_id: String,
    /// Window category.
    pub kind: ActiveWindowKind,
    /// Display label.
    pub label: String,
    /// Expiry timestamp (Unix seconds UTC).
    pub expires_at_unix_secs: i64,
    /// Warning thresholds in seconds before expiry (default `[300, 60]`).
    pub warn_at_secs: Vec<u32>,
    /// Whether the user may click "End now".
    pub can_end_now: bool,
}

/// Branding and localisation settings pushed to the tray (#146, #148).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandingConfig {
    /// Organisation display name.
    pub org_name: String,
    /// Product window/tooltip title.
    pub product_title: String,
    /// BCP-47 locale tag (e.g. `"en-AU"`, `"ar"`).
    pub locale: String,
    /// Whether UI layout is right-to-left.
    pub rtl: bool,
    /// Custom privacy notice text shown in "About this device" (#228).
    pub privacy_notice: Option<String>,
    /// Optional privacy policy HTTPS URL.
    pub privacy_url: Option<String>,
    /// Help-desk contact line or URL.
    pub helpdesk_contact: Option<String>,
}

impl Default for BrandingConfig {
    fn default() -> Self {
        Self {
            org_name: "Palisade".to_owned(),
            product_title: "Palisade Application Control".to_owned(),
            locale: "en-US".to_owned(),
            rtl: false,
            privacy_notice: None,
            privacy_url: None,
            helpdesk_contact: None,
        }
    }
}

/// Built-in tray menu item identifiers (#146).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinMenuItemId {
    /// Protection status header.
    Status,
    /// "My requests" status tracker.
    MyRequests,
    /// "Recent activity" local event viewer.
    RecentActivity,
    /// Self-service app catalogue (#145).
    AppCatalogue,
    /// Request JIT admin session (#12).
    RequestAdminSession,
    /// Enter offline override or C/R code (#9, #121).
    EnterOverrideCode,
    /// Open help-desk link / mailto.
    GetHelp,
    /// Device support information & diagnostics bundle.
    SupportInfo,
    /// Optional IdP identity verification item.
    VerifyIdentity,
    /// About & privacy transparency dialog.
    About,
}

/// Configuration for one built-in tray menu item (#146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuItemSpec {
    /// Built-in item identifier.
    pub id: BuiltinMenuItemId,
    /// Whether this item is shown.
    pub visible: bool,
    /// Optional admin label override.
    pub custom_label: Option<String>,
}

/// Admin-defined custom link item in the tray menu (up to 5, #146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomMenuLink {
    /// Display label.
    pub label: String,
    /// `https:` or `mailto:` URL.
    pub url: String,
}

/// Policy-driven tray menu and visibility settings (#146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuConfig {
    /// Whether the notification area icon itself is visible (`tray.visible`).
    pub visible: bool,
    /// Ordered list of built-in menu items.
    pub items: Vec<MenuItemSpec>,
    /// Up to 5 custom link items (`https:` or `mailto:`).
    pub custom_links: Vec<CustomMenuLink>,
    /// Whether audit events appear in "Recent activity".
    pub show_audit_events: bool,
    /// Whether rule names appear in notifications and "Recent activity".
    pub show_rule_names: bool,
    /// Whether "Don't show again" suppression is permitted.
    pub allow_dont_show_again: bool,
    /// Whether user consent is required before generating a diagnostics bundle.
    pub log_collection_consent: bool,
    /// Console base HTTPS URL used to build the device QR code (`https://<console>/m/device/<id>`).
    pub console_base_url: Option<String>,
    /// Help-desk URL or `mailto:` opened by "Get help".
    pub helpdesk_url: Option<String>,
}

impl Default for TrayMenuConfig {
    fn default() -> Self {
        Self {
            visible: true,
            items: vec![
                MenuItemSpec {
                    id: BuiltinMenuItemId::Status,
                    visible: true,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::MyRequests,
                    visible: true,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::RecentActivity,
                    visible: true,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::AppCatalogue,
                    visible: true,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::RequestAdminSession,
                    visible: false,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::EnterOverrideCode,
                    visible: true,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::GetHelp,
                    visible: true,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::SupportInfo,
                    visible: true,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::VerifyIdentity,
                    visible: false,
                    custom_label: None,
                },
                MenuItemSpec {
                    id: BuiltinMenuItemId::About,
                    visible: true,
                    custom_label: None,
                },
            ],
            custom_links: Vec::new(),
            show_audit_events: false,
            show_rule_names: true,
            allow_dont_show_again: true,
            log_collection_consent: true,
            console_base_url: None,
            helpdesk_url: None,
        }
    }
}

/// Summary row for a user's request displayed in "My requests" (#146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayRequestSummary {
    /// Request ID.
    pub request_id: String,
    /// Human-friendly request number (`REQ-000123`).
    pub number: String,
    /// Target file basename or resource label.
    pub file_name: String,
    /// Request type.
    pub request_type: RequestType,
    /// Current lifecycle status.
    pub status: RequestStatus,
    /// Submission timestamp (Unix seconds UTC).
    pub submitted_at_unix_secs: i64,
    /// Last update timestamp (Unix seconds UTC).
    pub updated_at_unix_secs: i64,
    /// Optional grant expiry timestamp (Unix seconds UTC).
    pub grant_expires_at_unix_secs: Option<i64>,
    /// Optional approver note shared with the requester.
    pub approver_note: Option<String>,
    /// One-time Run Now token if currently available.
    pub run_now_token: Option<String>,
}

/// Device protection status shown in the tray menu and Support Info dialog (#146).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayStatusSnapshot {
    /// Status summary (e.g. `"Protected"`, `"Audit mode"`, `"Offline"`).
    pub protection_state: String,
    /// Enforcement mode string.
    pub mode: String,
    /// Active policy name.
    pub policy_name: String,
    /// Active policy version.
    pub policy_version: u64,
    /// Last successful check-in timestamp (Unix seconds UTC).
    pub last_checkin_unix_secs: Option<i64>,
    /// Endpoint hostname.
    pub hostname: String,
    /// Endpoint device ID.
    pub device_id: String,
    /// Agent version string.
    pub agent_version: String,
    /// Tenant display name.
    pub tenant: String,
    /// Primary endpoint IP address.
    pub ip_address: Option<String>,
    /// Recent blocked/audit events for this user.
    pub recent_blocks: Vec<BlockNotificationPayload>,
    /// User's recent/open requests.
    pub requests: Vec<TrayRequestSummary>,
    /// Currently active time-boxed windows/grants.
    pub active_windows: Vec<ActiveWindowState>,
}

/// Service-to-tray IPC message (#146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToTray {
    /// Version negotiation handshake response.
    HelloAck {
        /// Negotiated protocol version.
        server_version: u32,
        /// Verified Windows session ID.
        session_id: u32,
        /// Agent version string.
        agent_version: String,
    },
    /// Block notification (toast or modal).
    BlockNotification(BlockNotificationPayload),
    /// Prompt-mode modal decision dialog (#143).
    PromptDialog(PromptDialogPayload),
    /// Request status transition notification (including optional Run Now token).
    RequestStatusUpdate(RequestStatusUpdate),
    /// Active window/grant countdown update or removal (`expires_at_unix_secs == 0` removes).
    ActiveWindowUpdate(ActiveWindowState),
    /// Branding and localisation update.
    BrandingUpdate(BrandingConfig),
    /// Customisable tray menu configuration update.
    MenuConfigUpdate(TrayMenuConfig),
    /// Full state snapshot reply.
    StatusSnapshot(TrayStatusSnapshot),
    /// Forward-compatibility fallback for unknown future message types (ignored per #146).
    #[serde(other)]
    Unknown,
}

/// Tray-to-service IPC message (#146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TrayToAgent {
    /// Initial handshake with client protocol version and session ID.
    Hello {
        /// Highest protocol version supported by the tray client.
        client_version: u32,
        /// Session ID the tray runs in (cross-checked by service via `ProcessIdToSessionId`).
        session_id: u32,
    },
    /// Submit an approval request with user justification (#140).
    SubmitJustification(Box<SubmitRequest>),
    /// Request local self-approval after verification (#143).
    SelfApprove {
        /// Originating block event ID.
        block_event_id: String,
        /// Lowercase hex SHA-256 of the blocked file.
        file_sha256: String,
        /// User justification text.
        justification: String,
        /// Requested duration in seconds.
        duration_secs: u64,
        /// Local challenge/reauth verification proof token.
        verification_proof: String,
        /// Whether to open an installer window.
        treat_as_installer: bool,
    },
    /// Submit an answer to a prompt-mode dialog (#143).
    PromptDecision {
        /// Correlated prompt ID.
        prompt_id: String,
        /// User choice.
        decision: PromptChoice,
        /// Remember scope.
        remember: RememberScope,
        /// Optional justification.
        justification: Option<String>,
    },
    /// Submit an 8-digit challenge/response code (#121).
    SubmitChallengeResponse {
        /// Challenge nonce ID.
        request_id: u64,
        /// 8-digit response code entered by user.
        response_code: String,
    },
    /// Trigger "Run Now" for an approved execute/install request (#141, #146).
    TriggerRunNow {
        /// Approval request ID.
        request_id: String,
        /// One-time Run Now token.
        run_now_token: String,
    },
    /// Withdraw an open request (#140).
    WithdrawRequest(WithdrawRequest),
    /// End an active time-boxed window or elevation session early (#146).
    EndActiveWindow {
        /// Window identifier.
        window_id: String,
    },
    /// Ask the service for a fresh [`TrayStatusSnapshot`].
    RequestStatusSnapshot,
    /// Toggle local "Don't show again" suppression for a file hash.
    SetDontShowAgain {
        /// Lowercase hex SHA-256.
        file_sha256: String,
        /// Whether notifications for this hash are suppressed.
        suppressed: bool,
    },
    /// Forward-compatibility fallback for unknown future message types.
    #[serde(other)]
    Unknown,
}

/// Encodes a tray IPC message into a versioned length-prefixed frame:
/// `[payload_len: u32 BE][protocol_version: u32 BE][utf8_json_payload]`.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, TrayFrameError> {
    encode_frame_with_version(msg, TRAY_PROTOCOL_VERSION)
}

/// Encodes a tray IPC message with an explicit protocol version.
pub fn encode_frame_with_version<T: Serialize>(
    msg: &T,
    version: u32,
) -> Result<Vec<u8>, TrayFrameError> {
    if version == 0 || version > TRAY_PROTOCOL_VERSION {
        return Err(TrayFrameError::UnsupportedVersion(version));
    }
    let payload = serde_json::to_vec(msg).map_err(|_| TrayFrameError::MalformedPayload)?;
    let total_body_len = 4usize.saturating_add(payload.len());
    if payload.is_empty() || total_body_len > MAX_TRAY_FRAME_BYTES {
        return Err(TrayFrameError::InvalidLength(total_body_len));
    }
    let len_u32 =
        u32::try_from(total_body_len).map_err(|_| TrayFrameError::InvalidLength(total_body_len))?;
    let mut frame = Vec::with_capacity(4 + total_body_len);
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&version.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes one complete length-prefixed tray IPC frame, returning `(version, message)`.
pub fn decode_frame<T: for<'de> Deserialize<'de>>(
    frame: &[u8],
) -> Result<(u32, T), TrayFrameError> {
    let mut reader = crate::ByteReader(frame);
    let declared_len = usize::try_from(reader.u32_be(TrayFrameError::Truncated)?)
        .map_err(|_| TrayFrameError::InvalidLength(usize::MAX))?;
    if !(5..=MAX_TRAY_FRAME_BYTES).contains(&declared_len) {
        return Err(TrayFrameError::InvalidLength(declared_len));
    }
    let body = reader.take(declared_len, TrayFrameError::Truncated)?;
    reader.finish(TrayFrameError::Truncated)?;

    let mut body_reader = crate::ByteReader(body);
    let version = body_reader.u32_be(TrayFrameError::Truncated)?;
    if version == 0 || version > TRAY_PROTOCOL_VERSION {
        return Err(TrayFrameError::UnsupportedVersion(version));
    }
    let msg =
        serde_json::from_slice(body_reader.0).map_err(|_| TrayFrameError::MalformedPayload)?;
    Ok((version, msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::model::{GrantInfo, GrantKind, RunNowToken};

    #[test]
    fn tray_pipe_name_matches_spec() {
        assert_eq!(tray_pipe_name(2), r"\\.\pipe\palisade-tray-2");
    }

    #[test]
    fn agent_to_tray_and_tray_to_agent_round_trip() {
        let agent_msg = AgentToTray::RequestStatusUpdate(RequestStatusUpdate {
            request_id: "req-1".to_owned(),
            number: "REQ-000001".to_owned(),
            status: RequestStatus::Approved,
            message: Some("Approved by admin".to_owned()),
            grant: Some(GrantInfo {
                kind: GrantKind::PolicyRule,
                expires_at_unix_secs: Some(1_700_100_000),
                run_now_token: Some(RunNowToken {
                    token: "tok-abc".to_owned(),
                    file_path: r"C:\Tools\app.exe".to_owned(),
                    expected_sha256: "aa".repeat(32),
                    user_sid: "S-1-5-21-1-1001".to_owned(),
                    expires_at_unix_secs: 1_700_000_900,
                }),
            }),
            updated_at_unix_secs: 1_700_000_000,
        });
        let wire = encode_frame(&agent_msg).unwrap();
        let (ver, decoded): (u32, AgentToTray) = decode_frame(&wire).unwrap();
        assert_eq!(ver, TRAY_PROTOCOL_VERSION);
        assert_eq!(decoded, agent_msg);

        let tray_msg = TrayToAgent::TriggerRunNow {
            request_id: "req-1".to_owned(),
            run_now_token: "tok-abc".to_owned(),
        };
        let wire2 = encode_frame(&tray_msg).unwrap();
        let (ver2, decoded2): (u32, TrayToAgent) = decode_frame(&wire2).unwrap();
        assert_eq!(ver2, TRAY_PROTOCOL_VERSION);
        assert_eq!(decoded2, tray_msg);
    }

    #[test]
    fn unknown_future_message_decodes_to_unknown_variant() {
        let json = br#"{"type":"future_quantum_alert","payload":123}"#;
        let body_len = u32::try_from(4 + json.len()).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&body_len.to_be_bytes());
        frame.extend_from_slice(&TRAY_PROTOCOL_VERSION.to_be_bytes());
        frame.extend_from_slice(json);

        let (_, decoded): (u32, AgentToTray) = decode_frame(&frame).unwrap();
        assert_eq!(decoded, AgentToTray::Unknown);
    }

    #[test]
    fn oversized_truncated_and_bad_version_frames_are_rejected() {
        let huge = AgentToTray::BrandingUpdate(BrandingConfig {
            org_name: "x".repeat(MAX_TRAY_FRAME_BYTES),
            ..Default::default()
        });
        assert!(matches!(
            encode_frame(&huge),
            Err(TrayFrameError::InvalidLength(_))
        ));

        let valid = encode_frame(&TrayToAgent::RequestStatusSnapshot).unwrap();
        let truncated = valid.get(..valid.len() - 1).unwrap();
        assert_eq!(
            decode_frame::<TrayToAgent>(truncated),
            Err(TrayFrameError::Truncated)
        );

        // Bump version to 99.
        let mut bad_ver = valid.clone();
        bad_ver
            .get_mut(4..8)
            .unwrap()
            .copy_from_slice(&99u32.to_be_bytes());
        assert_eq!(
            decode_frame::<TrayToAgent>(&bad_ver),
            Err(TrayFrameError::UnsupportedVersion(99))
        );
    }
}
