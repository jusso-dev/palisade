//! Nonce-bound elevation prompt presentation state machine for `palisade-tray`
//! (#156).
//!
//! Renders modal and toast-info elevation prompts in the user's session with:
//! - Nonce-bound request/response correlation (single-use per prompt instance)
//! - Anti-spoofing header banner (optional per-device enrolment phrase/image,
//!   program name, verified publisher or `"Unverified publisher"`, full path)
//! - Window hardening profile (`secure_desktop` isolation or non-secure-desktop
//!   UIPI higher-integrity + `WS_EX_TOPMOST` + focus-steal guard)
//! - Keyboard hotkeys (`Enter` = primary action, `Esc` = cancel)
//! - Timeout countdown closing automatically as `Timeout` (cancelling elevation)
//! - Screen-reader accessible names on every control and high-contrast support
//!
//! The tray never authorises elevation by itself: it returns the user's inputs
//! and concluding choice bound to the agent's nonce so the privileged agent
//! performs all credential, token, and policy verification.

#![forbid(unsafe_code)]

use std::collections::{HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// Display text shown when an application has no verified digital signature.
pub const UNVERIFIED_PUBLISHER_LABEL: &str = "Unverified publisher";
/// Default prompt dialog timeout in seconds (2 minutes).
pub const DEFAULT_PROMPT_TIMEOUT_SECS: u32 = 120;
/// Minimum presentation dwell time (in seconds) before `Enter` / `submit` is
/// accepted under `focus_steal_guard`, preventing accidental approval from
/// focus-stealing keystrokes arriving as the prompt appears.
pub const MIN_SUBMIT_DWELL_SECS: u64 = 1;
/// Maximum number of recently used prompt nonces retained in the bounded
/// single-use replay cache.
pub const MAX_SEEN_NONCES: usize = 256;

/// Errors raised by [`ElevationPromptDialog`] state transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationPromptError {
    /// Request had an empty nonce or prompt ID.
    InvalidRequest(&'static str),
    /// A prompt is already active in this dialog controller.
    AlreadyActive,
    /// Action attempted while no elevation prompt is active.
    NotActive,
    /// Attempted to select a predefined reason ID that is not in the request.
    UnknownReasonId(String),
    /// Request nonce was already presented by this dialog controller (replay).
    ReplayNonce(String),
    /// Submit attempted before [`MIN_SUBMIT_DWELL_SECS`] elapsed under
    /// `focus_steal_guard` (or with a clock earlier than `issued_at_unix_secs`).
    FocusStealGuardActive,
    /// Input action attempted for a control disabled by the active request.
    OptionDisabled(&'static str),
}

impl fmt::Display for ElevationPromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(field) => {
                write!(
                    f,
                    "elevation prompt request missing required field '{field}'"
                )
            }
            Self::AlreadyActive => f.write_str("an elevation prompt is already active"),
            Self::NotActive => f.write_str("no elevation prompt is currently active"),
            Self::UnknownReasonId(id) => write!(f, "unknown predefined reason id '{id}'"),
            Self::ReplayNonce(nonce) => {
                write!(f, "elevation prompt nonce '{nonce}' has already been used")
            }
            Self::FocusStealGuardActive => {
                f.write_str("elevation prompt focus-steal guard active; wait before confirming")
            }
            Self::OptionDisabled(opt) => {
                write!(f, "elevation prompt option '{opt}' is disabled by request")
            }
        }
    }
}

impl std::error::Error for ElevationPromptError {}

/// Window hardening flags derived from whether the prompt runs on the Windows
/// secure desktop or on the standard interactive desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowSecurityProfile {
    /// Render on a dedicated secure desktop (`CreateDesktopW` + `SwitchDesktop`).
    pub secure_desktop: bool,
    /// Apply `WS_EX_TOPMOST` so requester windows cannot obscure the prompt.
    pub topmost: bool,
    /// Run at higher integrity than the requester process (UIPI input-injection
    /// mitigation for non-secure-desktop mode).
    pub uipi_higher_integrity: bool,
    /// Guard focus transitions so background processes cannot hijack Enter/Space.
    pub focus_steal_guard: bool,
}

/// Anti-spoofing identity banner displayed at the top of every elevation prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiSpoofingBanner {
    /// Optional per-device secret phrase chosen at enrolment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_secret_phrase: Option<String>,
    /// Optional per-device secret image identifier chosen at enrolment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_secret_image_id: Option<String>,
    /// Application display or file name.
    pub program_name: String,
    /// Verified publisher name (`None` renders [`UNVERIFIED_PUBLISHER_LABEL`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Full executable path on disk.
    pub full_path: String,
    /// Whether this prompt is configured for secure-desktop isolation.
    #[serde(default)]
    pub secure_desktop: bool,
}

impl AntiSpoofingBanner {
    /// Returns the verified publisher name, or [`UNVERIFIED_PUBLISHER_LABEL`]
    /// when unsigned or blank.
    #[must_use]
    pub fn publisher_display(&self) -> &str {
        self.publisher
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(UNVERIFIED_PUBLISHER_LABEL)
    }

    /// Returns `true` if a verified non-empty publisher is present.
    #[must_use]
    pub fn is_publisher_verified(&self) -> bool {
        self.publisher
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    /// Computes the OS window hardening flags for this prompt.
    #[must_use]
    pub const fn window_security_profile(&self) -> WindowSecurityProfile {
        WindowSecurityProfile {
            secure_desktop: self.secure_desktop,
            topmost: true,
            uipi_higher_integrity: !self.secure_desktop,
            focus_steal_guard: true,
        }
    }
}

/// Accessibility preferences applied to the rendered prompt window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessibilityConfig {
    /// Render with OS high-contrast colour palette and focus rings.
    #[serde(default)]
    pub high_contrast: bool,
    /// Announce remaining countdown milestones to assistive technologies.
    #[serde(default = "default_true")]
    pub announce_timeout_warnings: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for AccessibilityConfig {
    fn default() -> Self {
        Self {
            high_contrast: false,
            announce_timeout_warnings: true,
        }
    }
}

/// Semantic UI role for screen-reader control descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessibleRole {
    /// Top-level modal or toast dialog container.
    Dialog,
    /// Anti-spoofing device phrase and publisher banner.
    Banner,
    /// Primary confirmation / submit button (`Enter`).
    PrimaryButton,
    /// Cancel button (`Esc`).
    CancelButton,
    /// Predefined reason selector dropdown.
    ComboBox,
    /// Free-text justification or ticket input field.
    TextInput,
    /// Remember-reason checkbox.
    CheckBox,
    /// Offline TOTP code entry field.
    OtpInput,
}

/// Screen-reader accessible metadata for a single interactive or landmark
/// control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessibleControl {
    /// Stable UI automation control ID.
    pub control_id: &'static str,
    /// Semantic role.
    pub role: AccessibleRole,
    /// Screen-reader name spoken by assistive technology.
    pub screen_reader_name: String,
    /// Optional keyboard shortcut hint (`"Enter"` or `"Esc"`).
    pub hotkey_hint: Option<&'static str>,
}

/// Keyboard hotkeys handled by the elevation prompt dialog (#156).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PromptHotkey {
    /// Primary / approve action.
    Enter,
    /// Cancel elevation (`cancelled_by_user`).
    Escape,
}

/// Predefined reason option displayed in a justification dropdown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayReasonOption {
    /// Stable reason identifier returned to the agent.
    pub id: String,
    /// Localised label shown to the user.
    pub label: String,
}

/// Nonce-bound elevation prompt request delivered to `palisade-tray` for
/// presentation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationPromptRequest {
    /// Single-use nonce from the agent's signed IPC envelope.
    pub nonce: String,
    /// Prompt definition identifier.
    pub prompt_id: String,
    /// Localised dialog title.
    pub title: String,
    /// Localised, parameter-rendered dialog body.
    pub body: String,
    /// Primary button label (for example `"Approve"`).
    pub ok_label: String,
    /// Cancel button label (for example `"Cancel"`).
    pub cancel_label: String,
    /// `true` for informational toast presentation; `false` for modal dialog.
    #[serde(default)]
    pub is_toast_info: bool,
    /// Timeout in seconds (default 120; expiry cancels elevation).
    #[serde(default = "default_timeout_secs")]
    pub timeout_seconds: u32,
    /// Request issue timestamp (Unix seconds UTC).
    pub issued_at_unix_secs: i64,
    /// Anti-spoofing banner displaying device phrase/image, program, publisher,
    /// and full path.
    pub banner: AntiSpoofingBanner,
    /// Human-readable summary of required verification steps.
    #[serde(default)]
    pub required_step_labels: Vec<String>,
    /// Show justification input controls.
    #[serde(default)]
    pub show_justification: bool,
    /// Optional predefined reasons dropdown entries.
    #[serde(default)]
    pub predefined_reasons: Vec<TrayReasonOption>,
    /// Offer an "Other" free-text fallback alongside predefined reasons.
    #[serde(default)]
    pub allow_other_reason: bool,
    /// Offer a "Remember reason for this application" toggle.
    #[serde(default)]
    pub remember_reason_available: bool,
    /// Show a ticket / change reference input field.
    #[serde(default)]
    pub show_ticket_ref: bool,
    /// Show an offline TOTP passcode input field.
    #[serde(default)]
    pub show_totp_input: bool,
    /// Accessibility and high-contrast settings.
    #[serde(default)]
    pub accessibility: AccessibilityConfig,
}

const fn default_timeout_secs() -> u32 {
    DEFAULT_PROMPT_TIMEOUT_SECS
}

/// Concluding user choice returned by the tray presentation state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayPromptChoice {
    /// User pressed the primary button or `Enter`.
    Ok,
    /// User pressed Cancel or `Esc`.
    Cancel,
    /// Prompt timed out before completion.
    Timeout,
}

mod opt_zeroizing_string {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        value: &Option<Zeroizing<String>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(s) => serializer.serialize_some(s.as_str()),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
    }
}

/// Nonce-bound prompt presentation result returned to the agent IPC client.
///
/// Any entered TOTP code is held in [`Zeroizing`] memory and redacted from
/// `Debug` formatting so tray logs never leak one-time passcodes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayPromptResult {
    /// Single-use nonce copied verbatim from [`ElevationPromptRequest::nonce`].
    pub nonce: String,
    /// Prompt definition ID copied verbatim from
    /// [`ElevationPromptRequest::prompt_id`].
    pub prompt_id: String,
    /// User's concluding choice (`ok`, `cancel`, or `timeout`).
    pub choice: TrayPromptChoice,
    /// Selected predefined reason ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_reason_id: Option<String>,
    /// Whether the user chose "Other" in `reasons_list_plus_other`.
    #[serde(default)]
    pub is_other_reason: bool,
    /// Entered free-text justification, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification_text: Option<String>,
    /// Entered ticket/change reference, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Whether the user checked "Remember reason for this application".
    #[serde(default)]
    pub remember_reason: bool,
    /// Entered offline TOTP code (for agent-side verification only; zeroized on drop).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_zeroizing_string"
    )]
    pub totp_code: Option<Zeroizing<String>>,
    /// Elapsed presentation time in seconds.
    pub elapsed_secs: u64,
}

impl fmt::Debug for TrayPromptResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrayPromptResult")
            .field("nonce", &self.nonce)
            .field("prompt_id", &self.prompt_id)
            .field("choice", &self.choice)
            .field("selected_reason_id", &self.selected_reason_id)
            .field("is_other_reason", &self.is_other_reason)
            .field("ticket_ref", &self.ticket_ref)
            .field("remember_reason", &self.remember_reason)
            .field("has_totp_code", &self.totp_code.is_some())
            .field("elapsed_secs", &self.elapsed_secs)
            .finish()
    }
}

/// Active form input state while a prompt is on screen.
#[derive(Clone, Default)]
struct ActiveForm {
    selected_reason_id: Option<String>,
    is_other_reason: bool,
    justification_text: String,
    ticket_ref: String,
    remember_reason: bool,
    totp_code: Zeroizing<String>,
}

/// Lifecycle state of [`ElevationPromptDialog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationPromptState {
    /// No elevation prompt is active.
    Idle,
    /// A prompt with the given nonce is currently displayed to the user.
    Active {
        /// Active request nonce.
        nonce: String,
        /// Active prompt definition ID.
        prompt_id: String,
    },
    /// The prompt concluded and its nonce-bound result awaits IPC dispatch.
    Completed(TrayPromptResult),
}

/// Nonce-bound elevation prompt presentation state machine for `palisade-tray`.
#[derive(Default)]
pub struct ElevationPromptDialog {
    active_request: Option<ElevationPromptRequest>,
    active_form: ActiveForm,
    completed: Option<TrayPromptResult>,
    seen_nonces: HashSet<String>,
    seen_nonce_order: VecDeque<String>,
}

impl ElevationPromptDialog {
    /// Creates an idle elevation prompt dialog controller.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> ElevationPromptState {
        if let Some(res) = &self.completed {
            return ElevationPromptState::Completed(res.clone());
        }
        if let Some(req) = &self.active_request {
            return ElevationPromptState::Active {
                nonce: req.nonce.clone(),
                prompt_id: req.prompt_id.clone(),
            };
        }
        ElevationPromptState::Idle
    }

    /// Returns the active [`ElevationPromptRequest`], if one is displayed.
    #[must_use]
    pub fn active_request(&self) -> Option<&ElevationPromptRequest> {
        self.active_request.as_ref()
    }

    /// Opens a new nonce-bound elevation prompt for presentation.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::AlreadyActive`] if a prompt is already
    /// open or awaiting result pickup, [`ElevationPromptError::ReplayNonce`] if
    /// `request.nonce` was already presented, or
    /// [`ElevationPromptError::InvalidRequest`] if required fields are blank.
    pub fn open(&mut self, request: ElevationPromptRequest) -> Result<(), ElevationPromptError> {
        if self.active_request.is_some() || self.completed.is_some() {
            return Err(ElevationPromptError::AlreadyActive);
        }
        if request.nonce.trim().is_empty() {
            return Err(ElevationPromptError::InvalidRequest("nonce"));
        }
        if request.prompt_id.trim().is_empty() {
            return Err(ElevationPromptError::InvalidRequest("prompt_id"));
        }
        if request.title.trim().is_empty() {
            return Err(ElevationPromptError::InvalidRequest("title"));
        }
        if request.timeout_seconds == 0 {
            return Err(ElevationPromptError::InvalidRequest("timeout_seconds"));
        }
        if self.seen_nonces.contains(&request.nonce) {
            return Err(ElevationPromptError::ReplayNonce(request.nonce));
        }
        if self.seen_nonce_order.len() >= MAX_SEEN_NONCES
            && let Some(evicted) = self.seen_nonce_order.pop_front()
        {
            self.seen_nonces.remove(&evicted);
        }
        self.seen_nonces.insert(request.nonce.clone());
        self.seen_nonce_order.push_back(request.nonce.clone());
        self.active_request = Some(request);
        self.active_form = ActiveForm::default();
        Ok(())
    }

    /// Returns remaining seconds before automatic timeout cancel, or `None` if
    /// no prompt is active.
    #[must_use]
    pub fn remaining_seconds(&self, now_unix_secs: i64) -> Option<i64> {
        let req = self.active_request.as_ref()?;
        let deadline = req
            .issued_at_unix_secs
            .saturating_add(i64::from(req.timeout_seconds));
        Some(deadline.saturating_sub(now_unix_secs).max(0))
    }

    /// Updates free-text justification input.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle.
    pub fn set_justification(
        &mut self,
        text: impl Into<String>,
    ) -> Result<(), ElevationPromptError> {
        if self.active_request.is_none() {
            return Err(ElevationPromptError::NotActive);
        }
        self.active_form.justification_text = text.into();
        Ok(())
    }

    /// Selects a predefined reason ID from the active request's dropdown list.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] or
    /// [`ElevationPromptError::UnknownReasonId`].
    pub fn select_reason(&mut self, reason_id: &str) -> Result<(), ElevationPromptError> {
        let req = self
            .active_request
            .as_ref()
            .ok_or(ElevationPromptError::NotActive)?;
        if !req.predefined_reasons.iter().any(|r| r.id == reason_id) {
            return Err(ElevationPromptError::UnknownReasonId(reason_id.to_owned()));
        }
        self.active_form.selected_reason_id = Some(reason_id.to_owned());
        self.active_form.is_other_reason = false;
        Ok(())
    }

    /// Selects the "Other" free-text reason option.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle or
    /// [`ElevationPromptError::OptionDisabled`] when `allow_other_reason` is `false`.
    pub fn select_other_reason(&mut self) -> Result<(), ElevationPromptError> {
        let req = self
            .active_request
            .as_ref()
            .ok_or(ElevationPromptError::NotActive)?;
        if !req.allow_other_reason {
            return Err(ElevationPromptError::OptionDisabled("allow_other_reason"));
        }
        self.active_form.selected_reason_id = None;
        self.active_form.is_other_reason = true;
        Ok(())
    }

    /// Updates the ticket / change reference input.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle or
    /// [`ElevationPromptError::OptionDisabled`] when `show_ticket_ref` is `false`.
    pub fn set_ticket_ref(
        &mut self,
        ticket: impl Into<String>,
    ) -> Result<(), ElevationPromptError> {
        let req = self
            .active_request
            .as_ref()
            .ok_or(ElevationPromptError::NotActive)?;
        if !req.show_ticket_ref {
            return Err(ElevationPromptError::OptionDisabled("show_ticket_ref"));
        }
        self.active_form.ticket_ref = ticket.into();
        Ok(())
    }

    /// Toggles "Remember reason for this application".
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle or
    /// [`ElevationPromptError::OptionDisabled`] when `remember_reason_available`
    /// is `false`.
    pub fn set_remember_reason(&mut self, remember: bool) -> Result<(), ElevationPromptError> {
        let req = self
            .active_request
            .as_ref()
            .ok_or(ElevationPromptError::NotActive)?;
        if !req.remember_reason_available {
            return Err(ElevationPromptError::OptionDisabled(
                "remember_reason_available",
            ));
        }
        self.active_form.remember_reason = remember;
        Ok(())
    }

    /// Updates the offline TOTP passcode input.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle or
    /// [`ElevationPromptError::OptionDisabled`] when `show_totp_input` is `false`.
    pub fn set_totp_code(&mut self, code: impl Into<String>) -> Result<(), ElevationPromptError> {
        let req = self
            .active_request
            .as_ref()
            .ok_or(ElevationPromptError::NotActive)?;
        if !req.show_totp_input {
            return Err(ElevationPromptError::OptionDisabled("show_totp_input"));
        }
        self.active_form.totp_code = Zeroizing::new(code.into());
        Ok(())
    }

    /// Dispatches a keyboard hotkey (`Enter` -> submit, `Esc` -> cancel).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle or
    /// [`ElevationPromptError::FocusStealGuardActive`] if `Enter` arrives before
    /// [`MIN_SUBMIT_DWELL_SECS`] has elapsed.
    pub fn handle_hotkey(
        &mut self,
        hotkey: PromptHotkey,
        now_unix_secs: i64,
    ) -> Result<TrayPromptChoice, ElevationPromptError> {
        match hotkey {
            PromptHotkey::Enter => self.submit(now_unix_secs),
            PromptHotkey::Escape => self.cancel(now_unix_secs),
        }
    }

    /// Submits the active prompt. If the timeout has already elapsed at
    /// `now_unix_secs`, concludes as [`TrayPromptChoice::Timeout`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle or
    /// [`ElevationPromptError::FocusStealGuardActive`] if `now_unix_secs` is
    /// before `issued_at_unix_secs + MIN_SUBMIT_DWELL_SECS` (leaving the prompt
    /// active so accidental focus-steal keystrokes cannot approve it).
    pub fn submit(&mut self, now_unix_secs: i64) -> Result<TrayPromptChoice, ElevationPromptError> {
        let Some(req) = self.active_request.as_ref() else {
            return Err(ElevationPromptError::NotActive);
        };
        let deadline = req
            .issued_at_unix_secs
            .saturating_add(i64::from(req.timeout_seconds));
        let timed_out = now_unix_secs >= deadline;
        if !timed_out && req.banner.window_security_profile().focus_steal_guard {
            let min_dwell = i64::try_from(MIN_SUBMIT_DWELL_SECS).unwrap_or(1);
            let elapsed = now_unix_secs.checked_sub(req.issued_at_unix_secs);
            if elapsed.is_none_or(|e| e < min_dwell) {
                return Err(ElevationPromptError::FocusStealGuardActive);
            }
        }
        let req = self
            .active_request
            .take()
            .ok_or(ElevationPromptError::NotActive)?;
        let choice = if timed_out {
            TrayPromptChoice::Timeout
        } else {
            TrayPromptChoice::Ok
        };
        self.finish(req, choice, now_unix_secs);
        Ok(choice)
    }

    /// Cancels the active prompt (`TrayPromptChoice::Cancel`).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationPromptError::NotActive`] when idle.
    pub fn cancel(&mut self, now_unix_secs: i64) -> Result<TrayPromptChoice, ElevationPromptError> {
        let req = self
            .active_request
            .take()
            .ok_or(ElevationPromptError::NotActive)?;
        self.finish(req, TrayPromptChoice::Cancel, now_unix_secs);
        Ok(TrayPromptChoice::Cancel)
    }

    /// Advances the prompt timer. If the active prompt has reached its timeout
    /// deadline, transitions automatically to `Completed(Timeout)` and returns
    /// `true`.
    pub fn tick(&mut self, now_unix_secs: i64) -> bool {
        let expired = self.active_request.as_ref().is_some_and(|req| {
            let deadline = req
                .issued_at_unix_secs
                .saturating_add(i64::from(req.timeout_seconds));
            now_unix_secs >= deadline
        });
        if expired && let Some(req) = self.active_request.take() {
            self.finish(req, TrayPromptChoice::Timeout, now_unix_secs);
            return true;
        }
        false
    }

    /// Consumes the completed [`TrayPromptResult`] and returns the dialog to
    /// [`ElevationPromptState::Idle`].
    pub fn take_result(&mut self) -> Option<TrayPromptResult> {
        self.completed.take()
    }

    /// Builds screen-reader accessible metadata for every control rendered by
    /// the active prompt (#156).
    #[must_use]
    pub fn accessible_controls(&self) -> Vec<AccessibleControl> {
        let Some(req) = &self.active_request else {
            return Vec::new();
        };

        let mut controls = vec![
            AccessibleControl {
                control_id: "elevation.dialog",
                role: AccessibleRole::Dialog,
                screen_reader_name: format!("Palisade elevation prompt: {}", req.title),
                hotkey_hint: None,
            },
            AccessibleControl {
                control_id: "elevation.banner",
                role: AccessibleRole::Banner,
                screen_reader_name: format!(
                    "Application {}, publisher {}, path {}",
                    req.banner.program_name,
                    req.banner.publisher_display(),
                    req.banner.full_path
                ),
                hotkey_hint: None,
            },
        ];

        if !req.predefined_reasons.is_empty() {
            controls.push(AccessibleControl {
                control_id: "elevation.reason_select",
                role: AccessibleRole::ComboBox,
                screen_reader_name: "Select business reason for elevation".to_owned(),
                hotkey_hint: None,
            });
        }
        if req.show_justification || req.allow_other_reason {
            controls.push(AccessibleControl {
                control_id: "elevation.justification",
                role: AccessibleRole::TextInput,
                screen_reader_name: "Business justification text".to_owned(),
                hotkey_hint: None,
            });
        }
        if req.show_ticket_ref {
            controls.push(AccessibleControl {
                control_id: "elevation.ticket_ref",
                role: AccessibleRole::TextInput,
                screen_reader_name: "Ticket or change reference".to_owned(),
                hotkey_hint: None,
            });
        }
        if req.remember_reason_available {
            controls.push(AccessibleControl {
                control_id: "elevation.remember_reason",
                role: AccessibleRole::CheckBox,
                screen_reader_name: "Remember reason for this application".to_owned(),
                hotkey_hint: None,
            });
        }
        if req.show_totp_input {
            controls.push(AccessibleControl {
                control_id: "elevation.totp_code",
                role: AccessibleRole::OtpInput,
                screen_reader_name: "One-time verification code".to_owned(),
                hotkey_hint: None,
            });
        }

        controls.push(AccessibleControl {
            control_id: "elevation.ok",
            role: AccessibleRole::PrimaryButton,
            screen_reader_name: req.ok_label.clone(),
            hotkey_hint: Some("Enter"),
        });
        controls.push(AccessibleControl {
            control_id: "elevation.cancel",
            role: AccessibleRole::CancelButton,
            screen_reader_name: req.cancel_label.clone(),
            hotkey_hint: Some("Esc"),
        });

        controls
    }

    fn finish(
        &mut self,
        req: ElevationPromptRequest,
        choice: TrayPromptChoice,
        now_unix_secs: i64,
    ) {
        let elapsed_secs =
            u64::try_from(now_unix_secs.saturating_sub(req.issued_at_unix_secs).max(0))
                .unwrap_or(0);
        let form = std::mem::take(&mut self.active_form);
        let is_ok = choice == TrayPromptChoice::Ok;
        self.completed = Some(TrayPromptResult {
            nonce: req.nonce,
            prompt_id: req.prompt_id,
            choice,
            selected_reason_id: is_ok.then_some(form.selected_reason_id).flatten(),
            is_other_reason: is_ok && form.is_other_reason,
            justification_text: (is_ok && !form.justification_text.trim().is_empty())
                .then_some(form.justification_text),
            ticket_ref: (is_ok && !form.ticket_ref.trim().is_empty()).then_some(form.ticket_ref),
            remember_reason: is_ok && form.remember_reason,
            totp_code: (is_ok && !form.totp_code.trim().is_empty()).then_some(form.totp_code),
            elapsed_secs,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(secure_desktop: bool, publisher: Option<&str>) -> ElevationPromptRequest {
        ElevationPromptRequest {
            nonce: "nonce-abc-123".to_owned(),
            prompt_id: "prompt-install".to_owned(),
            title: "Administrator Rights Required".to_owned(),
            body: "Provide a business justification and verification code.".to_owned(),
            ok_label: "Approve".to_owned(),
            cancel_label: "Cancel".to_owned(),
            is_toast_info: false,
            timeout_seconds: DEFAULT_PROMPT_TIMEOUT_SECS,
            issued_at_unix_secs: 1_750_000_000,
            banner: AntiSpoofingBanner {
                device_secret_phrase: Some("Blue Gumtree 42".to_owned()),
                device_secret_image_id: Some("img-koala".to_owned()),
                program_name: "setup.exe".to_owned(),
                publisher: publisher.map(str::to_owned),
                full_path: r"C:\Users\alice\Downloads\setup.exe".to_owned(),
                secure_desktop,
            },
            required_step_labels: vec!["Justification".to_owned(), "Offline TOTP".to_owned()],
            show_justification: true,
            predefined_reasons: vec![TrayReasonOption {
                id: "patch".to_owned(),
                label: "Apply approved security patch".to_owned(),
            }],
            allow_other_reason: true,
            remember_reason_available: true,
            show_ticket_ref: true,
            show_totp_input: true,
            accessibility: AccessibilityConfig {
                high_contrast: true,
                announce_timeout_warnings: true,
            },
        }
    }

    #[test]
    fn anti_spoofing_banner_publisher_and_window_security_profiles() {
        let verified = sample_request(false, Some("Example Corp"));
        assert!(verified.banner.is_publisher_verified());
        assert_eq!(verified.banner.publisher_display(), "Example Corp");
        let non_sd = verified.banner.window_security_profile();
        assert!(!non_sd.secure_desktop);
        assert!(non_sd.topmost);
        assert!(non_sd.uipi_higher_integrity);
        assert!(non_sd.focus_steal_guard);

        let unverified = sample_request(true, None);
        assert!(!unverified.banner.is_publisher_verified());
        assert_eq!(
            unverified.banner.publisher_display(),
            UNVERIFIED_PUBLISHER_LABEL
        );
        let sd = unverified.banner.window_security_profile();
        assert!(sd.secure_desktop);
        assert!(sd.topmost);
        assert!(!sd.uipi_higher_integrity);
        assert!(sd.focus_steal_guard);
    }

    #[test]
    fn nonce_bound_enter_submit_accessibility_and_totp_redaction() {
        let mut dialog = ElevationPromptDialog::new();
        assert_eq!(dialog.state(), ElevationPromptState::Idle);
        assert!(dialog.accessible_controls().is_empty());

        let req = sample_request(false, Some("Example Corp"));
        dialog.open(req.clone()).unwrap();
        assert_eq!(
            dialog.state(),
            ElevationPromptState::Active {
                nonce: "nonce-abc-123".to_owned(),
                prompt_id: "prompt-install".to_owned(),
            }
        );
        assert_eq!(dialog.remaining_seconds(1_750_000_020), Some(100));

        // Every control has a non-empty screen-reader name and Enter/Esc hotkey hints.
        let controls = dialog.accessible_controls();
        assert!(controls.iter().all(|c| !c.screen_reader_name.is_empty()));
        assert!(
            controls
                .iter()
                .any(|c| c.role == AccessibleRole::PrimaryButton && c.hotkey_hint == Some("Enter"))
        );
        assert!(
            controls
                .iter()
                .any(|c| c.role == AccessibleRole::CancelButton && c.hotkey_hint == Some("Esc"))
        );
        assert!(
            controls.iter().any(|c| c.role == AccessibleRole::Banner
                && c.screen_reader_name.contains("Example Corp"))
        );

        // Reject opening a second prompt while active.
        assert_eq!(dialog.open(req), Err(ElevationPromptError::AlreadyActive));

        // Fill form inputs and submit with Enter hotkey.
        assert!(dialog.select_reason("nonexistent").is_err());
        dialog.select_reason("patch").unwrap();
        dialog.set_ticket_ref("CHG-10042").unwrap();
        dialog.set_remember_reason(true).unwrap();
        dialog.set_totp_code("654321").unwrap();

        let choice = dialog
            .handle_hotkey(PromptHotkey::Enter, 1_750_000_015)
            .unwrap();
        assert_eq!(choice, TrayPromptChoice::Ok);

        let res = dialog.take_result().unwrap();
        assert_eq!(res.nonce, "nonce-abc-123");
        assert_eq!(res.prompt_id, "prompt-install");
        assert_eq!(res.choice, TrayPromptChoice::Ok);
        assert_eq!(res.selected_reason_id.as_deref(), Some("patch"));
        assert_eq!(res.ticket_ref.as_deref(), Some("CHG-10042"));
        assert!(res.remember_reason);
        assert_eq!(res.totp_code.as_deref().map(String::as_str), Some("654321"));
        assert_eq!(res.elapsed_secs, 15);
        // Debug redacts the TOTP code!
        assert!(!format!("{res:?}").contains("654321"));
        assert_eq!(dialog.state(), ElevationPromptState::Idle);
    }

    #[test]
    fn escape_cancels_and_timeout_auto_cancels() {
        let mut dialog = ElevationPromptDialog::new();
        dialog.open(sample_request(true, None)).unwrap();
        dialog.select_other_reason().unwrap();
        dialog.set_justification("Draft text").unwrap();

        let choice = dialog
            .handle_hotkey(PromptHotkey::Escape, 1_750_000_005)
            .unwrap();
        assert_eq!(choice, TrayPromptChoice::Cancel);
        let cancelled = dialog.take_result().unwrap();
        assert_eq!(cancelled.choice, TrayPromptChoice::Cancel);
        // Cancelled prompts discard draft inputs.
        assert!(cancelled.justification_text.is_none());

        // Timeout test: tick before deadline does nothing; at deadline auto-cancels as Timeout.
        let mut timeout_req = sample_request(false, None);
        timeout_req.nonce = "nonce-timeout-456".to_owned();
        dialog.open(timeout_req).unwrap();
        assert!(!dialog.tick(1_750_000_119));
        assert!(dialog.tick(1_750_000_120));
        let timed_out = dialog.take_result().unwrap();
        assert_eq!(timed_out.choice, TrayPromptChoice::Timeout);
        assert_eq!(timed_out.elapsed_secs, 120);

        // Invalid request rejected.
        let mut bad = sample_request(false, None);
        bad.nonce = " ".to_owned();
        assert_eq!(
            dialog.open(bad),
            Err(ElevationPromptError::InvalidRequest("nonce"))
        );
    }

    #[test]
    fn enforces_focus_steal_dwell_nonce_replay_cache_and_request_flags() {
        let mut dialog = ElevationPromptDialog::new();
        let mut req = sample_request(false, Some("Example Corp"));
        req.allow_other_reason = false;
        req.remember_reason_available = false;
        req.show_ticket_ref = false;
        req.show_totp_input = false;
        dialog.open(req.clone()).unwrap();

        // Disabled request options are rejected.
        assert_eq!(
            dialog.select_other_reason(),
            Err(ElevationPromptError::OptionDisabled("allow_other_reason"))
        );
        assert_eq!(
            dialog.set_remember_reason(true),
            Err(ElevationPromptError::OptionDisabled(
                "remember_reason_available"
            ))
        );
        assert_eq!(
            dialog.set_ticket_ref("CHG-1"),
            Err(ElevationPromptError::OptionDisabled("show_ticket_ref"))
        );
        assert_eq!(
            dialog.set_totp_code("123456"),
            Err(ElevationPromptError::OptionDisabled("show_totp_input"))
        );

        // Focus-steal guard blocks Enter at elapsed == 0 and now < issued_at
        // while keeping the prompt active.
        assert_eq!(
            dialog.handle_hotkey(PromptHotkey::Enter, req.issued_at_unix_secs),
            Err(ElevationPromptError::FocusStealGuardActive)
        );
        assert_eq!(
            dialog.handle_hotkey(PromptHotkey::Enter, req.issued_at_unix_secs - 5),
            Err(ElevationPromptError::FocusStealGuardActive)
        );
        assert!(dialog.active_request().is_some());

        // Escape still cancels immediately even during dwell window.
        assert_eq!(
            dialog.handle_hotkey(PromptHotkey::Escape, req.issued_at_unix_secs),
            Ok(TrayPromptChoice::Cancel)
        );
        let _ = dialog.take_result().unwrap();

        // Replaying the same nonce after take_result() is rejected.
        assert_eq!(
            dialog.open(req.clone()),
            Err(ElevationPromptError::ReplayNonce(req.nonce.clone()))
        );

        // Bounded replay cache evicts oldest entries after MAX_SEEN_NONCES.
        for i in 0..MAX_SEEN_NONCES {
            let mut next = sample_request(false, None);
            next.nonce = format!("nonce-fill-{i}");
            dialog.open(next).unwrap();
            dialog
                .handle_hotkey(PromptHotkey::Escape, 1_750_000_001)
                .unwrap();
            let _ = dialog.take_result().unwrap();
        }
        assert!(dialog.seen_nonces.len() <= MAX_SEEN_NONCES);
    }
}
