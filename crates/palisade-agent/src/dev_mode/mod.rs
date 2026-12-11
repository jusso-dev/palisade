//! Agent-side session-scoped developer mode policy overlay (#163).
//!
//! - [`overlay`]: `(user_sid, logon_session_id)`-scoped policy overlay manager,
//!   offline self-service activation validation and upload queue, unsampled
//!   allow-event and `devmode.*` lifecycle event emission, and tray badge
//!   snapshot (`"Developer mode – expires HH:MM"` + `"End now"` action).

#![forbid(unsafe_code)]

pub mod overlay;

#[cfg(test)]
mod tests;

pub use overlay::{
    DEFAULT_MAX_UPLOAD_QUEUE, DevModeAgentEvent, DevModeAllowEvent, DevModeOverlayError,
    DevModeOverlayManager, OfflineActivationRecord, OverlayEvaluation, SessionKey,
    TRAY_END_NOW_ACTION, TrayBadgeSnapshot, format_expiry_hh_mm,
};
