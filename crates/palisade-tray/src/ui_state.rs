//! Cross-platform tray UI state model: recent blocked activity (7d / max 500),
//! request status tracker, active timed-window countdowns & warnings,
//! customisable tray menu, dialog state machine, and post-request URL guard
//! (#146).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use palisade_proto::approvals::model::{
    RequestStatus, RequestStatusUpdate, validate_post_request_url_template,
};
use palisade_proto::tray::{
    ActiveWindowState, BlockNotificationPayload, BrandingConfig, BuiltinMenuItemId,
    MAX_CUSTOM_MENU_LINKS, PromptDialogPayload, TrayMenuConfig, TrayRequestSummary,
    TrayStatusSnapshot,
};

/// Retention window for "Recent activity" entries (7 days, #146).
pub const RECENT_ACTIVITY_RETENTION_SECS: i64 = 7 * 86_400;
/// Maximum number of "Recent activity" rows kept in memory (#146).
pub const MAX_RECENT_ACTIVITY_ITEMS: usize = 500;

/// Rendered tray menu entry ready for Win32 menu construction or UI rendering (#146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderedMenuEntry {
    /// Built-in tray action item.
    Builtin {
        /// Item ID.
        id: BuiltinMenuItemId,
        /// Effective display label (including custom overrides or live status text).
        label: String,
    },
    /// Validated custom link item (`https:` or `mailto:`).
    CustomLink {
        /// Display label.
        label: String,
        /// Validated URL.
        url: String,
    },
}

/// Toast notification queued for OS presentation (#146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayToast {
    /// Block notification toast (with coalesced counter when `repeat_count > 1`).
    Block {
        /// File basename.
        file_name: String,
        /// Optional rule name (omitted when `show_rule_names = false`).
        rule_name: Option<String>,
        /// Cumulative count ("Blocked N times").
        repeat_count: u32,
        /// File SHA-256 hex.
        file_sha256: String,
    },
    /// Summarised overflow toast when the 5/10s global rate limit was triggered.
    BlockSummary {
        /// Number of additional blocked items summarised.
        suppressed_count: u32,
    },
    /// Approval request lifecycle status update toast.
    RequestStatusChanged {
        /// Request number (`REQ-000123`).
        number: String,
        /// New status.
        status: RequestStatus,
        /// Optional user-facing message.
        message: Option<String>,
        /// Whether "Run Now" is available on this toast.
        can_run_now: bool,
    },
    /// Warning before a time-boxed elevation/install/override window expires (e.g. T-5m, T-1m).
    WindowWarning {
        /// Window identifier.
        window_id: String,
        /// Display label.
        label: String,
        /// Remaining seconds at warning time.
        remaining_secs: i64,
    },
    /// Notification that a time-boxed window has expired.
    WindowExpired {
        /// Window identifier.
        window_id: String,
        /// Display label.
        label: String,
    },
}

/// Modal dialog currently active in the tray UI (#146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveDialog {
    /// Block detail / "Request access" / "Self-approve" / C/R dialog.
    Block(BlockNotificationPayload),
    /// Synchronous prompt-mode Allow / Block / Treat-as-installer dialog (#143).
    Prompt(PromptDialogPayload),
    /// Self-approval re-verification & justification dialog (#143).
    SelfApprove {
        /// Originating block event ID.
        block_event_id: String,
        /// File basename.
        file_name: String,
        /// File SHA-256 hex.
        file_sha256: String,
    },
    /// Challenge/response entry dialog (#121).
    ChallengeResponse {
        /// Challenge nonce ID.
        request_id: u64,
        /// 8-digit challenge code (`NNNN-NNNN`).
        challenge_code: String,
        /// 6-character endpoint short ID.
        endpoint_short_id: String,
        /// Optional sealed long-request blob (`PLR1.<b64>`) for QR display.
        sealed_long_request: Option<String>,
    },
    /// Support information & device QR dialog (#146).
    SupportInfo,
}

/// Maximum permitted browser or custom-menu URL length.
const MAX_BROWSER_URL_LEN: usize = 2048;

/// Validates a browser or custom-menu URL opened by the tray (#140, #146).
///
/// Permits `https:` (and `mailto:` when `allow_mailto` is true). Strictly
/// blocks dangerous schemes (`javascript:`, `file:`, `data:`, `vbscript:`),
/// control characters, whitespace, quotes, backslashes, shell metacharacters,
/// userinfo (`@` in HTTPS authority), and malformed hosts or addresses.
pub fn validate_browser_url(url: &str, allow_mailto: bool) -> Result<(), &'static str> {
    if url.is_empty() || url.len() > MAX_BROWSER_URL_LEN {
        return Err("URL must be non-empty and within length limits");
    }
    if url.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '\\' | '<' | '>' | '`' | '|' | '^' | '{' | '}'
            )
    }) {
        return Err("URL contains disallowed characters");
    }
    let Some((scheme, rest)) = url.split_once(':') else {
        return Err("URL missing scheme");
    };
    let lower = scheme.to_ascii_lowercase();
    if lower == "mailto" {
        if !allow_mailto {
            return Err("mailto URLs are not allowed");
        }
        return validate_mailto_rest(rest);
    }
    validate_post_request_url_template(url, false).map_err(|_| "disallowed URL scheme")?;
    let Some(after_slashes) = rest.strip_prefix("//") else {
        return Err("https URL missing authority");
    };
    let authority = after_slashes
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    validate_https_authority(authority)
}

fn validate_https_authority(authority: &str) -> Result<(), &'static str> {
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid or empty HTTPS authority");
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return Err("unclosed IPv6 literal in HTTPS authority");
        };
        if ipv6.contains('%') || ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid IPv6 host in HTTPS authority");
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                return Err("unexpected characters after IPv6 host");
            };
            validate_port(port_str)?;
        }
        return Ok(());
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port_opt {
        validate_port(p)?;
    }
    validate_dns_or_ipv4_host(host)
}

fn validate_port(port_str: &str) -> Result<(), &'static str> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port in URL");
    }
    match port_str.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(()),
        _ => Err("port out of range in URL"),
    }
}

fn validate_dns_or_ipv4_host(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return Err("invalid hostname in URL");
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid hostname label in URL");
        }
    }
    Ok(())
}

fn validate_mailto_rest(rest: &str) -> Result<(), &'static str> {
    if rest.is_empty() {
        return Err("invalid or disallowed mailto URL");
    }
    let (addr, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };
    let Some((local, domain)) = addr.split_once('@') else {
        return Err("invalid mailto address");
    };
    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || !domain.contains('.')
        || domain.contains('@')
    {
        return Err("invalid mailto address");
    }
    if !local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err("mailto local part contains disallowed characters");
    }
    validate_dns_or_ipv4_host(domain).map_err(|_| "invalid mailto domain")?;
    if let Some(q) = query
        && (q.is_empty()
            || !q.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'_' | b'~' | b'-' | b'+' | b'=' | b'&' | b'%')
            }))
    {
        return Err("mailto query contains disallowed characters");
    }
    Ok(())
}

/// Formats a remaining countdown duration in seconds for tooltips & dialogs.
#[must_use]
pub fn format_countdown(remaining_secs: i64) -> String {
    let clamped = remaining_secs.max(0);
    let hours = clamped / 3_600;
    let mins = (clamped % 3_600) / 60;
    let secs = clamped % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m remaining")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s remaining")
    } else {
        format!("{secs}s remaining")
    }
}

/// Default English label for a [`BuiltinMenuItemId`].
#[must_use]
pub const fn default_menu_label(id: BuiltinMenuItemId) -> &'static str {
    match id {
        BuiltinMenuItemId::Status => "Status",
        BuiltinMenuItemId::MyRequests => "My requests",
        BuiltinMenuItemId::RecentActivity => "Recent activity",
        BuiltinMenuItemId::AppCatalogue => "App catalogue",
        BuiltinMenuItemId::RequestAdminSession => "Request admin session",
        BuiltinMenuItemId::EnterOverrideCode => "Enter override code",
        BuiltinMenuItemId::GetHelp => "Get help",
        BuiltinMenuItemId::SupportInfo => "Support information",
        BuiltinMenuItemId::VerifyIdentity => "Verify my identity",
        BuiltinMenuItemId::About => "About",
    }
}

/// Complete cross-platform state held by the tray UI (#146).
#[derive(Clone, Debug)]
pub struct TrayUiState {
    /// Active branding and localisation settings.
    pub branding: BrandingConfig,
    /// Active policy-driven menu configuration.
    pub menu_config: TrayMenuConfig,
    /// Device & policy summary for Status and Support Information views.
    pub snapshot: TrayStatusSnapshot,
    /// Last 7 days (max 500) of this user's recent blocked/prompt activity.
    pub recent_activity: VecDeque<BlockNotificationPayload>,
    /// User's requests keyed by `request_id` ("My requests").
    pub requests: BTreeMap<String, TrayRequestSummary>,
    /// Active time-boxed windows/grants keyed by `window_id`.
    pub active_windows: BTreeMap<String, ActiveWindowState>,
    /// Tracks which warning thresholds `(window_id, warn_secs)` already fired.
    fired_warnings: BTreeSet<(String, u32)>,
    /// Currently open modal dialog, if any.
    pub active_dialog: Option<ActiveDialog>,
    /// Outgoing toast queue for the OS shell layer to present.
    pub pending_toasts: VecDeque<TrayToast>,
}

impl Default for TrayUiState {
    fn default() -> Self {
        Self {
            branding: BrandingConfig::default(),
            menu_config: TrayMenuConfig::default(),
            snapshot: TrayStatusSnapshot {
                protection_state: "Protected".to_owned(),
                ..Default::default()
            },
            recent_activity: VecDeque::new(),
            requests: BTreeMap::new(),
            active_windows: BTreeMap::new(),
            fired_warnings: BTreeSet::new(),
            active_dialog: None,
            pending_toasts: VecDeque::new(),
        }
    }
}

impl TrayUiState {
    /// Applies a full [`TrayStatusSnapshot`] received from the agent.
    pub fn apply_snapshot(&mut self, snapshot: TrayStatusSnapshot, now_unix_secs: i64) {
        self.recent_activity.clear();
        for block in &snapshot.recent_blocks {
            self.push_recent_activity(block.clone(), now_unix_secs);
        }
        self.requests.clear();
        for req in &snapshot.requests {
            self.requests.insert(req.request_id.clone(), req.clone());
        }
        self.active_windows.clear();
        for win in &snapshot.active_windows {
            if win.expires_at_unix_secs > now_unix_secs {
                self.active_windows
                    .insert(win.window_id.clone(), win.clone());
            }
        }
        self.snapshot = snapshot;
    }

    /// Appends a block event to "Recent activity", enforcing the 7-day
    /// retention window, 500-item cap, and `show_rule_names` policy.
    pub fn push_recent_activity(
        &mut self,
        mut block: BlockNotificationPayload,
        now_unix_secs: i64,
    ) {
        if !self.menu_config.show_rule_names {
            block.rule_name = None;
        }
        let cutoff = now_unix_secs.saturating_sub(RECENT_ACTIVITY_RETENTION_SECS);
        while self
            .recent_activity
            .front()
            .is_some_and(|item| item.occurred_at_unix_secs < cutoff)
        {
            self.recent_activity.pop_front();
        }
        while self.recent_activity.len() >= MAX_RECENT_ACTIVITY_ITEMS {
            self.recent_activity.pop_front();
        }
        self.recent_activity.push_back(block);
    }

    /// Applies an incremental [`RequestStatusUpdate`] and queues a status toast.
    pub fn apply_request_update(&mut self, update: &RequestStatusUpdate) {
        let grant_expires = update.grant.as_ref().and_then(|g| g.expires_at_unix_secs);
        let run_now_token = update
            .grant
            .as_ref()
            .and_then(|g| g.run_now_token.as_ref())
            .map(|t| t.token.clone());
        let can_run_now = run_now_token.is_some();

        if let Some(existing) = self.requests.get_mut(&update.request_id) {
            existing.status = update.status;
            existing.updated_at_unix_secs = update.updated_at_unix_secs;
            if grant_expires.is_some() {
                existing.grant_expires_at_unix_secs = grant_expires;
            }
            if update.message.is_some() {
                existing.approver_note.clone_from(&update.message);
            }
            existing.run_now_token = run_now_token;
        } else {
            self.requests.insert(
                update.request_id.clone(),
                TrayRequestSummary {
                    request_id: update.request_id.clone(),
                    number: update.number.clone(),
                    file_name: String::new(),
                    request_type: palisade_proto::approvals::model::RequestType::Execute,
                    status: update.status,
                    submitted_at_unix_secs: update.updated_at_unix_secs,
                    updated_at_unix_secs: update.updated_at_unix_secs,
                    grant_expires_at_unix_secs: grant_expires,
                    approver_note: update.message.clone(),
                    run_now_token,
                },
            );
        }

        if matches!(
            update.status,
            RequestStatus::Approved
                | RequestStatus::AutoApproved
                | RequestStatus::AddedToApplication
                | RequestStatus::Rejected
                | RequestStatus::Escalated
                | RequestStatus::Expired
                | RequestStatus::GrantExpired
                | RequestStatus::Revoked
        ) {
            self.pending_toasts
                .push_back(TrayToast::RequestStatusChanged {
                    number: update.number.clone(),
                    status: update.status,
                    message: update.message.clone(),
                    can_run_now,
                });
        }
    }

    /// Upserts or removes an active time-boxed window/grant.
    pub fn apply_window_update(&mut self, window: ActiveWindowState) {
        if window.expires_at_unix_secs <= 0 {
            self.active_windows.remove(&window.window_id);
            self.fired_warnings
                .retain(|(wid, _)| wid != &window.window_id);
        } else {
            self.active_windows.insert(window.window_id.clone(), window);
        }
    }

    /// Advances active window countdowns to `now_unix_secs`, queueing warning
    /// toasts at configured thresholds (default T-5 min, T-1 min) and expiry
    /// toasts when windows finish (#146).
    pub fn tick_windows(&mut self, now_unix_secs: i64) {
        let mut expired = Vec::new();
        for (id, win) in &self.active_windows {
            let remaining = win.expires_at_unix_secs.saturating_sub(now_unix_secs);
            if remaining <= 0 {
                expired.push((id.clone(), win.label.clone()));
                continue;
            }
            for &warn_secs in &win.warn_at_secs {
                if remaining <= i64::from(warn_secs)
                    && self.fired_warnings.insert((id.clone(), warn_secs))
                {
                    self.pending_toasts.push_back(TrayToast::WindowWarning {
                        window_id: id.clone(),
                        label: win.label.clone(),
                        remaining_secs: remaining,
                    });
                }
            }
        }
        for (id, label) in expired {
            self.active_windows.remove(&id);
            self.fired_warnings.retain(|(wid, _)| wid != &id);
            self.pending_toasts.push_back(TrayToast::WindowExpired {
                window_id: id,
                label,
            });
        }
    }

    /// Builds the current tray icon tooltip including protection status and any
    /// active time-boxed grant countdown (#146).
    #[must_use]
    pub fn tooltip_text(&self, now_unix_secs: i64) -> String {
        let state = if self.snapshot.protection_state.is_empty() {
            "Protected"
        } else {
            &self.snapshot.protection_state
        };
        if let Some(soonest) = self
            .active_windows
            .values()
            .min_by_key(|w| w.expires_at_unix_secs)
        {
            let rem = soonest.expires_at_unix_secs.saturating_sub(now_unix_secs);
            format!(
                "{} — {} ({}: {})",
                self.branding.product_title,
                state,
                soonest.label,
                format_countdown(rem)
            )
        } else {
            format!("{} — {state}", self.branding.product_title)
        }
    }

    /// Renders the customisable tray menu applying policy visibility, order,
    /// custom labels, and up to 5 validated `https:`/`mailto:` custom links (#146).
    #[must_use]
    pub fn render_menu(&self) -> Vec<RenderedMenuEntry> {
        let mut out = Vec::new();
        for spec in &self.menu_config.items {
            if !spec.visible {
                continue;
            }
            let base_label = spec
                .custom_label
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_menu_label(spec.id));
            let label = if spec.id == BuiltinMenuItemId::Status {
                let state = if self.snapshot.protection_state.is_empty() {
                    "Protected"
                } else {
                    &self.snapshot.protection_state
                };
                format!("{base_label}: {state}")
            } else {
                base_label.to_owned()
            };
            out.push(RenderedMenuEntry::Builtin { id: spec.id, label });
        }

        let mut added_links = 0usize;
        for link in &self.menu_config.custom_links {
            if added_links >= MAX_CUSTOM_MENU_LINKS {
                break;
            }
            if validate_browser_url(&link.url, true).is_ok() {
                out.push(RenderedMenuEntry::CustomLink {
                    label: link.label.clone(),
                    url: link.url.clone(),
                });
                added_links += 1;
            }
        }
        out
    }

    /// Formats the "Support information" text copied to clipboard (#146).
    #[must_use]
    pub fn support_info_summary(&self) -> String {
        format!(
            "Hostname: {}\nDevice ID: {}\nAgent version: {}\nPolicy: {} (v{})\nMode: {}\nTenant: {}\nIP: {}",
            self.snapshot.hostname,
            self.snapshot.device_id,
            self.snapshot.agent_version,
            self.snapshot.policy_name,
            self.snapshot.policy_version,
            self.snapshot.mode,
            self.snapshot.tenant,
            self.snapshot.ip_address.as_deref().unwrap_or("unknown"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::tray::{ActiveWindowKind, CustomMenuLink};

    #[test]
    fn menu_customisation_caps_custom_links_and_filters_unsafe_urls() {
        let mut state = TrayUiState::default();
        state.menu_config.custom_links = vec![
            CustomMenuLink {
                label: "Safe Portal".to_owned(),
                url: "https://portal.example/help".to_owned(),
            },
            CustomMenuLink {
                label: "Email IT".to_owned(),
                url: "mailto:it@example.com".to_owned(),
            },
            CustomMenuLink {
                label: "XSS Attempt".to_owned(),
                url: "javascript:alert(1)".to_owned(),
            },
            CustomMenuLink {
                label: "Local File".to_owned(),
                url: "file:///C:/Windows/cmd.exe".to_owned(),
            },
        ];

        let rendered = state.render_menu();
        let links: Vec<_> = rendered
            .iter()
            .filter_map(|e| match e {
                RenderedMenuEntry::CustomLink { label, url } => {
                    Some((label.as_str(), url.as_str()))
                }
                RenderedMenuEntry::Builtin { .. } => None,
            })
            .collect();
        assert_eq!(
            links,
            vec![
                ("Safe Portal", "https://portal.example/help"),
                ("Email IT", "mailto:it@example.com"),
            ]
        );
    }

    #[test]
    fn window_countdown_emits_t_minus_5m_t_minus_1m_and_expiry_toasts() {
        let mut state = TrayUiState::default();
        state.apply_window_update(ActiveWindowState {
            window_id: "w-1".to_owned(),
            kind: ActiveWindowKind::ArmedInstall,
            label: "Install session".to_owned(),
            expires_at_unix_secs: 2_000,
            warn_at_secs: vec![300, 60],
            can_end_now: true,
        });

        // At T-10 min: no warnings yet; tooltip shows countdown.
        state.tick_windows(1_400);
        assert!(state.pending_toasts.is_empty());
        assert!(state.tooltip_text(1_400).contains("10m 00s remaining"));

        // At T-4 min (<= 300s): fires T-5 min warning once.
        state.tick_windows(1_760);
        assert!(matches!(
            state.pending_toasts.pop_front(),
            Some(TrayToast::WindowWarning {
                remaining_secs: 240,
                ..
            })
        ));
        state.tick_windows(1_770);
        assert!(state.pending_toasts.is_empty());

        // At T-30s (<= 60s): fires T-1 min warning once.
        state.tick_windows(1_970);
        assert!(matches!(
            state.pending_toasts.pop_front(),
            Some(TrayToast::WindowWarning {
                remaining_secs: 30,
                ..
            })
        ));

        // At expiry: removes window and emits expiry toast.
        state.tick_windows(2_000);
        assert!(state.active_windows.is_empty());
        assert!(matches!(
            state.pending_toasts.pop_front(),
            Some(TrayToast::WindowExpired { .. })
        ));
    }

    #[test]
    fn validate_browser_url_blocks_argument_injection_and_malformed_hosts() {
        for ok in [
            "https://portal.example/help?ticket=1&view=detail",
            "https://portal.example:8443/path",
            "https://[2001:db8::1]:443/ok",
            "mailto:it-support+help@corp.example",
            "mailto:it@corp.example?subject=Access%20Request",
        ] {
            assert!(validate_browser_url(ok, true).is_ok(), "should accept {ok}");
        }
        for bad in [
            "",
            "https://",
            "https:///empty-host",
            "https://trusted.example@evil.example/phish",
            "https://portal.example/foo --arg",
            "https://portal.example/\"calc.exe\"",
            "https://portal.example\\evil",
            "https://portal.example/`whoami`",
            "https://portal.example|cmd",
            "https://portal.example:0/badport",
            "https://[fe80::1%25eth0]/zone",
            "mailto:@",
            "mailto:it@localhost",
            "mailto:it@corp.example;calc.exe",
            "mailto:it@corp.example?subject=hi\"calc\"",
            "mailto:it@corp.example?subject=a b",
            " https://portal.example/leading-space",
        ] {
            assert!(
                validate_browser_url(bad, true).is_err(),
                "should reject {bad:?}"
            );
        }
        assert!(validate_browser_url("mailto:it@corp.example", false).is_err());
    }
}
