//! End-to-end cross-platform tray application controller wiring IPC, coalescing,
//! UI state, dialogs, QR generation, and browser URL safety guards (#146).

#![forbid(unsafe_code)]

use palisade_proto::approvals::model::{SubmitRequest, WithdrawRequest};
use palisade_proto::tray::{AgentToTray, NotificationStyle, PromptChoice, RememberScope};

use crate::coalesce::{GLOBAL_BURST_WINDOW_SECS, TrayCoalesceDecision, TrayCoalescer};
use crate::ipc_client::{IpcClientError, TrayIpcClient, TrayTransport};
use crate::qr::{RenderedQr, TrayQrError, encode_challenge_long_request_qr, encode_device_qr};
use crate::ui_state::{ActiveDialog, TrayToast, TrayUiState, validate_browser_url};

/// Full tray application state machine (#146).
///
/// Decoupled from Win32 message-pump FFI so every notification, coalescing,
/// dialog, countdown, QR, and IPC flow is 100% unit-testable on any OS.
#[derive(Debug)]
pub struct TrayApp<T: TrayTransport> {
    ipc: TrayIpcClient<T>,
    coalescer: TrayCoalescer,
    ui: TrayUiState,
    last_summary_toast_secs: Option<i64>,
}

impl<T: TrayTransport> TrayApp<T> {
    /// Creates a new tray application controller for `session_id`.
    #[must_use]
    pub fn new(session_id: u32, transport: T) -> Self {
        Self {
            ipc: TrayIpcClient::new(session_id, transport),
            coalescer: TrayCoalescer::new(true),
            ui: TrayUiState::default(),
            last_summary_toast_secs: None,
        }
    }

    /// Returns an immutable reference to the UI state.
    #[must_use]
    pub const fn ui(&self) -> &TrayUiState {
        &self.ui
    }

    /// Returns a mutable reference to the UI state.
    pub fn ui_mut(&mut self) -> &mut TrayUiState {
        &mut self.ui
    }

    /// Returns an immutable reference to the IPC client.
    #[must_use]
    pub const fn ipc(&self) -> &TrayIpcClient<T> {
        &self.ipc
    }

    /// Returns a mutable reference to the IPC client.
    pub fn ipc_mut(&mut self) -> &mut TrayIpcClient<T> {
        &mut self.ipc
    }

    /// Initiates the versioned IPC handshake and requests an initial snapshot.
    pub fn start_session(&mut self) -> Result<(), IpcClientError> {
        self.ipc.send_hello()?;
        let _ver = self.ipc.complete_handshake()?;
        self.ipc.request_status_snapshot()
    }

    /// Drains all currently queued inbound IPC frames from the service and
    /// updates UI state, coalescer, dialogs, and toast queue.
    pub fn poll_and_process(&mut self, now_unix_secs: i64) -> Result<usize, IpcClientError> {
        let mut processed = 0usize;
        while let Some(msg) = self.ipc.poll_message()? {
            self.handle_agent_message(msg, now_unix_secs);
            processed += 1;
        }
        // On idle polls too: the last blocks of a burst may have no successor.
        self.flush_block_summary(now_unix_secs);
        self.ui.tick_windows(now_unix_secs);
        Ok(processed)
    }

    /// Processes one decoded [`AgentToTray`] message.
    pub fn handle_agent_message(&mut self, msg: AgentToTray, now_unix_secs: i64) {
        match msg {
            AgentToTray::HelloAck { .. } | AgentToTray::Unknown => {}
            AgentToTray::BlockNotification(mut block) => {
                self.ui.push_recent_activity(block.clone(), now_unix_secs);
                if block.style == NotificationStyle::None {
                    return;
                }
                match self
                    .coalescer
                    .ingest_block(&block.file_sha256, &block.rule_id, now_unix_secs)
                {
                    TrayCoalesceDecision::ShowNow { count } => {
                        block.repeat_count = block.repeat_count.max(count);
                        let rule_name = self
                            .ui
                            .menu_config
                            .show_rule_names
                            .then(|| block.rule_name.clone())
                            .flatten();
                        match block.style {
                            NotificationStyle::Toast => {
                                self.ui.pending_toasts.push_back(TrayToast::Block {
                                    file_name: block.file_name,
                                    rule_name,
                                    repeat_count: block.repeat_count,
                                    file_sha256: block.file_sha256,
                                });
                            }
                            NotificationStyle::Modal => {
                                self.ui.active_dialog = Some(ActiveDialog::Block(block));
                            }
                            NotificationStyle::None => {}
                        }
                    }
                    TrayCoalesceDecision::UpdateExistingCounter { count } => {
                        if let Some(ActiveDialog::Block(ref mut dlg)) = self.ui.active_dialog
                            && dlg.file_sha256.eq_ignore_ascii_case(&block.file_sha256)
                            && dlg.rule_id == block.rule_id
                        {
                            dlg.repeat_count = count;
                        }
                    }
                    TrayCoalesceDecision::SuppressedByUserPreference => {}
                    TrayCoalesceDecision::RateLimited { .. } => {
                        self.flush_block_summary(now_unix_secs);
                    }
                }
            }
            AgentToTray::PromptDialog(prompt) => {
                self.ui.active_dialog = Some(ActiveDialog::Prompt(prompt));
            }
            AgentToTray::RequestStatusUpdate(update) => {
                self.ui.apply_request_update(&update);
            }
            AgentToTray::ActiveWindowUpdate(window) => {
                self.ui.apply_window_update(window);
            }
            AgentToTray::BrandingUpdate(branding) => {
                self.ui.branding = branding;
            }
            AgentToTray::MenuConfigUpdate(menu_cfg) => {
                self.coalescer
                    .set_allow_dont_show_again(menu_cfg.allow_dont_show_again);
                self.ui.menu_config = menu_cfg;
            }
            AgentToTray::StatusSnapshot(snapshot) => {
                self.ui.apply_snapshot(snapshot, now_unix_secs);
            }
        }
    }

    /// Moves the rate-limited block count into the summary toast still queued,
    /// or into a new one if none was queued in the last burst window.
    fn flush_block_summary(&mut self, now_unix_secs: i64) {
        if let Some(TrayToast::BlockSummary { suppressed_count }) = self
            .ui
            .pending_toasts
            .iter_mut()
            .rev()
            .find(|t| matches!(t, TrayToast::BlockSummary { .. }))
        {
            let added = self.coalescer.drain_summary_count();
            *suppressed_count = suppressed_count.saturating_add(added);
        } else if self
            .last_summary_toast_secs
            .is_none_or(|last| now_unix_secs.saturating_sub(last) >= GLOBAL_BURST_WINDOW_SECS)
        {
            let suppressed = self.coalescer.drain_summary_count();
            if suppressed > 0 {
                self.ui.pending_toasts.push_back(TrayToast::BlockSummary {
                    suppressed_count: suppressed,
                });
                self.last_summary_toast_secs = Some(now_unix_secs);
            }
        }
    }

    /// Submits a user justification form to the service over IPC (#140).
    pub fn submit_justification(&mut self, req: SubmitRequest) -> Result<(), IpcClientError> {
        self.ipc.submit_justification(req)?;
        self.ui.active_dialog = None;
        Ok(())
    }

    /// Submits a local self-approval intent to the service (#143).
    pub fn submit_self_approve(
        &mut self,
        block_event_id: String,
        file_sha256: String,
        justification: String,
        duration_secs: u64,
        verification_proof: String,
        treat_as_installer: bool,
    ) -> Result<(), IpcClientError> {
        self.ipc.submit_self_approve(
            block_event_id,
            file_sha256,
            justification,
            duration_secs,
            verification_proof,
            treat_as_installer,
        )?;
        self.ui.active_dialog = None;
        Ok(())
    }

    /// Submits a prompt-mode Allow / Block / Treat-as-installer decision (#143).
    pub fn submit_prompt_decision(
        &mut self,
        prompt_id: String,
        decision: PromptChoice,
        remember: RememberScope,
        justification: Option<String>,
    ) -> Result<(), IpcClientError> {
        self.ipc
            .submit_prompt_decision(prompt_id, decision, remember, justification)?;
        self.ui.active_dialog = None;
        Ok(())
    }

    /// Submits a challenge/response 8-digit response code (#121).
    pub fn submit_challenge_response(
        &mut self,
        request_id: u64,
        response_code: String,
    ) -> Result<(), IpcClientError> {
        self.ipc
            .submit_challenge_response(request_id, response_code)?;
        self.ui.active_dialog = None;
        Ok(())
    }

    /// Triggers "Run Now" using the one-time token stored on a request (#141, #146).
    pub fn trigger_run_now(&mut self, request_id: &str) -> Result<bool, IpcClientError> {
        let token = self
            .ui
            .requests
            .get(request_id)
            .and_then(|r| r.run_now_token.clone());
        let Some(token) = token else {
            return Ok(false);
        };
        self.ipc.trigger_run_now(request_id.to_owned(), token)?;
        if let Some(req) = self.ui.requests.get_mut(request_id) {
            req.run_now_token = None;
        }
        Ok(true)
    }

    /// Withdraws an open request (#140, #146).
    pub fn withdraw_request(&mut self, req: WithdrawRequest) -> Result<(), IpcClientError> {
        self.ipc.withdraw_request(req)
    }

    /// Ends an active timed window/session early (#146).
    pub fn end_active_window(&mut self, window_id: &str) -> Result<(), IpcClientError> {
        self.ipc.end_active_window(window_id.to_owned())
    }

    /// Marks "Don't show again" for a file hash if permitted by policy and
    /// notifies the service.
    pub fn set_dont_show_again(
        &mut self,
        file_sha256: &str,
        suppressed: bool,
    ) -> Result<bool, IpcClientError> {
        if !self.coalescer.set_dont_show_again(file_sha256, suppressed) {
            return Ok(false);
        }
        self.ipc
            .set_dont_show_again(file_sha256.to_owned(), suppressed)?;
        Ok(true)
    }

    /// Resets all local "Don't show again" suppressions (#146).
    pub fn reset_dont_show_again(&mut self) {
        self.coalescer.reset_dont_show_again();
    }

    /// Generates the device QR code (`https://<console>/m/device/<device_id>`) (#146).
    pub fn device_qr(&self) -> Result<RenderedQr, TrayQrError> {
        let base = self
            .ui
            .menu_config
            .console_base_url
            .as_deref()
            .unwrap_or("");
        encode_device_qr(base, &self.ui.snapshot.device_id)
    }

    /// Generates the QR code for a sealed challenge/response long request (#121).
    pub fn challenge_qr(&self, sealed_long_request: &str) -> Result<RenderedQr, TrayQrError> {
        encode_challenge_long_request_qr(sealed_long_request)
    }

    /// Validates a post-request or help-desk URL before opening it in the
    /// user's default browser (blocks `javascript:`, `file:`, `data:`, #140/#146).
    pub fn validate_external_url(&self, url: &str) -> Result<(), &'static str> {
        validate_browser_url(url, true)
    }

    /// Pops the next queued toast notification.
    pub fn pop_toast(&mut self) -> Option<TrayToast> {
        self.ui.pending_toasts.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coalesce::GLOBAL_BURST_CAP;
    use crate::ipc_client::InMemoryTransport;
    use palisade_proto::approvals::model::{
        GrantInfo, GrantKind, RequestStatus, RequestStatusUpdate, RequestType, RunNowToken,
    };
    use palisade_proto::tray::{
        BlockNotificationPayload, TrayMenuConfig, TrayStatusSnapshot, TrayToAgent,
    };

    fn block_payload() -> BlockNotificationPayload {
        BlockNotificationPayload {
            block_event_id: "blk-1".to_owned(),
            file_name: "tool.exe".to_owned(),
            file_path: r"C:\Tools\tool.exe".to_owned(),
            file_sha256: "aa".repeat(32),
            rule_id: "rule-default-deny".to_owned(),
            rule_name: Some("Default deny".to_owned()),
            request_type: RequestType::Execute,
            style: NotificationStyle::Toast,
            allow_request_access: true,
            allow_self_approve: false,
            allow_dont_show_again: true,
            challenge: None,
            repeat_count: 1,
            occurred_at_unix_secs: 1_010,
        }
    }

    #[test]
    fn deferred_block_summary_is_shown_by_an_idle_poll_after_the_cooldown() {
        let mut transport = InMemoryTransport::default();
        transport
            .push_from_agent(&AgentToTray::HelloAck {
                server_version: 1,
                session_id: 2,
                agent_version: "0.1.0".to_owned(),
            })
            .unwrap();
        let mut app = TrayApp::new(2, transport);
        app.start_session().unwrap();
        let burst = |app: &mut TrayApp<InMemoryTransport>, from: usize, count: usize, now| {
            for n in from..from + count {
                let mut block = block_payload();
                block.file_sha256 = format!("{n:064x}");
                app.handle_agent_message(AgentToTray::BlockNotification(block), now);
            }
        };
        let summary = |suppressed_count| Some(TrayToast::BlockSummary { suppressed_count });

        // The first block over the cap is summarised and shown at once.
        burst(&mut app, 0, GLOBAL_BURST_CAP + 1, 2_000);
        for _ in 0..GLOBAL_BURST_CAP {
            assert!(matches!(app.pop_toast(), Some(TrayToast::Block { .. })));
        }
        assert_eq!(app.pop_toast(), summary(1));

        // The rest of the burst waits for the cooldown, not for another block.
        burst(&mut app, 100, 3, 2_001);
        assert_eq!(app.poll_and_process(2_009).unwrap(), 0);
        assert_eq!(app.pop_toast(), None);
        assert_eq!(app.poll_and_process(2_010).unwrap(), 0);
        assert_eq!(app.pop_toast(), summary(3));

        // That one starts its own window, and nothing pending shows nothing.
        burst(&mut app, 200, GLOBAL_BURST_CAP + 2, 2_011);
        for _ in 0..GLOBAL_BURST_CAP {
            assert!(matches!(app.pop_toast(), Some(TrayToast::Block { .. })));
        }
        app.poll_and_process(2_019).unwrap();
        assert_eq!(app.pop_toast(), None);
        app.poll_and_process(2_020).unwrap();
        assert_eq!(app.pop_toast(), summary(2));
        app.poll_and_process(2_040).unwrap();
        assert_eq!(app.pop_toast(), None);
    }

    #[test]
    fn full_tray_lifecycle_block_storm_approval_run_now_and_device_qr() {
        let mut transport = InMemoryTransport::default();
        transport
            .push_from_agent(&AgentToTray::HelloAck {
                server_version: 1,
                session_id: 2,
                agent_version: "0.1.0".to_owned(),
            })
            .unwrap();
        let mut app = TrayApp::new(2, transport);
        app.start_session().unwrap();
        assert_eq!(
            app.ipc_mut().transport_mut().pop_sent_to_agent().unwrap(),
            Some(TrayToAgent::Hello {
                client_version: 1,
                session_id: 2,
            })
        );
        assert_eq!(
            app.ipc_mut().transport_mut().pop_sent_to_agent().unwrap(),
            Some(TrayToAgent::RequestStatusSnapshot)
        );

        // Configure menu with console URL and snapshot with device ID.
        app.handle_agent_message(
            AgentToTray::MenuConfigUpdate(TrayMenuConfig {
                console_base_url: Some("https://console.corp.example".to_owned()),
                ..Default::default()
            }),
            1_000,
        );
        app.handle_agent_message(
            AgentToTray::StatusSnapshot(TrayStatusSnapshot {
                protection_state: "Protected".to_owned(),
                device_id: "dev-99".to_owned(),
                hostname: "WS-99".to_owned(),
                ..Default::default()
            }),
            1_000,
        );
        let qr = app.device_qr().unwrap();
        assert_eq!(qr.payload, "https://console.corp.example/m/device/dev-99");

        // 20 identical blocks within 5s -> 1 toast + recent activity recorded.
        let block = block_payload();
        for i in 0..20 {
            let mut b = block.clone();
            b.occurred_at_unix_secs = 1_010 + (i % 5);
            app.handle_agent_message(AgentToTray::BlockNotification(b), 1_010 + (i % 5));
        }
        assert!(matches!(app.pop_toast(), Some(TrayToast::Block { .. })));
        assert!(app.pop_toast().is_none());

        // Approval with Run Now token arrives -> toast + trigger_run_now sends IPC once.
        app.handle_agent_message(
            AgentToTray::RequestStatusUpdate(RequestStatusUpdate {
                request_id: "req-1".to_owned(),
                number: "REQ-000001".to_owned(),
                status: RequestStatus::Approved,
                message: Some("Approved — click Run Now".to_owned()),
                grant: Some(GrantInfo {
                    kind: GrantKind::PolicyRule,
                    expires_at_unix_secs: None,
                    run_now_token: Some(RunNowToken {
                        token: "rn-token-xyz".to_owned(),
                        file_path: r"C:\Tools\tool.exe".to_owned(),
                        expected_sha256: "aa".repeat(32),
                        user_sid: "S-1-5-21-1-1001".to_owned(),
                        expires_at_unix_secs: 2_000,
                    }),
                }),
                updated_at_unix_secs: 1_020,
            }),
            1_020,
        );
        assert!(matches!(
            app.pop_toast(),
            Some(TrayToast::RequestStatusChanged {
                can_run_now: true,
                ..
            })
        ));
        assert!(app.trigger_run_now("req-1").unwrap());
        // One-time token consumed on first trigger.
        assert!(!app.trigger_run_now("req-1").unwrap());
        assert_eq!(
            app.ipc_mut().transport_mut().pop_sent_to_agent().unwrap(),
            Some(TrayToAgent::TriggerRunNow {
                request_id: "req-1".to_owned(),
                run_now_token: "rn-token-xyz".to_owned(),
            })
        );

        // Post-request URL guard blocks dangerous schemes.
        assert!(app.validate_external_url("javascript:alert(1)").is_err());
        assert!(app.validate_external_url("file:///C:/cmd.exe").is_err());
        assert!(app.validate_external_url("data:text/html,x").is_err());
        assert!(
            app.validate_external_url("https://help.corp.example/t/1")
                .is_ok()
        );

        // Distinct-hash burst beyond GLOBAL_BURST_CAP collapses into ONE summary toast
        // rather than a 1:1 storm of BlockSummary toasts.
        for n in 0..15u32 {
            let mut b = block.clone();
            b.block_event_id = format!("burst-{n}");
            b.file_sha256 = format!("{n:064x}");
            app.handle_agent_message(AgentToTray::BlockNotification(b), 2_000);
        }
        let mut toasts = Vec::new();
        while let Some(t) = app.pop_toast() {
            toasts.push(t);
        }
        let block_toasts = toasts
            .iter()
            .filter(|t| matches!(t, TrayToast::Block { .. }))
            .count();
        let summary_toasts: Vec<u32> = toasts
            .iter()
            .filter_map(|t| match t {
                TrayToast::BlockSummary { suppressed_count } => Some(*suppressed_count),
                _ => None,
            })
            .collect();
        assert_eq!(block_toasts, GLOBAL_BURST_CAP);
        assert_eq!(summary_toasts, vec![10]);
    }
}
