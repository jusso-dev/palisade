//! Framed IPC client communicating with the SYSTEM agent over the per-session
//! named pipe (`\\.\pipe\palisade-tray-<sessionId>`, #146).

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use palisade_proto::approvals::model::{SubmitRequest, WithdrawRequest};
use palisade_proto::tray::{
    AgentToTray, PromptChoice, RememberScope, TRAY_PROTOCOL_VERSION, TrayFrameError, TrayToAgent,
    decode_frame, encode_frame, tray_pipe_name,
};

/// Errors raised by [`TrayIpcClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcClientError {
    /// Transport I/O failure or disconnected pipe.
    Transport(String),
    /// Frame encoding or decoding error.
    Frame(TrayFrameError),
    /// Handshake did not receive `AgentToTray::HelloAck` or session ID mismatched.
    HandshakeFailed(&'static str),
}

impl std::fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "tray IPC transport error: {msg}"),
            Self::Frame(err) => write!(f, "tray IPC framing error: {err}"),
            Self::HandshakeFailed(msg) => write!(f, "tray IPC handshake failed: {msg}"),
        }
    }
}

impl std::error::Error for IpcClientError {}

/// Byte-framed transport abstraction for the per-session tray named pipe (#146).
pub trait TrayTransport {
    /// Writes one complete length-prefixed frame.
    fn send_frame(&mut self, bytes: &[u8]) -> Result<(), IpcClientError>;

    /// Reads the next complete length-prefixed frame, or `Ok(None)` if no frame is currently queued.
    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, IpcClientError>;
}

/// Deterministic in-memory transport for cross-platform unit & integration tests.
#[derive(Clone, Debug, Default)]
pub struct InMemoryTransport {
    /// Frames sent from tray -> agent.
    pub outbound: VecDeque<Vec<u8>>,
    /// Frames queued from agent -> tray.
    pub inbound: VecDeque<Vec<u8>>,
    /// Simulates a dropped/disconnected pipe when `true`.
    pub disconnected: bool,
}

impl InMemoryTransport {
    /// Enqueues an encoded [`AgentToTray`] frame as if sent by the SYSTEM service.
    pub fn push_from_agent(&mut self, msg: &AgentToTray) -> Result<(), TrayFrameError> {
        let bytes = encode_frame(msg)?;
        self.inbound.push_back(bytes);
        Ok(())
    }

    /// Pops and decodes the next [`TrayToAgent`] frame sent by the tray client.
    pub fn pop_sent_to_agent(&mut self) -> Result<Option<TrayToAgent>, TrayFrameError> {
        match self.outbound.pop_front() {
            Some(frame) => {
                let (_, msg) = decode_frame(&frame)?;
                Ok(Some(msg))
            }
            None => Ok(None),
        }
    }
}

impl TrayTransport for InMemoryTransport {
    fn send_frame(&mut self, bytes: &[u8]) -> Result<(), IpcClientError> {
        if self.disconnected {
            return Err(IpcClientError::Transport("pipe disconnected".to_owned()));
        }
        self.outbound.push_back(bytes.to_vec());
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, IpcClientError> {
        if self.disconnected {
            return Err(IpcClientError::Transport("pipe disconnected".to_owned()));
        }
        Ok(self.inbound.pop_front())
    }
}

/// Typed IPC client for `palisade-tray` (#146).
///
/// The tray holds no secrets and makes no network calls to the server; all
/// user intents travel through this client to the local SYSTEM service.
#[derive(Debug)]
pub struct TrayIpcClient<T: TrayTransport> {
    session_id: u32,
    negotiated_version: Option<u32>,
    agent_version: Option<String>,
    transport: T,
}

impl<T: TrayTransport> TrayIpcClient<T> {
    /// Creates a new IPC client bound to `session_id`.
    #[must_use]
    pub const fn new(session_id: u32, transport: T) -> Self {
        Self {
            session_id,
            negotiated_version: None,
            agent_version: None,
            transport,
        }
    }

    /// Pipe path for this session (`\\.\pipe\palisade-tray-<sessionId>`).
    #[must_use]
    pub fn pipe_path(&self) -> String {
        tray_pipe_name(self.session_id)
    }

    /// Negotiated protocol version after [`Self::complete_handshake`].
    #[must_use]
    pub const fn negotiated_version(&self) -> Option<u32> {
        self.negotiated_version
    }

    /// Reported service agent version after handshake.
    #[must_use]
    pub fn agent_version(&self) -> Option<&str> {
        self.agent_version.as_deref()
    }

    /// Immutable reference to the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutable reference to the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Sends the initial version-negotiation `Hello` message.
    pub fn send_hello(&mut self) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::Hello {
            client_version: TRAY_PROTOCOL_VERSION,
            session_id: self.session_id,
        })
    }

    /// Reads the `HelloAck` reply and validates session ID & protocol version.
    pub fn complete_handshake(&mut self) -> Result<u32, IpcClientError> {
        let Some(msg) = self.poll_message()? else {
            return Err(IpcClientError::HandshakeFailed("no HelloAck available"));
        };
        match msg {
            AgentToTray::HelloAck {
                server_version,
                session_id,
                agent_version,
            } => {
                if session_id != self.session_id {
                    return Err(IpcClientError::HandshakeFailed("session_id mismatch"));
                }
                if server_version == 0 || server_version > TRAY_PROTOCOL_VERSION {
                    return Err(IpcClientError::HandshakeFailed(
                        "unsupported server version",
                    ));
                }
                self.negotiated_version = Some(server_version);
                self.agent_version = Some(agent_version);
                Ok(server_version)
            }
            _ => Err(IpcClientError::HandshakeFailed("expected HelloAck")),
        }
    }

    /// Encodes and sends one [`TrayToAgent`] message.
    pub fn send(&mut self, msg: &TrayToAgent) -> Result<(), IpcClientError> {
        let frame = encode_frame(msg).map_err(IpcClientError::Frame)?;
        self.transport.send_frame(&frame)
    }

    /// Polls and decodes the next [`AgentToTray`] message, silently skipping
    /// unknown future message types per #146.
    pub fn poll_message(&mut self) -> Result<Option<AgentToTray>, IpcClientError> {
        loop {
            let Some(frame) = self.transport.recv_frame()? else {
                return Ok(None);
            };
            let (_ver, msg): (u32, AgentToTray) =
                decode_frame(&frame).map_err(IpcClientError::Frame)?;
            if msg == AgentToTray::Unknown {
                continue;
            }
            return Ok(Some(msg));
        }
    }

    /// Sends a user approval-request submission (#140).
    pub fn submit_justification(&mut self, req: SubmitRequest) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::SubmitJustification(Box::new(req)))
    }

    /// Sends a local self-approval intent (#143).
    pub fn submit_self_approve(
        &mut self,
        block_event_id: String,
        file_sha256: String,
        justification: String,
        duration_secs: u64,
        verification_proof: String,
        treat_as_installer: bool,
    ) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::SelfApprove {
            block_event_id,
            file_sha256,
            justification,
            duration_secs,
            verification_proof,
            treat_as_installer,
        })
    }

    /// Sends a prompt-mode user decision (#143).
    pub fn submit_prompt_decision(
        &mut self,
        prompt_id: String,
        decision: PromptChoice,
        remember: RememberScope,
        justification: Option<String>,
    ) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::PromptDecision {
            prompt_id,
            decision,
            remember,
            justification,
        })
    }

    /// Sends an 8-digit C/R response code (#121).
    pub fn submit_challenge_response(
        &mut self,
        request_id: u64,
        response_code: String,
    ) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::SubmitChallengeResponse {
            request_id,
            response_code,
        })
    }

    /// Triggers "Run Now" for an approved execute/install request (#141, #146).
    pub fn trigger_run_now(
        &mut self,
        request_id: String,
        run_now_token: String,
    ) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::TriggerRunNow {
            request_id,
            run_now_token,
        })
    }

    /// Sends a request withdrawal (#140).
    pub fn withdraw_request(&mut self, req: WithdrawRequest) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::WithdrawRequest(req))
    }

    /// Requests early termination of an active timed window/session (#146).
    pub fn end_active_window(&mut self, window_id: String) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::EndActiveWindow { window_id })
    }

    /// Requests a fresh [`palisade_proto::tray::TrayStatusSnapshot`].
    pub fn request_status_snapshot(&mut self) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::RequestStatusSnapshot)
    }

    /// Syncs a "Don't show again" toggle to the service.
    pub fn set_dont_show_again(
        &mut self,
        file_sha256: String,
        suppressed: bool,
    ) -> Result<(), IpcClientError> {
        self.send(&TrayToAgent::SetDontShowAgain {
            file_sha256,
            suppressed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_unknown_message_skip_work() {
        let mut transport = InMemoryTransport::default();
        transport
            .push_from_agent(&AgentToTray::HelloAck {
                server_version: 1,
                session_id: 3,
                agent_version: "0.1.0".to_owned(),
            })
            .unwrap();
        // Inject an unknown future message frame followed by a real BrandingUpdate.
        let unknown_json = br#"{"type":"future_v2_ping"}"#;
        let mut unknown_frame = Vec::new();
        unknown_frame
            .extend_from_slice(&u32::try_from(4 + unknown_json.len()).unwrap().to_be_bytes());
        unknown_frame.extend_from_slice(&1u32.to_be_bytes());
        unknown_frame.extend_from_slice(unknown_json);
        transport.inbound.push_back(unknown_frame);
        transport
            .push_from_agent(&AgentToTray::BrandingUpdate(Default::default()))
            .unwrap();

        let mut client = TrayIpcClient::new(3, transport);
        assert_eq!(client.pipe_path(), r"\\.\pipe\palisade-tray-3");
        client.send_hello().unwrap();
        assert_eq!(client.complete_handshake().unwrap(), 1);
        assert_eq!(client.agent_version(), Some("0.1.0"));

        // Unknown message was skipped cleanly and BrandingUpdate returned.
        let next = client.poll_message().unwrap().unwrap();
        assert!(matches!(next, AgentToTray::BrandingUpdate(_)));
    }
}
