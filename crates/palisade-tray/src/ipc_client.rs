//! Framed IPC client communicating with the SYSTEM agent over the per-session
//! named pipe (`\\.\pipe\palisade-tray-<sessionId>`, #146).

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use palisade_proto::approvals::model::{SubmitRequest, WithdrawRequest};
use palisade_proto::tray::{
    AgentToTray, PromptChoice, RememberScope, TRAY_PROTOCOL_VERSION, TrayFrameError, TrayToAgent,
    decode_frame, encode_frame, encode_frame_with_version, tray_pipe_name,
};

/// Maximum number of consecutive `AgentToTray::Unknown` frames silently skipped
/// in a single [`TrayIpcClient::poll_message`] call before returning a protocol
/// error (bounds CPU/spin loops on malformed or hostile streams).
pub const MAX_CONSECUTIVE_UNKNOWN_FRAMES: usize = 16;

/// Errors raised by [`TrayIpcClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcClientError {
    /// Transport I/O failure or disconnected pipe.
    Transport(String),
    /// Frame encoding or decoding error.
    Frame(TrayFrameError),
    /// Handshake did not receive `AgentToTray::HelloAck` or session ID mismatched.
    HandshakeFailed(&'static str),
    /// Attempted to send or receive post-handshake messages before completing
    /// [`TrayIpcClient::complete_handshake`].
    NotHandshaken,
    /// Peer violated the negotiated IPC protocol (version mismatch or unknown-frame flood).
    ProtocolViolation(&'static str),
}

impl std::fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "tray IPC transport error: {msg}"),
            Self::Frame(err) => write!(f, "tray IPC framing error: {err}"),
            Self::HandshakeFailed(msg) => write!(f, "tray IPC handshake failed: {msg}"),
            Self::NotHandshaken => {
                f.write_str("tray IPC handshake must complete before sending or receiving messages")
            }
            Self::ProtocolViolation(msg) => write!(f, "tray IPC protocol violation: {msg}"),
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
        let hello = TrayToAgent::Hello {
            client_version: TRAY_PROTOCOL_VERSION,
            session_id: self.session_id,
        };
        let frame = encode_frame_with_version(&hello, TRAY_PROTOCOL_VERSION)
            .map_err(IpcClientError::Frame)?;
        self.transport.send_frame(&frame)
    }

    /// Reads the `HelloAck` reply and validates session ID & protocol version.
    pub fn complete_handshake(&mut self) -> Result<u32, IpcClientError> {
        let Some(frame) = self.transport.recv_frame()? else {
            return Err(IpcClientError::HandshakeFailed("no HelloAck available"));
        };
        let (frame_ver, msg): (u32, AgentToTray) =
            decode_frame(&frame).map_err(IpcClientError::Frame)?;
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
                if frame_ver != server_version {
                    return Err(IpcClientError::HandshakeFailed(
                        "HelloAck frame version mismatch",
                    ));
                }
                self.negotiated_version = Some(server_version);
                self.agent_version = Some(agent_version);
                Ok(server_version)
            }
            _ => Err(IpcClientError::HandshakeFailed("expected HelloAck")),
        }
    }

    /// Encodes and sends one [`TrayToAgent`] message using the negotiated
    /// protocol version. Requires a completed handshake.
    pub fn send(&mut self, msg: &TrayToAgent) -> Result<(), IpcClientError> {
        let Some(version) = self.negotiated_version else {
            return Err(IpcClientError::NotHandshaken);
        };
        let frame = encode_frame_with_version(msg, version).map_err(IpcClientError::Frame)?;
        self.transport.send_frame(&frame)
    }

    /// Polls and decodes the next [`AgentToTray`] message, enforcing a
    /// completed handshake, the negotiated protocol version, and a cap of
    /// [`MAX_CONSECUTIVE_UNKNOWN_FRAMES`] consecutive unknown frames.
    pub fn poll_message(&mut self) -> Result<Option<AgentToTray>, IpcClientError> {
        let Some(expected_ver) = self.negotiated_version else {
            return Err(IpcClientError::NotHandshaken);
        };
        let mut skipped_unknown = 0_usize;
        loop {
            let Some(frame) = self.transport.recv_frame()? else {
                return Ok(None);
            };
            let (ver, msg): (u32, AgentToTray) =
                decode_frame(&frame).map_err(IpcClientError::Frame)?;
            if ver != expected_ver {
                return Err(IpcClientError::ProtocolViolation(
                    "inbound frame version does not match negotiated version",
                ));
            }
            if msg == AgentToTray::Unknown {
                skipped_unknown += 1;
                if skipped_unknown > MAX_CONSECUTIVE_UNKNOWN_FRAMES {
                    return Err(IpcClientError::ProtocolViolation(
                        "too many consecutive unknown IPC frames",
                    ));
                }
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

    #[test]
    fn send_and_poll_before_handshake_and_unknown_frame_flood_are_rejected() {
        let mut client = TrayIpcClient::new(5, InMemoryTransport::default());
        assert_eq!(
            client.request_status_snapshot(),
            Err(IpcClientError::NotHandshaken)
        );
        // Empty transport before handshake must also return NotHandshaken.
        assert_eq!(client.poll_message(), Err(IpcClientError::NotHandshaken));

        // Queued HelloAck must NOT be consumed or dropped by a premature poll_message().
        client
            .transport_mut()
            .push_from_agent(&AgentToTray::HelloAck {
                server_version: 1,
                session_id: 5,
                agent_version: "0.1.0".to_owned(),
            })
            .unwrap();
        assert_eq!(client.poll_message(), Err(IpcClientError::NotHandshaken));
        client.send_hello().unwrap();
        assert_eq!(client.complete_handshake().unwrap(), 1);

        // Complete handshake, then flood > MAX_CONSECUTIVE_UNKNOWN_FRAMES.
        let mut transport = InMemoryTransport::default();
        transport
            .push_from_agent(&AgentToTray::HelloAck {
                server_version: 1,
                session_id: 5,
                agent_version: "0.1.0".to_owned(),
            })
            .unwrap();
        let unknown_json = br#"{"type":"future_flood"}"#;
        let mut unknown_frame = Vec::new();
        unknown_frame
            .extend_from_slice(&u32::try_from(4 + unknown_json.len()).unwrap().to_be_bytes());
        unknown_frame.extend_from_slice(&1u32.to_be_bytes());
        unknown_frame.extend_from_slice(unknown_json);
        for _ in 0..=MAX_CONSECUTIVE_UNKNOWN_FRAMES {
            transport.inbound.push_back(unknown_frame.clone());
        }

        let mut client = TrayIpcClient::new(5, transport);
        client.send_hello().unwrap();
        assert_eq!(client.complete_handshake().unwrap(), 1);
        assert!(matches!(
            client.poll_message(),
            Err(IpcClientError::ProtocolViolation(_))
        ));
    }
}
