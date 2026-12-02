//! Versioned local IPC dispatcher (`\\.\pipe\palisade.agent.v1`, #56, #220).
//!
//! All privilege checks stay in the service: the 3-tier [`AccessTier`] model
//! (`Interactive`, `Admin`, `System`) is enforced per verb, and `ConfigShow`
//! additionally enforces `tamper.config_read_level`.
#![forbid(unsafe_code)]

use palisade_proto::comms::health::{CheckStatus, MAX_HEALTH_ITEMS};
use palisade_proto::local::{
    AccessTier, AuthDecision, CallerIdentity, FrameError, IpcTamperLevel, MAX_FRAME, Outcome,
    PROTOCOL_VERSION, Reply, Request, Row, UnlockOperation,
};

use crate::{lifecycle::AgentState, supervisor::HealthReport};

#[cfg(windows)]
pub(crate) mod windows;

type ReportHandler<'a> = Box<dyn FnOnce() -> Option<HealthReport> + 'a>;
type ConfigShowHandler<'a> = Box<dyn FnOnce(AccessTier) -> Result<String, Outcome> + 'a>;
type UnlockHandler<'a> = Box<dyn FnOnce(UnlockOperation, &str) -> Result<String, Outcome> + 'a>;
type TamperLevelHandler<'a> = Box<dyn FnOnce(IpcTamperLevel, &str) -> Result<String, Outcome> + 'a>;
type DiagnosticsHandler<'a> = Box<dyn FnOnce() -> Result<String, Outcome> + 'a>;

/// Platform-independent callbacks for dispatching local IPC verbs.
pub(crate) struct DispatchHooks<'a> {
    pub report: ReportHandler<'a>,
    pub config_show: ConfigShowHandler<'a>,
    pub unlock: UnlockHandler<'a>,
    pub set_tamper_level: TamperLevelHandler<'a>,
    pub collect_diagnostics: DiagnosticsHandler<'a>,
}

/// Reads one length-prefixed versioned request frame, refusing zero or
/// oversized lengths before allocating a payload buffer.
pub(crate) async fn read_request(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<Result<Request, FrameError>> {
    use tokio::io::AsyncReadExt;
    let raw_len = stream.read_u32_le().await?;
    let len = usize::try_from(raw_len).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_FRAME {
        return Ok(Err(FrameError::InvalidLength(len)));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Request::decode(&payload))
}

pub(crate) fn empty(outcome: Outcome) -> Reply {
    Reply::empty(outcome)
}

pub(crate) fn frame_error_reply(err: &FrameError) -> Reply {
    match err {
        FrameError::UnsupportedVersion(_) => empty(Outcome::UnsupportedVersion),
        FrameError::InvalidLength(_)
        | FrameError::Truncated
        | FrameError::Malformed
        | FrameError::InvalidRequest => empty(Outcome::InvalidRequest),
    }
}

pub(crate) fn dispatch(
    request: &Request,
    caller: CallerIdentity,
    hooks: DispatchHooks<'_>,
) -> Reply {
    match request.authorize(caller) {
        AuthDecision::Allowed => {}
        AuthDecision::Reconnect => return empty(Outcome::Reconnect),
        AuthDecision::Denied => return empty(Outcome::Denied),
    }

    match request {
        Request::Status | Request::Subsystems => {
            let Some(report) = (hooks.report)() else {
                return empty(Outcome::Unavailable);
            };
            // Display for Degraded and FailSafe includes free text. Keep it off the pipe.
            let state = match report.state {
                AgentState::Degraded(_) => "degraded",
                AgentState::FailSafe(_) => "fail_safe",
                AgentState::Running => "running",
                AgentState::Starting => "starting",
                AgentState::Stopped => "stopped",
                AgentState::Stopping => "stopping",
                AgentState::Updating => "updating",
                AgentState::SafeMode => "safe_mode",
            };
            let mut reply = empty(Outcome::Ok);
            reply.state = state.into();
            if *request == Request::Subsystems {
                for row in report.subsystems.iter().take(MAX_HEALTH_ITEMS) {
                    let status = match crate::health::check_status(row).0 {
                        CheckStatus::Ok => "ok",
                        CheckStatus::Warn => "warn",
                        CheckStatus::Fail => "fail",
                    };
                    reply.subsystems.push(Row {
                        name: row.name.into(),
                        status: status.into(),
                        restarts: row.restarts,
                    });
                }
            }
            reply
        }
        Request::ConfigShow => match (hooks.config_show)(caller.tier) {
            Ok(config_text) => Reply {
                outcome: Outcome::Ok as i32,
                version: PROTOCOL_VERSION,
                config_text,
                ..Reply::default()
            },
            Err(outcome) => empty(outcome),
        },
        Request::Unlock { operation, token } => match (hooks.unlock)(*operation, token) {
            Ok(detail) => Reply {
                outcome: Outcome::Ok as i32,
                version: PROTOCOL_VERSION,
                detail,
                ..Reply::default()
            },
            Err(outcome) => empty(outcome),
        },
        Request::SetTamperLevel { level, reason } => {
            match (hooks.set_tamper_level)(*level, reason) {
                Ok(detail) => Reply {
                    outcome: Outcome::Ok as i32,
                    version: PROTOCOL_VERSION,
                    detail,
                    ..Reply::default()
                },
                Err(outcome) => empty(outcome),
            }
        }
        Request::CollectDiagnostics => match (hooks.collect_diagnostics)() {
            Ok(detail) => Reply {
                outcome: Outcome::Ok as i32,
                version: PROTOCOL_VERSION,
                detail,
                ..Reply::default()
            },
            Err(outcome) => empty(outcome),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subsystem::Criticality;
    use crate::supervisor::{SubsystemReport, SubsystemStatus};

    fn report() -> Option<HealthReport> {
        Some(HealthReport {
            state: AgentState::Degraded(vec!["private reason".into()]),
            subsystems: vec![SubsystemReport {
                name: "policy_cache",
                criticality: Criticality::Critical,
                status: SubsystemStatus::Running,
                restarts: 1,
                recent_panics: 0,
                health: None,
            }],
        })
    }

    fn hooks<'a>(rep: impl FnOnce() -> Option<HealthReport> + 'a) -> DispatchHooks<'a> {
        DispatchHooks {
            report: Box::new(rep),
            config_show: Box::new(|tier| {
                if tier == AccessTier::System {
                    Ok("tamper.level = moderate  # default\n".into())
                } else {
                    Err(Outcome::Denied)
                }
            }),
            unlock: Box::new(|_, _| Ok("unlocked".into())),
            set_tamper_level: Box::new(|lvl, _| Ok(format!("level={}", lvl.as_str()))),
            collect_diagnostics: Box::new(|| Ok("collected".into())),
        }
    }

    #[test]
    fn signed_admin_and_system_tiers_are_enforced_per_verb() {
        for tier in [
            AccessTier::Interactive,
            AccessTier::Admin,
            AccessTier::System,
        ] {
            for signed_caller in [false, true] {
                for predates_listener in [false, true] {
                    let caller = CallerIdentity {
                        tier,
                        signed_caller,
                        predates_listener,
                    };
                    let status = dispatch(&Request::Status, caller, hooks(report));
                    assert_eq!(status.state, "degraded");
                    assert!(status.subsystems.is_empty());

                    let admin_ok =
                        matches!(tier, AccessTier::Admin | AccessTier::System) && signed_caller;
                    let detail = dispatch(&Request::Subsystems, caller, hooks(report));
                    if admin_ok && predates_listener {
                        assert_eq!(detail.subsystems[0].name, "policy_cache");
                        assert_eq!(detail.subsystems[0].restarts, 1);
                    } else {
                        assert_eq!(
                            detail,
                            empty(if admin_ok {
                                Outcome::Reconnect
                            } else {
                                Outcome::Denied
                            })
                        );
                    }

                    // SetTamperLevel requires System + signed + predates_listener.
                    let set_req = Request::SetTamperLevel {
                        level: IpcTamperLevel::Strong,
                        reason: "CHG-1".into(),
                    };
                    let set_reply = dispatch(&set_req, caller, hooks(report));
                    if tier == AccessTier::System && signed_caller && predates_listener {
                        assert_eq!(set_reply.outcome, Outcome::Ok as i32);
                        assert_eq!(set_reply.detail, "level=strong");
                    } else if tier == AccessTier::System && signed_caller {
                        assert_eq!(set_reply, empty(Outcome::Reconnect));
                    } else {
                        assert_eq!(set_reply, empty(Outcome::Denied));
                    }
                }
            }
        }
    }

    #[test]
    fn config_show_and_privileged_verbs_dispatch_cleanly() {
        let admin = CallerIdentity {
            tier: AccessTier::Admin,
            signed_caller: true,
            predates_listener: true,
        };
        let system = CallerIdentity {
            tier: AccessTier::System,
            signed_caller: true,
            predates_listener: true,
        };
        // ConfigShow denied to Admin by hook (simulating config_read_level >= 1), allowed to System.
        assert_eq!(
            dispatch(&Request::ConfigShow, admin, hooks(report)),
            empty(Outcome::Denied)
        );
        let cfg = dispatch(&Request::ConfigShow, system, hooks(report));
        assert_eq!(cfg.outcome, Outcome::Ok as i32);
        assert!(cfg.config_text.contains("tamper.level"));

        let unlock = dispatch(
            &Request::Unlock {
                operation: UnlockOperation::Stop,
                token: "TOK-1".into(),
            },
            admin,
            hooks(report),
        );
        assert_eq!(unlock.outcome, Outcome::Ok as i32);
        assert_eq!(unlock.detail, "unlocked");

        let diag = dispatch(&Request::CollectDiagnostics, admin, hooks(report));
        assert_eq!(diag.outcome, Outcome::Ok as i32);
        assert_eq!(diag.detail, "collected");
    }

    #[tokio::test]
    async fn framing_refuses_invalid_lengths_before_reading_a_body() {
        for length in [0u32, 65_537, u32::MAX] {
            assert_eq!(
                read_request(&mut &length.to_le_bytes()[..]).await.unwrap(),
                Err(FrameError::InvalidLength(length as usize))
            );
        }
        assert!(read_request(&mut &[4, 0, 0, 0, 8][..]).await.is_err());
        let frame = Request::Subsystems.encode_frame().unwrap();
        assert_eq!(
            read_request(&mut &frame[..]).await.unwrap(),
            Ok(Request::Subsystems)
        );
    }

    #[test]
    fn request_schema_rejects_bad_payloads() {
        for invalid in [&[][..], &[8, 0], &[8, 2, 16, 1], &[8, 1, 16, 99]] {
            assert!(Request::decode(invalid).is_err());
        }
        assert_eq!(
            frame_error_reply(&FrameError::UnsupportedVersion(2)),
            empty(Outcome::UnsupportedVersion)
        );
        assert_eq!(
            frame_error_reply(&FrameError::Malformed),
            empty(Outcome::InvalidRequest)
        );
    }
}
