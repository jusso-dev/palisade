//! Read-only diagnostics for a local interactive client (#220).
#![forbid(unsafe_code)]

use palisade_proto::comms::health::{CheckStatus, MAX_HEALTH_ITEMS};
use palisade_proto::local::{Outcome, Reply, Request, Row};

use crate::{lifecycle::AgentState, supervisor::HealthReport};

#[cfg(windows)]
pub(crate) mod windows;

/// All fields come from the connected pipe and OS handles.
struct Caller {
    admin: bool,
    signed_cli: bool,
    predates_listener: bool,
}

async fn read_request(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<Option<Request>> {
    use tokio::io::AsyncReadExt;
    // Both supported argument-free requests have a two-byte payload.
    // No attacker-controlled allocation and no read of oversized bodies.
    if stream.read_u32_le().await? != 2 {
        return Ok(None);
    }
    let mut payload = [0; 2];
    stream.read_exact(&mut payload).await?;
    Ok(Request::decode(&payload))
}

fn empty(outcome: Outcome) -> Reply {
    Reply {
        outcome: outcome as i32,
        ..Reply::default()
    }
}

fn dispatch(
    request: Request,
    caller: &Caller,
    report: impl FnOnce() -> Option<HealthReport>,
) -> Reply {
    if request == Request::Subsystems {
        if !(caller.admin && caller.signed_cli) {
            return empty(Outcome::Denied);
        }
        if !caller.predates_listener {
            return empty(Outcome::Reconnect);
        }
    }
    let Some(report) = report() else {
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
    if request == Request::Subsystems {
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

    #[test]
    fn signed_admin_only_for_subsystem_details() {
        for admin in [false, true] {
            for signed_cli in [false, true] {
                for predates_listener in [false, true] {
                    let caller = Caller {
                        admin,
                        signed_cli,
                        predates_listener,
                    };
                    let status = dispatch(Request::Status, &caller, report);
                    assert_eq!(status.state, "degraded");
                    assert!(status.subsystems.is_empty());
                    let permitted = admin && signed_cli && predates_listener;
                    let detail = dispatch(Request::Subsystems, &caller, || {
                        assert!(permitted);
                        report()
                    });
                    if permitted {
                        assert_eq!(detail.subsystems[0].name, "policy_cache");
                        assert_eq!(detail.subsystems[0].restarts, 1);
                    } else {
                        assert_eq!(
                            detail,
                            empty(if admin && signed_cli {
                                Outcome::Reconnect
                            } else {
                                Outcome::Denied
                            })
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn framing_refuses_invalid_lengths_before_reading_a_body() {
        for length in [0u32, 1, 3, 65536, 65537, u32::MAX] {
            assert_eq!(
                read_request(&mut &length.to_le_bytes()[..]).await.unwrap(),
                None
            );
        }
        assert!(read_request(&mut &[2, 0, 0, 0, 8][..]).await.is_err());
        assert_eq!(
            read_request(&mut &[2, 0, 0, 0, 8, 2][..]).await.unwrap(),
            Some(Request::Subsystems)
        );
    }

    #[test]
    fn request_schema_is_closed() {
        for request in [Request::Status, Request::Subsystems] {
            assert_eq!(Request::decode(&request.encode()), Some(request));
        }
        for invalid in [&[][..], &[8, 0], &[8, 3], &[8, 2, 8, 1], &[8, 2, 16, 1]] {
            assert!(Request::decode(invalid).is_none());
        }
    }
}
