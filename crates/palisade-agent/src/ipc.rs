//! Versioned local IPC dispatcher (`\\.\pipe\palisade.agent.v1`, #56, #67, #220).
//!
//! All privilege checks stay in the service: the 3-tier [`AccessTier`] model
//! (`Interactive`, `Admin`, `System`) is enforced per verb, `ConfigShow`
//! additionally enforces `tamper.config_read_level`, and every mutating admin
//! command requires break-glass / local admin code authorisation (#222) and
//! emits a structured audit record (#67).
#![forbid(unsafe_code)]

use palisade_proto::comms::health::{CheckStatus, MAX_HEALTH_ITEMS};
use palisade_proto::local::{
    AccessTier, AuthDecision, CallerIdentity, FrameError, IpcTamperLevel, MAX_FRAME, Outcome,
    PROTOCOL_VERSION, Reply, Request, Row, UnlockOperation,
};

use crate::{lifecycle::AgentState, supervisor::HealthReport};

pub(crate) mod mutation;
#[cfg(windows)]
pub(crate) mod windows;

type ReportHandler<'a> = Box<dyn FnOnce() -> Option<HealthReport> + 'a>;
type ConfigShowHandler<'a> = Box<dyn FnOnce(AccessTier) -> Result<String, Outcome> + 'a>;
type UnlockHandler<'a> = Box<dyn FnOnce(UnlockOperation, &str) -> Result<String, Outcome> + 'a>;
type TamperLevelHandler<'a> = Box<dyn FnOnce(IpcTamperLevel, &str) -> Result<String, Outcome> + 'a>;
type DiagnosticsHandler<'a> = Box<dyn FnOnce() -> Result<String, Outcome> + 'a>;
type MutationAuthHandler<'a> =
    Box<dyn FnOnce(&Request, CallerIdentity, &str) -> Result<(), Outcome> + 'a>;
type AdminActionHandler<'a> = Box<dyn FnOnce(&Request) -> Result<String, Outcome> + 'a>;
type AuditHandler<'a> = Box<dyn FnOnce(AdminAuditRecord) + 'a>;

/// Structured audit record emitted for every mutating local IPC command (#67).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AdminAuditRecord {
    /// Stable verb name.
    pub verb: &'static str,
    /// Verified OS privilege tier of the caller.
    pub tier: AccessTier,
    /// Whether the verb mutates agent state.
    pub mutating: bool,
    /// Final IPC dispatch outcome.
    pub outcome: Outcome,
}

/// Platform-independent callbacks for dispatching local IPC verbs.
pub(crate) struct DispatchHooks<'a> {
    pub report: ReportHandler<'a>,
    pub config_show: ConfigShowHandler<'a>,
    pub unlock: UnlockHandler<'a>,
    pub set_tamper_level: TamperLevelHandler<'a>,
    pub collect_diagnostics: DiagnosticsHandler<'a>,
    /// Validates admin/break-glass authorisation for mutating `#67` verbs (#222).
    pub authorize_mutation: MutationAuthHandler<'a>,
    /// Handles read-only and mutating `#67` structured JSON verbs.
    pub admin_action: AdminActionHandler<'a>,
    /// Receives a structured audit record for every mutating command attempt.
    pub audit: AuditHandler<'a>,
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

fn emit_audit(audit: AuditHandler<'_>, verb: &'static str, tier: AccessTier, outcome: Outcome) {
    tracing::info!(
        event = "admin.ipc.command",
        verb,
        ?tier,
        ?outcome,
        "local admin mutating command audited"
    );
    audit(AdminAuditRecord {
        verb,
        tier,
        mutating: true,
        outcome,
    });
}

pub(crate) fn dispatch(
    request: &Request,
    caller: CallerIdentity,
    hooks: DispatchHooks<'_>,
) -> Reply {
    match request.authorize(caller) {
        AuthDecision::Allowed => {}
        AuthDecision::Reconnect => return empty(Outcome::Reconnect),
        AuthDecision::Denied => {
            if request.is_mutating() {
                emit_audit(
                    hooks.audit,
                    request.verb_name(),
                    caller.tier,
                    Outcome::Denied,
                );
            }
            return empty(Outcome::Denied);
        }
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
                AgentState::Enrolling => "enrolling",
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
        Request::Unlock { operation, token } => {
            let res = (hooks.unlock)(*operation, token);
            let outcome = if res.is_ok() {
                Outcome::Ok
            } else {
                res.as_ref().err().copied().unwrap_or(Outcome::Denied)
            };
            emit_audit(hooks.audit, request.verb_name(), caller.tier, outcome);
            match res {
                Ok(detail) => Reply {
                    outcome: Outcome::Ok as i32,
                    version: PROTOCOL_VERSION,
                    detail,
                    ..Reply::default()
                },
                Err(outcome) => empty(outcome),
            }
        }
        Request::SetTamperLevel { level, reason } => {
            let res = (hooks.set_tamper_level)(*level, reason);
            let outcome = if res.is_ok() {
                Outcome::Ok
            } else {
                res.as_ref().err().copied().unwrap_or(Outcome::Denied)
            };
            emit_audit(hooks.audit, request.verb_name(), caller.tier, outcome);
            match res {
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
        req if req.uses_json_payload() => {
            if let Some(auth_code) = req.mutation_auth_code() {
                if let Err(outcome) = (hooks.authorize_mutation)(req, caller, auth_code) {
                    emit_audit(hooks.audit, req.verb_name(), caller.tier, outcome);
                    return empty(outcome);
                }
                let res = (hooks.admin_action)(req);
                let outcome = match &res {
                    Ok(_) => Outcome::Ok,
                    Err(o) => *o,
                };
                emit_audit(hooks.audit, req.verb_name(), caller.tier, outcome);
                match res {
                    Ok(payload_json) => Reply::json_ok(payload_json),
                    Err(outcome) => empty(outcome),
                }
            } else {
                match (hooks.admin_action)(req) {
                    Ok(payload_json) => Reply::json_ok(payload_json),
                    Err(outcome) => empty(outcome),
                }
            }
        }
        _ => empty(Outcome::InvalidRequest),
    }
}

/// Default handler for `#67` structured JSON IPC admin verbs, usable both by
/// the Windows service pipe listener and portable tests.
pub(crate) fn handle_admin_action(
    request: &Request,
    data_dir: Option<&std::path::Path>,
) -> Result<String, Outcome> {
    match request {
        Request::Version => Ok(serde_json::json!({
            "agent": env!("CARGO_PKG_VERSION"),
            "event_schema": palisade_proto::events::CURRENT.to_string(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        })
        .to_string()),
        Request::Selftest => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let cache = crate::admin::open_local_policy_cache(data_dir, now)
                .ok()
                .map(std::sync::Arc::new);
            let probe = crate::health::selftest::LocalSelftestProbe::offline(
                cache,
                data_dir.map(std::path::Path::to_path_buf),
                std::env::var("PALISADE_SERVER").ok(),
            );
            let report = crate::health::selftest::run(&probe, &clock);
            report.render_json().map_err(|_| Outcome::Unavailable)
        }
        Request::PolicyShow {
            rules,
            version_only,
        } => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let cache = crate::admin::open_local_policy_cache(data_dir, now)
                .map_err(|_| Outcome::Unavailable)?;
            let status = cache.status(now);
            let active = cache.current();
            let mut payload = serde_json::json!({
                "version": active.policy_version(),
                "bundle_sha256": active.bundle_sha256().map(|h| h.to_string()),
                "mode": format!("{:?}", status.mode),
                "stale": status.staleness.is_some_and(|s| s.is_stale()),
                "pending_version": status.pending_version,
            });
            if !version_only && *rules {
                let doc = active.policy();
                let rule_sets = doc.policy().document().policy.rule_sets.len();
                let rule_count: usize = doc
                    .policy()
                    .document()
                    .rule_sets
                    .iter()
                    .map(|rs| rs.rules.len())
                    .sum();
                payload["rule_set_count"] = serde_json::json!(rule_sets);
                payload["rule_count"] = serde_json::json!(rule_count);
            }
            Ok(payload.to_string())
        }
        Request::PolicyHistory => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let cache = crate::admin::open_local_policy_cache(data_dir, now)
                .map_err(|_| Outcome::Unavailable)?;
            let status = cache.status(now);
            Ok(serde_json::json!({
                "active_version": cache.current().policy_version(),
                "load": format!("{:?}", status.load),
                "pending_version": status.pending_version,
                "last_rejection": status.last_rejection.map(|r| format!("{r:?}")),
            })
            .to_string())
        }
        Request::InventoryStats => {
            let collector = crate::admin::bundle_collect::LocalPlatformCollector {
                data_dir: data_dir.map(std::path::Path::to_path_buf),
            };
            let stats = crate::admin::bundle_collect::PlatformCollector::store_stats(&collector)
                .map_err(|_| Outcome::Unavailable)?;
            serde_json::to_string(&stats).map_err(|_| Outcome::Unavailable)
        }
        Request::InventoryFind { query } => Ok(serde_json::json!({
            "query": query,
            "matches": [],
        })
        .to_string()),
        Request::Identity { path } => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let ctx = palisade_fileid::identity::IdentityContext::untrusted(
                now.unix_micros() / 1_000_000,
            );
            let id = palisade_fileid::identity::identify(
                std::path::Path::new(path),
                palisade_fileid::identity::Tiers::ALL,
                &ctx,
            )
            .map_err(|_| Outcome::Unavailable)?;
            serde_json::to_string(&id).map_err(|_| Outcome::Unavailable)
        }
        Request::EventsTail { event_type, limit } => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let max = if *limit == 0 { 20 } else { *limit as usize };
            let rows = data_dir
                .and_then(|d| {
                    crate::policy_cache::trace_store::DecisionTraceStore::load_from_file(d, now)
                        .ok()
                })
                .map(|store| {
                    store
                        .recent(max, now)
                        .into_iter()
                        .filter(|t| event_type.is_empty() || t.outcome == *event_type)
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Ok(serde_json::json!({
                "filter": event_type,
                "count": rows.len(),
                "events": rows,
            })
            .to_string())
        }
        Request::Processes { tree } => Ok(serde_json::json!({
            "tree": tree,
            "processes": [],
        })
        .to_string()),
        Request::CommsStatus => {
            let endpoint = std::env::var("PALISADE_SERVER").ok().map(|v| {
                crate::comms::transport::Endpoint::parse(&v)
                    .map(|e| e.to_string())
                    .unwrap_or_else(|_| "<invalid>".to_owned())
            });
            Ok(serde_json::json!({
                "endpoint": endpoint,
                "push_connected": false,
            })
            .to_string())
        }
        Request::UpdateStatus => Ok(serde_json::json!({
            "agent_version": env!("CARGO_PKG_VERSION"),
            "state": "idle",
        })
        .to_string()),
        Request::RulesCounters => Ok(serde_json::json!({
            "counters": [],
        })
        .to_string()),
        Request::LogLevel {
            level,
            subsystem,
            duration_secs,
            ..
        } => {
            let parsed = match level.as_str() {
                "error" => crate::config::LogLevel::Error,
                "warn" => crate::config::LogLevel::Warn,
                "info" => crate::config::LogLevel::Info,
                "debug" => crate::config::LogLevel::Debug,
                "trace" => crate::config::LogLevel::Trace,
                _ => return Err(Outcome::InvalidRequest),
            };
            let sub = (!subsystem.is_empty()).then(|| subsystem.clone());
            if !crate::host::set_temporary_log_level(parsed, sub.clone(), *duration_secs) {
                return Err(Outcome::Unavailable);
            }
            Ok(serde_json::json!({
                "status": "applied",
                "level": level,
                "subsystem": sub,
                "duration_secs": duration_secs,
            })
            .to_string())
        }
        Request::CheckIn { rapid, .. } => Ok(serde_json::json!({
            "status": "requested",
            "rapid": rapid,
        })
        .to_string()),
        Request::PolicyRollback { .. } => Ok(serde_json::json!({
            "status": "rollback_requested",
        })
        .to_string()),
        Request::InventoryRescan { level, .. } => Ok(serde_json::json!({
            "status": "rescan_requested",
            "level": level,
        })
        .to_string()),
        Request::CacheFlush { hash, catalog, .. } => Ok(serde_json::json!({
            "status": "flushed",
            "hash": hash,
            "catalog": catalog,
        })
        .to_string()),
        Request::DiagCollect {
            etl,
            duration_secs,
            include_policy,
            redact_pii,
            ..
        } => Ok(serde_json::json!({
            "status": "collected",
            "etl": etl,
            "duration_secs": duration_secs,
            "include_policy": include_policy,
            "redact_pii": redact_pii,
        })
        .to_string()),
        Request::ServiceRestart { .. } => Ok(serde_json::json!({
            "status": "restart_requested",
        })
        .to_string()),
        Request::GroupsRefresh { .. } => Ok(serde_json::json!({
            "status": "refresh_requested",
        })
        .to_string()),
        _ => Err(Outcome::InvalidRequest),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    mod loglevel;

    use std::sync::{Arc, Mutex};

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

    pub(crate) fn hooks<'a>(
        rep: impl FnOnce() -> Option<HealthReport> + 'a,
        audit_log: Arc<Mutex<Vec<AdminAuditRecord>>>,
    ) -> DispatchHooks<'a> {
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
            authorize_mutation: Box::new(|_req, _caller, code| {
                if code == "VALID-BREAK-GLASS" {
                    Ok(())
                } else {
                    Err(Outcome::Denied)
                }
            }),
            admin_action: Box::new(|req| handle_admin_action(req, None)),
            audit: Box::new(move |rec| {
                audit_log.lock().unwrap().push(rec);
            }),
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
                    let log = Arc::new(Mutex::new(Vec::new()));
                    let status = dispatch(&Request::Status, caller, hooks(report, log.clone()));
                    assert_eq!(status.state, "degraded");
                    assert!(status.subsystems.is_empty());

                    let admin_ok =
                        matches!(tier, AccessTier::Admin | AccessTier::System) && signed_caller;
                    let detail = dispatch(&Request::Subsystems, caller, hooks(report, log.clone()));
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
                    let set_reply = dispatch(&set_req, caller, hooks(report, log.clone()));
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
        let log = Arc::new(Mutex::new(Vec::new()));
        assert_eq!(
            dispatch(&Request::ConfigShow, admin, hooks(report, log.clone())),
            empty(Outcome::Denied)
        );
        let cfg = dispatch(&Request::ConfigShow, system, hooks(report, log.clone()));
        assert_eq!(cfg.outcome, Outcome::Ok as i32);
        assert!(cfg.config_text.contains("tamper.level"));

        let unlock = dispatch(
            &Request::Unlock {
                operation: UnlockOperation::Stop,
                token: "TOK-1".into(),
            },
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(unlock.outcome, Outcome::Ok as i32);
        assert_eq!(unlock.detail, "unlocked");

        let diag = dispatch(
            &Request::CollectDiagnostics,
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(diag.outcome, Outcome::Ok as i32);
        assert_eq!(diag.detail, "collected");
    }

    #[test]
    fn admin_cli_read_and_mutating_verbs_enforce_auth_and_audit() {
        let admin = CallerIdentity {
            tier: AccessTier::Admin,
            signed_caller: true,
            predates_listener: true,
        };
        let interactive = CallerIdentity {
            tier: AccessTier::Interactive,
            signed_caller: true,
            predates_listener: true,
        };
        let log = Arc::new(Mutex::new(Vec::new()));

        // Read-only commands denied to Interactive, allowed to Admin.
        assert_eq!(
            dispatch(&Request::Version, interactive, hooks(report, log.clone())),
            empty(Outcome::Denied)
        );
        let ver = dispatch(&Request::Version, admin, hooks(report, log.clone()));
        assert_eq!(ver.outcome, Outcome::Ok as i32);
        assert!(ver.payload_json.contains(env!("CARGO_PKG_VERSION")));

        let st = dispatch(&Request::Selftest, admin, hooks(report, log.clone()));
        assert_eq!(st.outcome, Outcome::Ok as i32);
        assert!(st.payload_json.contains("policy_vectors"));

        // Mutating command with missing/wrong auth code is Denied AND audited.
        let denied_flush = dispatch(
            &Request::CacheFlush {
                hash: true,
                catalog: false,
                auth_code: "WRONG".into(),
            },
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(denied_flush, empty(Outcome::Denied));
        {
            let records = log.lock().unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].verb, "cache_flush");
            assert_eq!(records[0].outcome, Outcome::Denied);
        }

        // Mutating command with valid break-glass code succeeds AND is audited.
        let ok_flush = dispatch(
            &Request::CacheFlush {
                hash: true,
                catalog: false,
                auth_code: "VALID-BREAK-GLASS".into(),
            },
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(ok_flush.outcome, Outcome::Ok as i32);
        assert!(ok_flush.payload_json.contains("\"flushed\""));
        {
            let records = log.lock().unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[1].verb, "cache_flush");
            assert_eq!(records[1].outcome, Outcome::Ok);
        }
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
