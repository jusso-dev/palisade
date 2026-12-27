//! SCM-hosted versioned local IPC (`\\.\pipe\palisade.agent.v1`, #56, #220).
//! All privileged evidence is observed by the service.

use palisade_proto::local::{AccessTier, CallerIdentity, IpcTamperLevel, Outcome};
use std::{
    collections::VecDeque, fs::File, io, os::windows::fs::OpenOptionsExt, sync::Arc, time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::NamedPipeServer,
    task::JoinSet,
    time::timeout,
};
use windows_sys::Win32::Security::{TokenElevation, TokenGroups, TokenUser};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

use super::{
    DispatchHooks, IPC_DRAIN_TIMEOUT, IpcRateLimit, IpcSlotGuard, IpcSlotPool, MAX_CONCURRENT_IPC,
    dispatch, empty, frame_error_reply,
};
use crate::{
    ffi::{Process, pipe, security},
    platform::nt::{Record, token_groups, token_user},
    policy_cache::builtin::signed_image,
    subsystem::{
        BoxFuture, Criticality, ReportSource, Subsystem, SubsystemContext, SubsystemError,
    },
};

/// Keep the verified installed CLI file immutable for the lifetime of the pin.
/// No client-selected path is opened or followed under the service identity.
struct CliPin {
    _file: File,
    native_name: String,
    locked_at: u64,
}

impl CliPin {
    fn load() -> Option<Self> {
        let service = std::env::current_exe().ok()?;
        let cli = service.with_file_name("pal.exe");
        let open = |path| {
            File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
                .ok()
        };
        let service = open(service)?;
        let file = open(cli)?;
        let locked_at = pipe::now();
        let (_, publisher) = signed_image(&service, true)?;
        let (_, signer) = signed_image(&file, true)?;
        let native_name = palisade_fileid::win::paths::native_name(&file).ok()?;
        (signer == publisher).then_some(Self {
            _file: file,
            native_name,
            locked_at,
        })
    }
}

/// Queries the connecting process's primary token SID and preliminary
/// privilege tier immediately at accept, BEFORE reading any bytes from the
/// pipe, so per-SID rate limits and tiered slot caps apply before an
/// unprivileged caller can occupy a handler slot or stall on `read_request`.
///
/// Request authorization still uses [`pipe::caller`] after `read_request` to
/// enforce full pipe-client impersonation and session verification.
fn precheck_peer(process: &pipe::ClientProcess) -> io::Result<(String, AccessTier)> {
    let proc = Process::open(process.pid)?;
    if proc.has_exited()? || proc.creation_time()? != process.created {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let token = proc.token()?;
    let user_rec = token.information(TokenUser)?;
    let sid = token_user(Record::new(&user_rec.bytes, user_rec.base)).map_err(io::Error::other)?;
    let tier = if sid == "S-1-5-18" {
        AccessTier::System
    } else {
        let elevated = token.dword(TokenElevation)? != 0;
        let groups_rec = token.information(TokenGroups)?;
        let groups = token_groups(Record::new(&groups_rec.bytes, groups_rec.base))
            .map_err(io::Error::other)?;
        let is_admin = groups
            .iter()
            .any(|g| !g.deny_only && g.sid == "S-1-5-32-544");
        if elevated && is_admin {
            AccessTier::Admin
        } else {
            AccessTier::Interactive
        }
    };
    Ok((sid, tier))
}

fn active_signed_policy_settings(
    active: &crate::policy_cache::Active,
) -> Option<crate::settings::PolicySettings> {
    use palisade_proto::policy_bundle::select::Load;
    matches!(
        active.load(),
        Load::Active { signed: true, .. } | Load::Previous(_)
    )
    .then(|| {
        let snapshot = active.policy();
        crate::settings::PolicySettings::from_policy(&snapshot.policy().document().policy.settings)
    })
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    mut server: NamedPipeServer,
    process: Arc<pipe::ClientProcess>,
    signed_cli: bool,
    predates_listener: bool,
    prechecked_sid: String,
    _slot: IpcSlotGuard,
    report: Option<ReportSource>,
    diagnostics: Arc<Diagnostics>,
) -> io::Result<()> {
    let request = match super::read_request(&mut server).await? {
        Ok(req) => req,
        Err(err) => {
            let reply = frame_error_reply(&err);
            if let Some(data) = reply.payload()
                && let Ok(size) = u32::try_from(data.len())
            {
                let _ = server.write_u32_le(size).await;
                let _ = server.write_all(&data).await;
            }
            return Ok(());
        }
    };
    let peer = pipe::caller(&server, &process)?;
    let tier = if peer.system {
        AccessTier::System
    } else if peer.admin {
        AccessTier::Admin
    } else {
        AccessTier::Interactive
    };
    let reply = if peer.sid == prechecked_sid {
        let caller = CallerIdentity {
            tier,
            signed_caller: signed_cli,
            predates_listener,
        };
        let guard = diagnostics.guard.as_deref();
        let cache = &diagnostics.cache;
        let hooks = DispatchHooks {
            report: Box::new(move || report.and_then(|r| r())),
            config_show: Box::new(move |caller_tier| {
                let loaded = crate::config::load(None).map_err(|_| Outcome::Unavailable)?;
                let active = cache.current();
                let policy = active_signed_policy_settings(&active);
                let unlocked = guard
                    .is_some_and(|g| g.allows(palisade_proto::pki::unlock::Operation::Maintenance));
                crate::admin::config_text_checked(
                    &loaded,
                    policy.as_ref(),
                    caller_tier,
                    unlocked,
                    |k| std::env::var(k).ok(),
                )
                .map_err(|_| Outcome::Denied)
            }),
            unlock: Box::new(|op, token| {
                tokio::task::block_in_place(|| {
                    super::mutation::redeem_ipc_unlock(op, token, guard, |now| {
                        diagnostics.enrollment(now)
                    })
                })
            }),
            set_tamper_level: Box::new(move |level, reason| {
                let Some(g) = guard else {
                    return Err(Outcome::Unavailable);
                };
                let target = match level {
                    IpcTamperLevel::Off => palisade_policy::model::TamperLevel::Off,
                    IpcTamperLevel::Minimal => palisade_policy::model::TamperLevel::Minimal,
                    IpcTamperLevel::Moderate => palisade_policy::model::TamperLevel::Moderate,
                    IpcTamperLevel::Strong => palisade_policy::model::TamperLevel::Strong,
                };
                tracing::warn!(
                    level = target.as_str(),
                    reason,
                    "IPC requested tamper level change"
                );
                let (_, reboot_required) = g.set_level(target);
                Ok(if reboot_required {
                    "level_changed reboot_required".into()
                } else {
                    "level_changed".into()
                })
            }),
            collect_diagnostics: Box::new(|| Ok("available".into())),
            authorize_mutation: Box::new(|req, caller, code| {
                // DPAPI, durable redemption and password hashing are blocking operations.
                tokio::task::block_in_place(|| {
                    super::mutation::authorize(req, caller, code, guard, |now| {
                        diagnostics.enrollment(now)
                    })
                })
            }),
            admin_action: Box::new(|req| {
                let mut rt = diagnostics.runtime.clone();
                if rt.data_dir.is_none() {
                    rt.data_dir = crate::health::data_dir(|k| std::env::var(k).ok());
                }
                if rt.policy_cache.is_none() {
                    rt.policy_cache = Some(Arc::clone(&diagnostics.cache));
                }
                tokio::task::block_in_place(|| super::handle_admin_action_with_runtime(req, &rt))
            }),
            audit: Box::new(|record| {
                diagnostics.runtime.record_audit(record);
            }),
        };
        dispatch(&request, caller, hooks)
    } else {
        empty(Outcome::Denied)
    };
    let data = reply.payload().ok_or(io::ErrorKind::InvalidData)?;
    let size = u32::try_from(data.len()).map_err(io::Error::other)?;
    server.write_u32_le(size).await?;
    server.write_all(&data).await?;
    // Overlapped writes may be buffered. Keep the instance alive briefly until
    // the client consumes the frame and closes, bounded by IPC_DRAIN_TIMEOUT so
    // a stalled client cannot pin a handler slot.
    let _ = timeout(IPC_DRAIN_TIMEOUT, server.read_u8()).await;
    Ok(())
}

pub(crate) struct Diagnostics {
    cache: Arc<crate::policy_cache::PolicyCache>,
    guard: Option<Arc<crate::tamper::Guard>>,
    runtime: super::AdminRuntime,
}

impl Diagnostics {
    pub(crate) fn new(
        guard: Option<Arc<crate::tamper::Guard>>,
        cache: Arc<crate::policy_cache::PolicyCache>,
    ) -> Self {
        Self {
            guard,
            runtime: super::AdminRuntime {
                policy_cache: Some(Arc::clone(&cache)),
                ..super::AdminRuntime::default()
            },
            cache,
        }
    }

    pub(crate) fn with_runtime(mut self, mut runtime: super::AdminRuntime) -> Self {
        if runtime.policy_cache.is_none() {
            runtime.policy_cache = Some(Arc::clone(&self.cache));
        }
        self.runtime = runtime;
        self
    }

    fn enrollment(
        &self,
        now: palisade_proto::events::Timestamp,
    ) -> Option<(
        crate::tamper::redeem::Device,
        Option<palisade_proto::pki::daily_code::DeviceSecret>,
        crate::tamper::redeem::BreakGlassPolicy,
    )> {
        let dir = crate::comms::data_dir(|k| std::env::var(k).ok()).ok()?;
        let store = crate::comms::identity::IdentityStore::new(
            &dir,
            Box::new(crate::policy_cache::protect::Dpapi),
        );
        let identity = store.load().ok()??;
        let (device, secret) =
            crate::tamper::unlock_cli::device_with_secret(&identity, now).ok()?;
        let policy = super::mutation::local_policy(
            &self.cache.current(),
            device.tenant,
            device.device,
            identity.group,
            now.max(device.trust.issued_at()),
        );
        Some((device, secret, policy))
    }
}

impl Subsystem for Diagnostics {
    fn name(&self) -> &'static str {
        "ipc"
    }
    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }
    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let err = |e| SubsystemError::new(format!("diagnostic pipe: {e}"));
            security::allow_interactive_process_query().map_err(err)?;
            let mut listener = security::diagnostic_pipe(true).map_err(err)?;
            let pin = tokio::task::spawn_blocking(CliPin::load)
                .await
                .map_err(|_| SubsystemError::new("could not measure installed CLI"))?;
            let limits = IpcRateLimit::default();
            let slots = Arc::new(IpcSlotPool::default());
            let mut recent: VecDeque<Arc<pipe::ClientProcess>> = VecDeque::new();
            let mut clients = JoinSet::new();
            ctx.set_ready();
            loop {
                tokio::select! {
                    biased;
                    _ = ctx.stopped() => return Ok(()),
                    _ = clients.join_next(), if !clients.is_empty() => {}
                    result = listener.connect(), if clients.len() < MAX_CONCURRENT_IPC => {
                        // Take the observed process handle before creating the next
                        // listener. A handle retained across those two instances
                        // prevents PID reuse, even during a clock adjustment.
                        let peer = result.as_ref().ok().and_then(|()| pipe::connect(&listener).ok()).map(Arc::new);
                        let next = security::diagnostic_pipe(false).map_err(err)?;
                        let active = std::mem::replace(&mut listener, next);
                        if let Err(e) = result {
                            if matches!(e.raw_os_error(), Some(109 | 232 | 233)) { continue; }
                            return Err(err(e));
                        }
                        let Some(process) = peer else { continue };
                        let Ok((pre_sid, pre_tier)) = precheck_peer(&process) else {
                            continue;
                        };
                        let Some(slot_guard) = slots.try_acquire(pre_tier) else {
                            continue;
                        };
                        if !limits.admit(pre_tier, &pre_sid) {
                            continue;
                        }
                        let signed_cli = pin.as_ref().is_some_and(|p|
                            process.image == p.native_name && process.created > p.locked_at
                        );
                        let known = recent.iter().any(|p| p.pid == process.pid && p.created == process.created);
                        if signed_cli && !known {
                            if recent.len() == 8 { recent.pop_front(); }
                            recent.push_back(process.clone());
                        }
                        let handler = serve(
                            active,
                            process,
                            signed_cli,
                            known,
                            pre_sid,
                            slot_guard,
                            ctx.report_source(),
                            self.clone(),
                        );
                        clients.spawn(timeout(Duration::from_secs(3), handler));
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::local::Request;
    use std::io::{Read, Write};
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};

    #[tokio::test]
    async fn real_connected_peer_is_identified_and_unsigned_diagnostic_denied() {
        let name = format!(r"\\.\pipe\palisade-ipc-test-{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&name)
            .unwrap();
        let client = tokio::task::spawn_blocking(move || {
            let mut file = File::options()
                .access_mode(0x0010_0003)
                .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                .open(name)
                .unwrap();
            let frame = Request::Subsystems.encode_frame().unwrap();
            file.write_all(&frame).unwrap();
            let mut header = [0; 4];
            file.read_exact(&mut header).unwrap();
            let len = u32::from_le_bytes(header) as usize;
            assert!(len <= palisade_proto::local::MAX_FRAME);
            let mut payload = vec![0; len];
            file.read_exact(&mut payload).unwrap();
            payload
        });
        server.connect().await.unwrap();
        let peer = pipe::connect(&server).unwrap();
        assert_eq!(peer.pid, std::process::id());
        assert!(peer.created > 0 && !peer.image.is_empty());
        let (pre_sid, pre_tier) = precheck_peer(&peer).unwrap();
        let slots = Arc::new(IpcSlotPool::default());
        let slot_guard = slots.try_acquire(pre_tier).unwrap();
        timeout(
            Duration::from_secs(5),
            serve(
                server,
                Arc::new(peer),
                false,
                false,
                pre_sid,
                slot_guard,
                None,
                Arc::new(Diagnostics::new(
                    None,
                    Arc::new(crate::policy_cache::PolicyCache::unenrolled(
                        Default::default(),
                        Arc::new(crate::policy_cache::BoundedSink::default()),
                    )),
                )),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            client.await.unwrap(),
            empty(Outcome::Denied).payload().unwrap()
        );
    }
}
