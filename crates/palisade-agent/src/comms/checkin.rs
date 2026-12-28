//! The check-in loop (#62): heartbeat, backoff, and delivery of signed
//! trust sets and policy bundles.
//!
//! Each round posts a [`CheckIn`] over mTLS, then:
//!
//! - when the server's trust version is newer, fetches the signed trust set
//!   and accepts it only through [`TrustAnchor::accept`] (signed by the
//!   pinned root or a current trust key, newer, not from the future), then
//!   persists it before publishing it to [`SharedTrust`] or reporting adoption;
//! - when the server names a policy version or bundle hash that differs
//!   from what runs, fetches the signed envelope and hands it to
//!   [`PolicyCache::activate`], which verifies the signature against the
//!   trust set and applies anti-rollback. The transport is never trusted
//!   for either (ADR 0015).
//!
//! - runs the file repository (#64): handles the reply's commands, then
//!   negotiates and uploads waiting identities ([`super::repo`]). A failure
//!   there is logged and retried next round; it never fails the check-in.
//!
//! The next round is the server's interval with ±20% jitter, so a fleet
//! does not synchronise. Failures back off exponentially with jitter, from
//! 1 s up to four check-in intervals (#62). A `Retry-After` from the server
//! is honoured. A device the server no longer recognises
//! (`device_rejected`) stops checking in and reports unhealthy; re-enrolment
//! needs an administrator.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use palisade_fileid::authenticode::CertSummary;
use palisade_policy::model::{CommsSettings, MeteredPolicy};
use palisade_proto::comms::commands::{
    CommandAck, CommandAckBatch, CommandAckStatus, CommandAction, CommandBatch, CommandPayload,
    CommandReplayCache, MAX_COMMANDS_BODY, PATH_COMMANDS, PATH_COMMANDS_ACK,
};
use palisade_proto::comms::{
    self, Base64, CheckIn, CheckInResponse, DEFAULT_CHECKIN_INTERVAL_S, ErrorCode, HealthSummary,
    MAX_UNLOCK_REVOCATIONS, RenewPayload, RenewRequest, RenewResponse,
};
use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
use palisade_proto::pki::unlock::ReleaseCommand;
use palisade_proto::pki::{Rejection, SkewTolerance, TrustAnchor, spki_sha256};
use palisade_proto::policy_bundle::select::Load;

use super::inventory::{ClientInventoryTransport, InventorySync};
use super::key_provider::{
    DeviceKeyProvider, HardwareKeyHandle, PersistedKeyMaterial, allocate_tpm_key_name,
};
use super::network::{NetworkLocation, NetworkMonitor};
use super::repo::{ClientTransport, FileAccess, RepoSync};
use super::tls::SharedClientIdentity;
use super::transport::{Client, TransportError};
use crate::mode::ModeController;
use crate::policy_cache::{Activated, PolicyCache, SharedTrust};
use crate::tamper::Guard;

/// What one round did.
#[derive(Debug, PartialEq, Eq)]
pub enum Round {
    /// The check-in succeeded. Wait this long before the next.
    Ok {
        /// The server's interval, before jitter.
        interval: Duration,
        /// The server's time, for skew detection.
        server_time: Timestamp,
        /// Whether a new trust set was accepted.
        trust_updated: bool,
        /// Whether a new policy was activated.
        policy_updated: bool,
    },
    /// Try again after this delay.
    Retry {
        /// Why.
        reason: String,
        /// The server's `Retry-After`, if any.
        after: Option<Duration>,
    },
    /// The server no longer accepts this device: stop.
    Rejected,
}

/// Stores a newly accepted trust set envelope.
pub type TrustSink = Box<dyn FnMut(&[u8], Timestamp) -> std::io::Result<()> + Send + Sync>;

/// Persists a newly renewed device certificate chain and rotated key material
/// (software PKCS#8 or hardware TPM 2.0 handle).
pub type RenewSink =
    Box<dyn Fn(&[Vec<u8>], &PersistedKeyMaterial) -> std::io::Result<()> + Send + Sync>;

/// Notified with the authenticated server timestamp on every check-in reply.
pub type ServerTimeSink = Box<dyn Fn(Timestamp) + Send + Sync>;

/// Persists the signed command replay cache whenever a verified command is
/// recorded (#62). Returning `Err` aborts execution of that command so a
/// command is never run without durable replay protection.
pub type ReplaySaveSink =
    Box<dyn Fn(&CommandReplayCache, Timestamp) -> Result<(), String> + Send + Sync>;

/// Notified when prolonged-offline status changes (`Some(elapsed)` when
/// exceeding `comms.offline_threshold_s`, `None` after a successful check-in).
pub type OfflineChangeSink = Box<dyn Fn(Option<Duration>) + Send + Sync>;

/// Notified for each cryptographically verified signed server command (#62).
pub type CommandSink = Box<dyn Fn(&CommandPayload) + Send + Sync>;

/// A downloaded policy envelope waiting for its configured `policy_apply_window`.
#[derive(Clone, Debug)]
pub(super) struct DeferredPolicy {
    pub(super) version: u64,
    pub(super) bundle_hash: Option<Sha256Hex>,
    pub(super) envelope: Vec<u8>,
}

/// Retention horizon added to server time for revoked unlock token nonces
/// (31 days in microseconds, exceeding the 30-day maximum unlock lifetime).
const REVOKED_NONCE_RETENTION_MICROS: i64 = 31 * 86_400 * 1_000_000;

/// Returns `true` when `now` has reached two-thirds of the leaf certificate's
/// validity lifetime (`not_before + 2 * (not_after - not_before) / 3`), or
/// when the certificate's validity window is non-positive (#223, #224).
#[must_use]
pub fn needs_renewal(leaf_der: &[u8], now: Timestamp) -> bool {
    let Ok(summary) = CertSummary::from_der(leaf_der) else {
        return false;
    };
    let lifetime = summary.not_after.saturating_sub(summary.not_before);
    if lifetime <= 0 {
        return true;
    }
    let now_secs = now.unix_micros().div_euclid(1_000_000);
    let threshold = summary
        .not_before
        .saturating_add(lifetime.saturating_mul(2) / 3);
    now_secs >= threshold
}

/// What the loop needs from the rest of the agent.
pub struct CheckInContext {
    /// The mTLS client for the check-in endpoint.
    pub client: Client,
    /// The trust anchor: the pinned root and the current trust set.
    pub anchor: TrustAnchor,
    /// The trust set the policy cache verifies against.
    pub trust: SharedTrust,
    /// The policy cache, if the agent runs one for this identity.
    pub cache: Option<Arc<PolicyCache>>,
    /// Called with each newly accepted trust set's envelope, to store it.
    pub on_trust: TrustSink,
    /// Source of OS build and network facts for this check-in session.
    pub(super) environment: Box<dyn palisade_core::platform::Environment + Send + Sync>,
    /// Whether the last authenticated server time exceeded the five-minute skew threshold.
    pub(super) clock_skew: bool,
    /// Reconnect persistent streams after a device certificate changes.
    pub(super) certificate_generation: u64,
    /// The agent's start, for `uptime_s`.
    pub started: std::time::Instant,
    /// The mode controller (#69): its report goes in each check-in, and
    /// each authenticated reply anchors its trusted time.
    pub mode: Option<Arc<ModeController>>,
    /// The file repository client (#64), if the agent runs one.
    pub repo: Option<RepoSync<Box<dyn FileAccess>>>,
    /// Signed repository commands deferred until `sync_repo` runs after
    /// `sync_policy`, `paused` gating, and `repo.policy` refresh.
    pub(super) pending_repo_commands: Vec<palisade_proto::comms::repo::Command>,
    /// Full per-device file inventory uploader (#480), if enabled.
    pub inventory: Option<InventorySync>,
    /// Queued on-demand `PullInventory` request received while the background
    /// inventory worker was busy (#60).
    pub(super) pending_inventory_pull: Option<Option<String>>,
    /// The service keeps scheduled inventory batches off its heartbeat loop.
    pub(super) inventory_worker: Option<tokio::task::JoinSet<InventorySync>>,
    /// Last background identity upload round; explicit requests bypass this timer.
    pub(super) last_identity_sync: Option<tokio::time::Instant>,
    /// Last inventory upload round.
    pub(super) last_inventory_sync: Option<tokio::time::Instant>,
    /// Last periodic per-rule hit-count report upload (#40, #63).
    pub(super) last_hits_sync: Option<tokio::time::Instant>,
    /// Whether the connection is metered now (#62 caps): only server
    /// requests are uploaded then.
    pub metered: fn() -> bool,
    /// The health detail to report (#67). Without it, or when it returns
    /// `None`, the check-in reports `healthy` with no detail.
    pub health: Option<crate::health::HealthSource>,
    /// The enrolled device ID, used to verify renewed certificates, release
    /// commands and signed server commands (#62, #222).
    pub device_id: Option<HostId>,
    /// The enrolled tenant ID, used to verify signed release and server commands (#62, #222).
    pub tenant_id: Option<TenantId>,
    /// Portable network monitor for location classification and interface-change hooks (#62).
    pub network_monitor: Option<Arc<dyn NetworkMonitor>>,
    /// Replay protection cache for signed server commands (#62).
    pub command_replay: CommandReplayCache,
    /// Persists [`Self::command_replay`] across restarts (#62).
    pub on_replay_save: Option<ReplaySaveSink>,
    /// Notified when prolonged offline threshold is exceeded or cleared (#62).
    pub on_offline_change: Option<OfflineChangeSink>,
    /// Optional observer invoked for each verified signed server command (#62).
    pub on_command: Option<CommandSink>,
    /// Optional observer invoked when the gRPC push stream opens or closes (#67).
    pub on_push_state: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    /// Optional observer invoked with the active server endpoint after each check-in (#67).
    pub on_endpoint_change: Option<Arc<dyn Fn(String) + Send + Sync>>,
    /// Optional observer invoked with the current timestamp after a successful server round (#67).
    pub on_round_success: Option<Arc<dyn Fn(Timestamp) + Send + Sync>>,
    /// Cached hardware facts (hardware UUID, serial, MACs) reported on check-in (#57, #223).
    pub hardware_facts: super::DeviceHardwareFacts,
    /// Monotonic instant of the most recent successful authenticated check-in (#62).
    pub(super) last_successful_checkin: Option<std::time::Instant>,
    pub(super) deferred_policy: Option<DeferredPolicy>,
    pub(super) pending_emergency_refresh: bool,
    pub(super) pending_rapid_duration_s: Option<u32>,
    pub(super) pending_force_checkin: bool,
    /// Forces an immediate device certificate/key rotation on the next renewal pass (#62).
    pub(super) force_renew: bool,
    /// The currently active leaf certificate DER bytes, checked for 2/3-lifetime
    /// renewal (#223, #224).
    pub current_leaf_der: Option<Vec<u8>>,
    /// Hot-swappable TLS client identity updated after certificate renewal.
    pub client_cert: Option<SharedClientIdentity>,
    pub(super) pending_key: Option<Arc<PersistedKeyMaterial>>,
    /// Strategy for provisioning, reloading, and deleting device keys during
    /// certificate renewal (#223).
    pub(super) key_provider: Arc<dyn DeviceKeyProvider>,
    /// Currently active hardware key container handle, deleted only after a
    /// replacement identity is durably committed.
    pub(super) current_hardware_handle: Option<HardwareKeyHandle>,
    pub(super) renewal_store: Arc<super::IdentityStore>,
    /// Persists renewed certificate chains and rotated keys into sealed storage.
    pub on_renewed: Option<RenewSink>,
    /// Break-glass tamper guard (#220, #222): anchored to authenticated server
    /// time and fed server-revoked unlock nonces on each check-in.
    pub guard: Option<Arc<Guard>>,
    /// Optional hook receiving authenticated server time on each check-in.
    pub on_server_time: Option<ServerTimeSink>,
    /// Unlock-token revocation nonces applied locally and awaiting confirmation
    /// to the server on the next check-in (#222).
    pub pending_revocation_acks: Vec<[u8; 16]>,
    /// Remote CLI lockout reset ID applied locally and awaiting confirmation on
    /// the next check-in (#222 mechanism D).
    pub pending_cli_lockout_reset_ack: Option<Uuid7>,
    /// Signed device-release nonce applied locally and awaiting confirmation on
    /// the next check-in (#222 `uninstall.allow_without_token_when_unmanaged`).
    pub pending_release_nonce_ack: Option<[u8; 16]>,
    /// Last redacted full [`palisade_proto::comms::health::HealthDetail`] and
    /// monotonic version acknowledged by the server, enabling delta-only
    /// health check-ins (#67).
    pub(super) last_health_sent: Option<(u64, palisade_proto::comms::health::HealthDetail)>,
    /// One successful authenticated reply authorizes one extended report.
    pub(super) class_modes: bool,
    /// Set when the server asks for a full health resync (`CheckInResponse::resync_health`).
    pub(super) force_full_health: bool,
    /// Detects installed Windows Server roles to report on check-in (#68).
    pub role_detector: Arc<dyn crate::profile::ServerRoleDetector>,
    /// Agent self-update coordinator (#66): processes check-in `UpdateOffer`s,
    /// applies signed `update.*` policy settings, and reports `UpdateReport`s.
    pub update: Option<crate::update::UpdateManager>,
}

/// Whether the primary connection is cellular, which is the only metered
/// kind the platform reports. Anything unknown counts as not metered: the
/// caps are about cost, not safety.
#[must_use]
pub fn cellular() -> bool {
    use palisade_core::platform::{ConnectionType, Environment as _};
    matches!(
        crate::platform::StdEnvironment::default().connection_type(),
        Ok(ConnectionType::Cellular)
    )
}

impl std::fmt::Debug for CheckInContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckInContext")
            .field("client", &self.client)
            .field("trust_version", &self.anchor.trust_version())
            .finish_non_exhaustive()
    }
}

impl CheckInContext {
    pub(super) fn settings(&self) -> Option<CommsSettings> {
        let current = self.cache.as_ref()?.current();
        if matches!(
            current.load(),
            Load::Active { signed: true, .. } | Load::Previous(_)
        ) {
            current
                .policy()
                .policy()
                .document()
                .policy
                .settings
                .comms
                .clone()
        } else {
            None
        }
    }

    pub(super) fn update_settings(&self) -> Option<palisade_policy::model::UpdateSettings> {
        let current = self.cache.as_ref()?.current();
        if matches!(
            current.load(),
            Load::Active { signed: true, .. } | Load::Previous(_)
        ) {
            current
                .policy()
                .policy()
                .document()
                .policy
                .settings
                .update
                .clone()
        } else {
            None
        }
    }

    /// Returns the device's current classified network location (#62).
    #[must_use]
    pub fn network_location(&self) -> NetworkLocation {
        self.network_monitor
            .as_ref()
            .map_or(NetworkLocation::Unknown, |m| m.location())
    }

    /// Returns whether the current link should be treated as metered.
    #[must_use]
    pub fn is_metered(&self) -> bool {
        self.network_monitor
            .as_ref()
            .is_some_and(|m| m.location().is_metered())
            || (self.metered)()
    }

    /// Returns the policy version currently deferred by `policy_apply_window`, if any.
    #[must_use]
    pub fn deferred_policy_version(&self) -> Option<u64> {
        self.deferred_policy.as_ref().map(|d| d.version)
    }

    pub(super) fn configure_uploads(&self) -> (Option<CommsSettings>, bool) {
        let settings = self.settings();
        #[cfg(windows)]
        self.client
            .set_pac(settings.as_ref().and_then(|s| s.pac_url.clone()));
        self.client.configure_timers(
            settings.as_ref().map_or(900, |s| s.grpc_retry_interval_s),
            settings.as_ref().map_or(30, |s| s.event_upload_interval_s),
        );
        self.client
            .configure_routes(settings.as_ref().map_or(&[], |s| s.endpoints.as_slice()));
        let paused = settings.as_ref().is_some_and(|s| {
            s.heartbeat_only || (s.on_metered != MeteredPolicy::Normal && self.is_metered())
        });
        self.client
            .configure_uploads(settings.as_ref().map_or(0, |s| s.max_upload_kbps), paused);
        (settings, paused)
    }

    /// Collects pending unlock-token revocation confirmations from both the
    /// durable tamper guard store (surviving restarts) and the in-memory queue.
    fn pending_revocations_to_send(&self) -> Vec<[u8; 16]> {
        let mut out = Vec::new();
        if let Some(guard) = &self.guard
            && let Ok(persisted) = guard.pending_revocation_acks()
        {
            for nonce in persisted {
                if !out.contains(&nonce) && out.len() < MAX_UNLOCK_REVOCATIONS {
                    out.push(nonce);
                }
            }
        }
        for &nonce in &self.pending_revocation_acks {
            if !out.contains(&nonce) && out.len() < MAX_UNLOCK_REVOCATIONS {
                out.push(nonce);
            }
        }
        out
    }

    fn policy_allows_unmanaged_uninstall(&self) -> bool {
        let Some(cache) = self.cache.as_ref() else {
            return false;
        };
        let current = cache.current();
        if !matches!(
            current.load(),
            Load::Active { signed: true, .. } | Load::Previous(_)
        ) {
            return false;
        }
        current
            .policy()
            .policy()
            .document()
            .policy
            .settings
            .uninstall
            .as_ref()
            .is_some_and(|u| u.allow_without_token_when_unmanaged)
    }

    #[cfg(windows)]
    fn reconcile_arp_hide_uninstall(&self) {
        let Some(cache) = self.cache.as_ref() else {
            return;
        };
        let current = cache.current();
        if !matches!(
            current.load(),
            Load::Active { signed: true, .. } | Load::Previous(_)
        ) {
            return;
        }
        let hide = current
            .policy()
            .policy()
            .document()
            .policy
            .settings
            .ui
            .as_ref()
            .is_some_and(|u| u.hide_uninstall);
        if let Err(e) =
            crate::tamper::arp::apply_hide_uninstall(&crate::tamper::arp::WindowsArpRegistry, hide)
        {
            tracing::warn!(
                error = %e,
                hide_uninstall = hide,
                "could not update Add/Remove Programs uninstall visibility"
            );
        }
    }

    fn report(
        &self,
        now: Timestamp,
        minimal: bool,
        paused: bool,
        sent_revocations: &[[u8; 16]],
    ) -> Option<(
        CheckIn,
        Option<(u64, palisade_proto::comms::health::HealthDetail)>,
    )> {
        use palisade_proto::events::IpAddress;
        let ips = if minimal {
            Vec::new()
        } else {
            let mut ips: Vec<_> = self
                .environment
                .addresses()
                .unwrap_or_default()
                .into_iter()
                .map(|a| a.addr)
                .collect();
            ips.sort_unstable();
            ips.dedup();
            ips.into_iter()
                .take(comms::MAX_ADDRESSES)
                .map(IpAddress)
                .collect()
        };
        let snapshot = self.cache.as_ref().map(|c| c.status_and_active(now));
        let mode = self.mode.as_ref().and_then(|controller| match &snapshot {
            Some((_, active)) => controller.checkin_report(active, self.class_modes),
            None => controller.report(),
        });
        let cache = snapshot.map(|(status, _)| status);
        let (policy_version, bundle_hash) = match cache.as_ref().map(|s| s.load) {
            Some(Load::Active { bundle, .. } | Load::Previous(bundle)) => {
                (Some(bundle.version), Some(bundle.sha256))
            }
            _ => (None, None),
        };
        let detail = self.health.as_ref().and_then(|h| h());
        let health = detail
            .as_ref()
            .map_or(HealthSummary::Healthy, |d| d.summary());
        let health = if self.clock_skew && health == HealthSummary::Healthy {
            HealthSummary::Degraded
        } else {
            health
        };
        let confirmed_unlock_revocations = BoundedVec::new(
            sent_revocations
                .iter()
                .take(MAX_UNLOCK_REVOCATIONS)
                .filter_map(|n| Base64::new(n.to_vec()).ok())
                .collect(),
        )
        .unwrap_or_default();
        let confirmed_release_nonce = self
            .pending_release_nonce_ack
            .and_then(|n| Base64::new(n.to_vec()).ok());
        // Keep reporting the coarse health even if redaction failed.
        // Raw subsystem messages never leave the agent on either transport.
        let redacted_detail = detail.filter(|_| !minimal).and_then(|d| {
            crate::admin::health_redactor()
                .ok()
                .map(|r| crate::admin::redact_health_detail(r, &d))
        });
        let (wire_detail, health_version, health_delta, next_health_state) = match redacted_detail {
            Some(current) => match (&self.last_health_sent, self.force_full_health) {
                (Some((prev_ver, prev_detail)), false) => {
                    let delta = prev_detail.diff(&current, *prev_ver);
                    let next_ver = delta.version;
                    (None, None, Some(delta), Some((next_ver, current)))
                }
                (prev, _) => {
                    let next_ver = prev.as_ref().map_or(1, |(v, _)| v.saturating_add(1));
                    (
                        Some(current.clone()),
                        Some(next_ver),
                        None,
                        Some((next_ver, current)),
                    )
                }
            },
            None => (None, None, None, None),
        };
        let check_in = CheckIn {
            agent_version: Text::new(env!("CARGO_PKG_VERSION")).ok()?,
            os_build: self
                .environment
                .os_version()
                .ok()
                .and_then(|os| Text::new(os.to_string()).ok()),
            uptime_s: self.started.elapsed().as_secs(),
            policy_version,
            bundle_hash,
            signature_mode: self.cache.as_ref().and_then(|c| c.signature_mode()),
            policy_status: cache
                .filter(|_| !minimal)
                .map(|s| comms::LocalPolicyStatus {
                    pending_version: s.pending_version,
                    last_rejection: s.last_rejection,
                    stale: s.staleness.is_some_and(|v| v.is_stale()),
                    sections: s.sections.map(|v| {
                        use palisade_proto::events::Sha256Hex;
                        comms::PolicySectionHashes {
                            document: Sha256Hex::from_bytes(v.document),
                            libraries: Sha256Hex::from_bytes(v.libraries),
                            source_revisions: Sha256Hex::from_bytes(v.source_revisions),
                            metadata_digest: Sha256Hex::from_bytes(v.metadata_digest),
                        }
                    }),
                }),
            trust_version: self.anchor.trust_version(),
            health,
            ips: BoundedVec::new(ips).ok()?,
            mode,
            identity_room: if paused {
                Some(0)
            } else {
                self.repo.as_ref().map(RepoSync::identity_room)
            },
            detail: wire_detail,
            health_version,
            health_delta,
            confirmed_unlock_revocations,
            arch: self
                .update
                .as_ref()
                .and_then(crate::update::UpdateManager::arch),
            update_report: self
                .update
                .as_ref()
                .and_then(crate::update::UpdateManager::pending_report),
            smbios_uuid: self.hardware_facts.smbios_uuid.clone(),
            macs: self.hardware_facts.macs.clone(),
            confirmed_cli_lockout_reset: self.pending_cli_lockout_reset_ack,
            confirmed_release_nonce,
            server_roles: if minimal {
                BoundedVec::default()
            } else {
                BoundedVec::new(
                    self.role_detector
                        .detect_roles()
                        .into_iter()
                        .take(comms::MAX_SERVER_ROLES)
                        .collect(),
                )
                .unwrap_or_default()
            },
        };
        Some((check_in, next_health_state))
    }

    /// Returns the elapsed offline duration if the agent has gone without a
    /// successful check-in longer than `comms.offline_threshold_s` (#62).
    #[must_use]
    pub fn offline_exceeded(&self) -> Option<Duration> {
        let threshold_s = self.settings().map_or(86_400, |s| s.offline_threshold_s);
        let since = self.last_successful_checkin.unwrap_or(self.started);
        let elapsed = since.elapsed();
        (elapsed >= Duration::from_secs(u64::from(threshold_s))).then_some(elapsed)
    }

    /// Runs one check-in round at trusted time `now`.
    pub async fn round(&mut self, now: Timestamp) -> Round {
        if let Some(done) = self
            .inventory_worker
            .as_mut()
            .and_then(tokio::task::JoinSet::try_join_next)
        {
            match done {
                Ok(mut inventory) => {
                    if let Some(prefix) = self.pending_inventory_pull.take() {
                        inventory.request_pull(prefix);
                    }
                    self.inventory = Some(inventory);
                }
                Err(error) => tracing::error!(%error, "inventory worker stopped"),
            }
        }
        let (settings, paused) = self.configure_uploads();
        // A lost reply or failed install leaves the predecessor on disk. Its
        // only remaining permission may be to recover the issued chain.
        let recovery = if self.pending_key.is_some() {
            match self.renew(now).await {
                Err(Round::Rejected) => return Round::Rejected,
                Err(retry) => Some(retry),
                Ok(()) => None,
            }
        } else {
            None
        };
        let minimal = settings.as_ref().is_some_and(|s| {
            s.heartbeat_only || (s.on_metered == MeteredPolicy::HeartbeatOnly && paused)
        });
        let sent_revocations = self.pending_revocations_to_send();
        let sent_lockout_reset = self.pending_cli_lockout_reset_ack;
        let sent_release_nonce = self.pending_release_nonce_ack;
        let sent_update_report = self
            .update
            .as_ref()
            .and_then(crate::update::UpdateManager::pending_report);
        let Some((report_msg, next_health_state)) =
            self.report(now, minimal, paused, &sent_revocations)
        else {
            return Round::Retry {
                reason: "the check-in report could not be built".to_owned(),
                after: None,
            };
        };
        let Ok(body) = serde_json::to_vec(&report_msg) else {
            return Round::Retry {
                reason: "the check-in report could not be built".to_owned(),
                after: None,
            };
        };
        // A failed round may have encountered a downgraded or alternate server.
        // The next round uses the legacy body until a successful reply opts in again.
        self.class_modes = false;
        let response = match self
            .client
            .request(
                "POST",
                comms::PATH_CHECKIN,
                Some(&body),
                comms::MAX_CHECKIN_BODY,
            )
            .await
        {
            Ok(r) => r,
            Err(TransportError::PinMismatch) => {
                tracing::error!(event = "transport.pin_mismatch", endpoint = %self.client.endpoint(), "the server's certificate chain does not end in a pinned CA; possible interception");
                return Round::Retry {
                    reason: TransportError::PinMismatch.to_string(),
                    after: None,
                };
            }
            Err(e) => {
                return Round::Retry {
                    reason: e.to_string(),
                    after: None,
                };
            }
        };
        if response.status != 200 {
            // If the first renewal never reached the issuer, our current
            // certificate can still check in while renewal is unavailable.
            // If it was retired, keep retrying the interrupted installation.
            return recovery
                .unwrap_or_else(|| refused(response.status, &response.body, response.retry_after));
        }
        let Ok(reply) = serde_json::from_slice::<CheckInResponse>(&response.body) else {
            return Round::Retry {
                reason: "the check-in reply is malformed".to_owned(),
                after: None,
            };
        };
        self.class_modes = response.class_modes;
        self.last_successful_checkin = Some(std::time::Instant::now());
        let offer_time = self
            .update
            .as_ref()
            .map(|update| update.offer_time(reply.server_time));
        let skew = now.unix_micros().abs_diff(reply.server_time.unix_micros());
        if skew > 300_000_000 && !self.clock_skew {
            tracing::warn!(
                event = "comms.clock_skew",
                skew_seconds = skew / 1_000_000,
                "agent and authenticated server clocks differ by over five minutes"
            );
        }
        self.clock_skew = skew > 300_000_000;
        if !sent_revocations.is_empty() {
            self.pending_revocation_acks
                .retain(|n| !sent_revocations.contains(n));
            if let Some(guard) = &self.guard
                && let Err(e) = guard.ack_revocations(&sent_revocations)
            {
                tracing::warn!(error = %e, "could not clear confirmed unlock revocation acks");
            }
        }
        if sent_lockout_reset.is_some() && self.pending_cli_lockout_reset_ack == sent_lockout_reset
        {
            self.pending_cli_lockout_reset_ack = None;
        }
        if sent_release_nonce.is_some() && self.pending_release_nonce_ack == sent_release_nonce {
            self.pending_release_nonce_ack = None;
        }
        if let Some(health_state) = next_health_state {
            self.last_health_sent = Some(health_state);
            self.force_full_health = false;
        }
        if reply.resync_health {
            self.force_full_health = true;
        }
        // The reply came over mTLS from the pinned server (ADR 0015), so its
        // time anchors trusted time (ADR 0018).
        if let Some(mode) = &self.mode {
            mode.anchor(reply.server_time);
        }
        if let Some(guard) = &self.guard {
            if let Err(e) = guard.anchor(reply.server_time.unix_micros()) {
                tracing::warn!(error = %e, "could not anchor tamper guard floor to server time");
            }
            let _ = guard.check_clock_skew(300);
            let nonces: Vec<[u8; 16]> = reply
                .revoked_unlock_nonces
                .iter()
                .filter_map(|b| <[u8; 16]>::try_from(b.as_bytes()).ok())
                .collect();
            if !nonces.is_empty() {
                let retain_until = reply
                    .server_time
                    .unix_micros()
                    .saturating_add(REVOKED_NONCE_RETENTION_MICROS);
                match guard.revoke_nonces(&nonces, retain_until) {
                    Ok(applied) => {
                        for n in applied {
                            if !self.pending_revocation_acks.contains(&n)
                                && self.pending_revocation_acks.len() < MAX_UNLOCK_REVOCATIONS
                            {
                                self.pending_revocation_acks.push(n);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "could not persist unlock token revocations");
                    }
                }
            }
            if let Some(reset_id) = reply.cli_lockout_reset_id {
                match guard.clear_cli_lockout(reset_id) {
                    Ok(_) => {
                        self.pending_cli_lockout_reset_ack = Some(reset_id);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "could not persist remote CLI lockout reset");
                    }
                }
            }
        }
        if let Some(sink) = &self.on_server_time {
            sink(reply.server_time);
        }
        let trust_updated = self.sync_trust(&reply, now).await;
        let (_, signed_repo_commands) = self.sync_commands_with_repo(now).await;
        let policy_updated = self.sync_policy(&reply, now).await;
        #[cfg(windows)]
        if policy_updated {
            self.reconcile_arp_hide_uninstall();
        }
        if let (Some(guard), Some(raw_release), Some(tenant), Some(device)) = (
            self.guard.as_ref(),
            reply.release_command.as_ref(),
            self.tenant_id,
            self.device_id,
        ) {
            match ReleaseCommand::decode(raw_release.as_bytes()) {
                Ok(cmd) => {
                    let allow_unmanaged = self.policy_allows_unmanaged_uninstall();
                    let dev = crate::tamper::redeem::Device {
                        tenant,
                        device,
                        trust: (**self.trust.load()).clone(),
                    };
                    match guard.apply_release_command(
                        &cmd,
                        &dev,
                        allow_unmanaged,
                        reply.server_time,
                    ) {
                        Ok(nonce) => {
                            self.pending_release_nonce_ack = Some(nonce);
                            tracing::info!(
                                event = "tamper.device_released",
                                allow_unmanaged,
                                "verified signed device release command"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                event = "tamper.release_rejected",
                                error = %e,
                                "signed device release command rejected"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        event = "tamper.release_malformed",
                        error = %e,
                        "malformed device release command ignored"
                    );
                }
            }
        }
        let (settings, paused) = self.configure_uploads();
        let mut all_repo_commands = Vec::with_capacity(
            reply.commands.len() + self.pending_repo_commands.len() + signed_repo_commands.len(),
        );
        all_repo_commands.extend_from_slice(reply.commands.as_slice());
        all_repo_commands.append(&mut self.pending_repo_commands);
        all_repo_commands.extend(signed_repo_commands);
        // Dispatch server-requested `PullInventory` commands (#60).
        for cmd in &all_repo_commands {
            if let palisade_proto::comms::repo::Command::PullInventory { path_prefix, .. } = cmd {
                let prefix = path_prefix.as_ref().map(|p| p.as_str().to_owned());
                if let Some(inv) = self.inventory.as_mut() {
                    inv.request_pull(prefix);
                } else {
                    self.pending_inventory_pull = Some(prefix);
                }
            }
        }
        let pull_pending = self
            .inventory
            .as_ref()
            .is_some_and(InventorySync::has_pending_pull);
        let update_settings = self.update_settings();
        if let Some(mut update) = self.update.take() {
            update.on_checkin_succeeded(reply.server_time, sent_update_report.as_ref());
            if self.cache.is_some() {
                update.apply_policy(update_settings.as_ref());
            }
            if !paused && let (Some(offer), Some(time)) = (&reply.update_offer, offer_time) {
                let transport = crate::update::ClientUpdateTransport(self.client.clone());
                let pointer = self.trust.load().update_root();
                update
                    .handle_offer_at(offer, &transport, pointer, &time)
                    .await;
            }
            self.update = Some(update);
        }
        if !paused {
            let identity_due = due(
                self.last_identity_sync,
                settings.as_ref().map(|s| s.identity_upload_interval_s),
            );
            self.sync_repo(&all_repo_commands, identity_due).await;
            if identity_due {
                self.last_identity_sync = Some(tokio::time::Instant::now());
            }
            if self.inventory.is_some()
                && (pull_pending
                    || due(
                        self.last_inventory_sync,
                        settings.as_ref().map(|s| s.inventory_upload_interval_s),
                    ))
            {
                self.sync_inventory(now).await;
                self.last_inventory_sync = Some(tokio::time::Instant::now());
            }
            let _ = self.sync_hits(now, false).await;
        } else {
            if !all_repo_commands.is_empty() {
                // A server can have delivered commands before this round applied a
                // new signed policy. Keep them on its existing retry paths after
                // refreshing `repo.policy` and with uploads paused on the transport.
                self.sync_repo(&all_repo_commands, false).await;
            }
            if pull_pending {
                self.sync_inventory(now).await;
                self.last_inventory_sync = Some(tokio::time::Instant::now());
            }
        }
        if recovery.is_none() {
            let _ = self.maybe_renew(reply.server_time).await;
        }
        Round::Ok {
            interval: Duration::from_secs(u64::from(
                settings.map_or_else(|| reply.interval_s(), |s| s.checkin_interval_s),
            )),
            server_time: reply.server_time,
            trust_updated,
            policy_updated,
        }
    }

    /// Renews the device certificate via `POST /v1/renew` once two-thirds of
    /// its validity period has elapsed (#223, #224). Returns `true` if a new
    /// certificate was issued and activated.
    pub async fn maybe_renew(&mut self, now: Timestamp) -> bool {
        if !self.force_renew
            && self.pending_key.is_none()
            && !self
                .current_leaf_der
                .as_ref()
                .is_some_and(|leaf| needs_renewal(leaf, now))
        {
            return false;
        }
        match self.renew(now).await {
            Ok(()) => {
                self.force_renew = false;
                true
            }
            Err(outcome) => {
                tracing::warn!(?outcome, "certificate renewal failed");
                false
            }
        }
    }

    async fn renew(&mut self, now: Timestamp) -> Result<(), Round> {
        let retry = |message: &str| Round::Retry {
            reason: message.to_owned(),
            after: None,
        };
        let shared_cert = self
            .client_cert
            .as_ref()
            .ok_or_else(|| retry("missing TLS identity"))?;
        let on_renewed = self
            .on_renewed
            .as_ref()
            .ok_or_else(|| retry("missing identity store"))?;
        let (new_key, material) = match &self.pending_key {
            Some(pending) => (
                self.key_provider.load(pending).map_err(|e| retry(&e))?,
                Arc::clone(pending),
            ),
            None => {
                let key_name = allocate_tpm_key_name().map_err(|e| retry(&e))?;
                let provisioned = self
                    .key_provider
                    .generate(&key_name)
                    .map_err(|e| retry(&e))?;
                if let Err(e) = self.renewal_store.stage_renewal(&provisioned.material) {
                    if let Some(handle) = provisioned.material.hardware_handle() {
                        let _ = self.key_provider.delete(handle);
                    }
                    return Err(retry(&e.to_string()));
                }
                let pending = Arc::new(provisioned.material);
                self.pending_key = Some(Arc::clone(&pending));
                (provisioned.key, pending)
            }
        };
        let mut nonce = vec![0u8; 32];
        super::tls::provider()
            .secure_random
            .fill(&mut nonce)
            .map_err(|_| retry("secure random source failed during certificate renewal"))?;
        let public_key = Base64::new(new_key.public_key().spki_der().to_vec())
            .map_err(|_| retry("replacement public key too large"))?;
        let nonce_b64 = Base64::new(nonce).map_err(|_| retry("renewal nonce too large"))?;
        let payload = RenewPayload {
            public_key,
            key_protection: new_key.key_protection(),
            nonce: nonce_b64,
            created_at: now,
        };
        let request =
            RenewRequest::sign(&payload, new_key.as_ref()).map_err(|e| retry(&e.to_string()))?;
        let body = serde_json::to_vec(&request).map_err(|e| retry(&e.to_string()))?;
        let response = self
            .client
            .request(
                "POST",
                comms::PATH_RENEW,
                Some(&body),
                comms::MAX_ENROL_RESPONSE,
            )
            .await
            .map_err(|e| retry(&e.to_string()))?;
        if response.status != 200 {
            return Err(refused(
                response.status,
                &response.body,
                response.retry_after,
            ));
        }
        let reply: RenewResponse = serde_json::from_slice(&response.body)
            .map_err(|_| retry("malformed certificate renewal reply"))?;
        let new_leaf = reply
            .chain
            .iter()
            .next()
            .ok_or_else(|| retry("empty renewed certificate chain"))?;
        let summary = CertSummary::from_der(new_leaf.as_bytes())
            .map_err(|_| retry("malformed renewed device certificate"))?;
        let expected_key = spki_sha256(new_key.public_key().spki_der()).to_string();
        if summary.spki_sha256 != expected_key {
            return Err(retry(
                "renewed certificate does not certify the replacement device key",
            ));
        }
        if let Some(device_id) = self.device_id
            && summary.subject.common_name() != Some(device_id.0.to_string().as_str())
        {
            return Err(retry(
                "renewed certificate common name does not match this device ID",
            ));
        }
        let chain: Vec<Vec<u8>> = reply.chain.iter().map(|c| c.as_bytes().to_vec()).collect();
        on_renewed(&chain, &material)
            .map_err(|e| retry(&format!("cannot persist renewed certificate: {e}")))?;
        self.pending_key = None;
        let previous_handle = self.current_hardware_handle.take();
        let new_handle = material.hardware_handle().cloned();
        self.current_hardware_handle = new_handle.clone();
        let new_leaf_der = chain.first().cloned();
        let key_protection = new_key.key_protection();
        shared_cert.update_device(chain, new_key);
        self.current_leaf_der = new_leaf_der;
        self.certificate_generation = self.certificate_generation.saturating_add(1);
        if let Some(old_handle) = previous_handle
            && new_handle.as_ref().map(|h| h.key_name.as_str())
                != Some(old_handle.key_name.as_str())
            && let Err(error) = self.key_provider.delete(&old_handle)
        {
            tracing::warn!(
                key_name = %old_handle.key_name,
                %error,
                "could not delete superseded TPM device key after renewal"
            );
        }
        if let Some(trust_set) = reply.trust_set {
            self.install_trust(trust_set.as_bytes(), now);
        }
        tracing::info!(
            event = "device.cert_renewed",
            ?key_protection,
            "device certificate renewed and activated"
        );
        Ok(())
    }

    async fn sync_repo(
        &mut self,
        commands: &[palisade_proto::comms::repo::Command],
        scheduled: bool,
    ) {
        // Read the policy after activation, before new commands and resume attempts.
        // The previous bundle can predate a newly added privacy exclusion. Defer
        // binary retrieval until the active signed policy is available again.
        let signed = self.cache.as_ref().and_then(|cache| {
            let active = cache.current();
            matches!(active.load(), Load::Active { signed: true, .. }).then(|| active.policy())
        });
        let metered = self.is_metered();
        let Some(repo) = self.repo.as_mut() else {
            if !commands.is_empty() {
                tracing::warn!(
                    commands = commands.len(),
                    "the server sent commands this agent does not run"
                );
            }
            return;
        };
        let transport = ClientTransport(self.client.clone());
        repo.policy = super::repo::policy::FileUploadPolicy::from_signed(signed.as_deref());
        repo.handle(commands, &transport, std::time::Instant::now())
            .await;
        if !scheduled && commands.is_empty() {
            return;
        }
        match repo.sync(&transport, metered || !scheduled).await {
            Ok(r) if r.uploaded > 0 => tracing::info!(
                event = "repo.synced",
                negotiated = r.negotiated,
                uploaded = r.uploaded,
                rejected = r.rejected,
                "file identities uploaded"
            ),
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "file repository sync failed; retrying next round")
            }
        }
    }

    /// Uploads pending policy-change per-rule [`palisade_policy::lifecycle::counters::HitReport`]s
    /// and, once every `counter_report_hours` (default 24 hours; or immediately
    /// when `force` is `true`), the active policy's live hit counts to
    /// `POST /v1/hits` (#40, #63). Returns the number of reports accepted by
    /// the server.
    pub async fn sync_hits(&mut self, now: Timestamp, force: bool) -> usize {
        let Some(cache) = self.cache.clone() else {
            return 0;
        };
        let mut reports = cache.take_pending_hit_reports();
        let interval = cache.counter_report_interval();
        let now_instant = tokio::time::Instant::now();
        let periodic_due = match self.last_hits_sync {
            None => {
                if force {
                    true
                } else {
                    self.last_hits_sync = Some(now_instant);
                    false
                }
            }
            Some(prev) => force || now_instant.saturating_duration_since(prev) >= interval,
        };
        if periodic_due {
            if let Some(current) = cache.report_current_hits(now) {
                reports.push(current);
            }
            self.last_hits_sync = Some(now_instant);
        }
        if reports.is_empty() {
            return 0;
        }
        let mut uploaded = 0usize;
        let mut retry = Vec::new();
        for mut report in reports {
            let Ok(body) = serde_json::to_vec(&report) else {
                continue;
            };
            let upload = async |body: &[u8]| {
                self.client
                    .request("POST", comms::PATH_HITS, Some(body), comms::MAX_HITS_BODY)
                    .await
            };
            let mut result = upload(&body).await;
            // Older servers reject unknown JSON fields. Preserve their counter
            // ingestion without stripping the bundle binding from queued retries.
            if result.as_ref().is_ok_and(|r| r.status == 400)
                && let Some(hash) = report.bundle_hash.take()
            {
                if let Ok(legacy) = serde_json::to_vec(&report) {
                    result = upload(&legacy).await;
                }
                report.bundle_hash = Some(hash);
            }
            match result {
                Ok(resp) if resp.status == 200 => {
                    uploaded += 1;
                }
                Ok(resp) => {
                    tracing::warn!(
                        status = resp.status,
                        policy_id = %report.policy_id,
                        revision = report.revision,
                        "rule hit report upload refused; retrying next check-in"
                    );
                    retry.push(report);
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        policy_id = %report.policy_id,
                        revision = report.revision,
                        "rule hit report upload failed; retrying next check-in"
                    );
                    retry.push(report);
                }
            }
        }
        if !retry.is_empty() {
            cache.requeue_hit_reports(retry);
        }
        uploaded
    }

    async fn sync_inventory(&mut self, now: Timestamp) {
        let Some(mut inventory) = self.inventory.take() else {
            return;
        };
        let transport = ClientInventoryTransport(self.client.clone());
        let metered = self.is_metered();
        let job = async move {
            match inventory.sync(&transport, now, metered).await {
                Ok(r) if r.batches_sent > 0 => tracing::info!(
                    event = "inventory.synced",
                    batches = r.batches_sent,
                    entries = r.entries_sent,
                    complete = r.complete,
                    "device file inventory uploaded"
                ),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "device inventory upload failed; retrying next round")
                }
            }
            inventory
        };
        if let Some(worker) = &mut self.inventory_worker {
            worker.spawn(job);
        } else {
            self.inventory = Some(job.await);
        }
    }

    async fn sync_trust(&mut self, reply: &CheckInResponse, now: Timestamp) -> bool {
        if reply.trust_version <= self.anchor.trust_version() {
            return false;
        }
        let envelope = match self
            .client
            .request(
                "GET",
                comms::PATH_TRUST,
                None,
                palisade_proto::pki::trust_set::MAX_ENVELOPE_LEN,
            )
            .await
        {
            Ok(r) if r.status == 200 => r.body,
            Ok(r) => {
                tracing::warn!(status = r.status, "trust set fetch refused");
                return false;
            }
            Err(e) => {
                tracing::warn!(error = %e, "trust set fetch failed");
                return false;
            }
        };
        self.install_trust(&envelope, now)
    }

    fn install_trust(&mut self, envelope: &[u8], now: Timestamp) -> bool {
        let mut candidate = self.anchor.clone();
        match candidate.accept(envelope, now) {
            Ok(set) => {
                if let Err(e) = (self.on_trust)(envelope, now) {
                    tracing::warn!(error = %e, "could not persist the new trust set");
                    return false;
                }
                tracing::info!(
                    event = "trust.updated",
                    trust_version = set.trust_version(),
                    "new trust set accepted"
                );
                self.trust.store(Arc::new(set.clone()));
                self.anchor = candidate;
                true
            }
            // Renewal can return the already-installed manifest.
            Err(Rejection::NotNewer { current, offered }) if current == offered => false,
            Err(e) => {
                tracing::warn!(event = "trust.rejected", error = %e, "a trust set from the server was refused");
                false
            }
        }
    }

    /// Polls `GetCommands`, verifies every signed command envelope fail-closed
    /// against the pinned tenant trust set and replay cache, executes valid
    /// commands, and reports acknowledgements via `AckCommands` (#62).
    ///
    /// Any verified [`CommandAction::Repository`] commands are queued in
    /// `pending_repo_commands` so they are dispatched only inside `sync_repo`
    /// after `sync_policy`, `paused` gating, and `repo.policy` refresh.
    pub async fn sync_commands(&mut self, now: Timestamp) -> Vec<CommandAck> {
        let (acks, repo_commands) = self.sync_commands_with_repo(now).await;
        self.pending_repo_commands.extend(repo_commands);
        acks
    }

    async fn sync_commands_with_repo(
        &mut self,
        now: Timestamp,
    ) -> (Vec<CommandAck>, Vec<palisade_proto::comms::repo::Command>) {
        let (Some(tenant), Some(device)) = (self.tenant_id, self.device_id) else {
            return (Vec::new(), Vec::new());
        };
        let response = match self
            .client
            .request("GET", PATH_COMMANDS, None, MAX_COMMANDS_BODY)
            .await
        {
            Ok(r) if r.status == 200 => r,
            Ok(r) if matches!(r.status, 404 | 501) => return (Vec::new(), Vec::new()),
            Ok(r) => {
                tracing::warn!(status = r.status, "signed command fetch refused");
                return (Vec::new(), Vec::new());
            }
            Err(error) => {
                tracing::warn!(%error, "signed command fetch failed");
                return (Vec::new(), Vec::new());
            }
        };
        let Ok(batch) = serde_json::from_slice::<CommandBatch>(&response.body) else {
            tracing::warn!("signed command batch from server is malformed");
            return (Vec::new(), Vec::new());
        };
        if batch.commands.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let trust = self.trust.load_full();
        let mut acks = Vec::with_capacity(batch.commands.len());
        let mut repo_commands = Vec::new();
        for envelope in batch.commands.iter() {
            match envelope.verify(&trust, tenant, device, now, SkewTolerance::DEFAULT) {
                Ok(payload) => match self.command_replay.check_and_record(&payload, now) {
                    Ok(()) => {
                        if let Some(save) = &self.on_replay_save
                            && let Err(error) = save(&self.command_replay, now)
                        {
                            tracing::error!(
                                event = "comms.command.replay_persist_failed",
                                command_id = %payload.command_id,
                                %error,
                                "refusing to execute command because replay state could not be persisted"
                            );
                            acks.push(CommandAck {
                                command_id: payload.command_id,
                                status: CommandAckStatus::Failed,
                                acknowledged_at: now,
                                detail: Text::new("replay state persistence failed").ok(),
                            });
                            continue;
                        }
                        let mut status = CommandAckStatus::Executed;
                        match &payload.action {
                            CommandAction::ForceCheckIn | CommandAction::CollectDiagnostics => {
                                self.pending_force_checkin = true;
                            }
                            CommandAction::RotateCredentials => {
                                self.force_renew = true;
                                self.pending_force_checkin = true;
                            }
                            CommandAction::RefreshGroups
                            | CommandAction::ReEvaluateCerts
                            | CommandAction::Restart
                            | CommandAction::Update => {
                                self.pending_force_checkin = true;
                                if self.on_command.is_none() {
                                    status = CommandAckStatus::Accepted;
                                }
                            }
                            CommandAction::RescanInventory => {
                                if let Some(inv) = self.inventory.as_mut() {
                                    inv.request_pull(None);
                                } else {
                                    self.pending_inventory_pull = Some(None);
                                }
                            }
                            CommandAction::SetLogLevel { level, duration_s } => {
                                let parsed = match level.as_str() {
                                    "error" => Some(crate::config::LogLevel::Error),
                                    "warn" => Some(crate::config::LogLevel::Warn),
                                    "info" => Some(crate::config::LogLevel::Info),
                                    "debug" => Some(crate::config::LogLevel::Debug),
                                    "trace" => Some(crate::config::LogLevel::Trace),
                                    _ => None,
                                };
                                if let Some(lvl) = parsed {
                                    match duration_s {
                                        Some(secs) => {
                                            crate::host::set_temporary_log_level(lvl, None, *secs)
                                        }
                                        None => crate::host::set_log_level(lvl),
                                    };
                                    tracing::info!(
                                        event = "comms.command.set_log_level",
                                        level = level.as_str(),
                                        duration_s = ?duration_s,
                                        "applied signed set_log_level command"
                                    );
                                } else {
                                    status = CommandAckStatus::Failed;
                                }
                            }
                            CommandAction::RefreshPolicy { emergency } => {
                                if *emergency {
                                    self.pending_emergency_refresh = true;
                                }
                            }
                            CommandAction::EnterRapidCheckIn { duration_s } => {
                                self.pending_rapid_duration_s = Some(*duration_s);
                            }
                            CommandAction::Repository { command } => {
                                repo_commands.push(command.clone());
                            }
                        }
                        if let Some(sink) = &self.on_command {
                            sink(&payload);
                        }
                        tracing::info!(
                            event = "comms.command.executed",
                            command_id = %payload.command_id,
                            ?status,
                            "verified signed server command handled"
                        );
                        acks.push(CommandAck {
                            command_id: payload.command_id,
                            status,
                            acknowledged_at: now,
                            detail: None,
                        });
                    }
                    Err(rejection) => {
                        tracing::warn!(
                            event = "comms.command.rejected",
                            command_id = %payload.command_id,
                            reason = rejection.as_str(),
                            "signed server command rejected by replay protection"
                        );
                        acks.push(CommandAck {
                            command_id: payload.command_id,
                            status: CommandAckStatus::Rejected,
                            acknowledged_at: now,
                            detail: Text::new(rejection.as_str()).ok(),
                        });
                    }
                },
                Err(rejection) => {
                    tracing::warn!(
                        event = "comms.command.rejected",
                        reason = rejection.as_str(),
                        "signed server command failed verification"
                    );
                    if let Some(command_id) = envelope.unverified_command_id() {
                        acks.push(CommandAck {
                            command_id,
                            status: CommandAckStatus::Rejected,
                            acknowledged_at: now,
                            detail: Text::new(rejection.as_str()).ok(),
                        });
                    }
                }
            }
        }
        if !acks.is_empty()
            && let Ok(bounded) = BoundedVec::new(acks.clone())
            && let Ok(body) = serde_json::to_vec(&CommandAckBatch { acks: bounded })
            && let Err(error) = self
                .client
                .request("POST", PATH_COMMANDS_ACK, Some(&body), MAX_COMMANDS_BODY)
                .await
        {
            tracing::warn!(%error, "signed command acknowledgement failed");
        }
        (acks, repo_commands)
    }

    async fn sync_policy(&mut self, reply: &CheckInResponse, now: Timestamp) -> bool {
        let Some(cache) = self.cache.clone() else {
            return false;
        };
        cache.mark_advertised(reply.policy_version);
        let Some(want) = reply.policy_version else {
            return false;
        };
        let current = match cache.current().load() {
            Load::Active { bundle, .. } | Load::Previous(bundle) => Some(bundle),
            _ => None,
        };
        if current.is_some_and(|b| b.version == want && Some(b.sha256) == reply.bundle_hash) {
            self.deferred_policy = None;
            self.pending_emergency_refresh = false;
            cache.mark_current(now);
            return false;
        }
        let mut envelope = if let Some(deferred) = self
            .deferred_policy
            .as_ref()
            .filter(|d| d.version == want && d.bundle_hash == reply.bundle_hash)
        {
            deferred.envelope.clone()
        } else {
            let url = current.map_or_else(
                || comms::PATH_POLICY.to_owned(),
                |b| format!("{}?base={}", comms::PATH_POLICY, b.sha256),
            );
            let Some(fetched) = self.fetch_policy(&url).await else {
                return false;
            };
            fetched
        };
        use palisade_proto::policy_bundle::envelope::Kind;
        if envelope.get(1) == Some(&Kind::Delta.code()) {
            let worker = Arc::clone(&cache);
            let delta = envelope.clone();
            let result =
                tokio::task::spawn_blocking(move || worker.rebuild_from_delta(&delta)).await;
            match result {
                Ok(Ok(full)) => envelope = full,
                _ => {
                    // The local base changed between the check-in and fetch,
                    // or the delta did not reconstitute the signed target.
                    let Some(full) = self.fetch_policy(comms::PATH_POLICY).await else {
                        return false;
                    };
                    envelope = full;
                }
            }
        }
        // Honour `comms.policy_apply_window` for non-emergency updates once an
        // initial signed policy is already active. First policy activation and
        // emergency `RefreshPolicy` commands activate immediately.
        if current.is_some()
            && !self.pending_emergency_refresh
            && let Some(window) = self.settings().map(|s| s.policy_apply_window)
            && !window.is_default()
        {
            let jitter_seed = apply_window_seed(self.device_id, want);
            let now_secs = now.unix_micros().div_euclid(1_000_000);
            if !window.allows_apply(now_secs, jitter_seed) {
                tracing::info!(
                    event = "policy.deferred",
                    policy_version = want,
                    "policy update deferred until configured apply window"
                );
                self.deferred_policy = Some(DeferredPolicy {
                    version: want,
                    bundle_hash: reply.bundle_hash,
                    envelope,
                });
                return false;
            }
        }
        let result = tokio::task::spawn_blocking(move || cache.activate(&envelope, now)).await;
        match result {
            Ok(Ok(Activated::Activated(meta))) => {
                self.deferred_policy = None;
                self.pending_emergency_refresh = false;
                tracing::info!(policy_version = meta.version, "policy activated");
                true
            }
            Ok(Ok(Activated::AlreadyCurrent)) => {
                self.deferred_policy = None;
                self.pending_emergency_refresh = false;
                false
            }
            Ok(Err(e)) => {
                self.deferred_policy = None;
                tracing::warn!(error = %e, "a policy bundle from the server was not activated");
                false
            }
            Err(e) => {
                tracing::error!(error = %e, "policy activation panicked");
                false
            }
        }
    }
    async fn fetch_policy(&self, path: &str) -> Option<Vec<u8>> {
        match self
            .client
            .request("GET", path, None, MAX_POLICY_BYTES)
            .await
        {
            Ok(r) if r.status == 200 => Some(r.body),
            Ok(r) => {
                tracing::warn!(status = r.status, "policy fetch refused");
                None
            }
            Err(error) => {
                tracing::warn!(%error, "policy fetch failed");
                None
            }
        }
    }
}

/// The largest policy envelope fetched, in bytes: the bundle format's own
/// limit.
pub const MAX_POLICY_BYTES: usize = palisade_policy::bundle::BundleLimits::DEFAULT.max_bytes
    + palisade_proto::policy_bundle::envelope::MAX_OVERHEAD;

fn refused(status: u16, body: &[u8], retry_after: Option<u32>) -> Round {
    let code = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("code").cloned())
        .and_then(|c| serde_json::from_value::<ErrorCode>(c).ok());
    if code == Some(ErrorCode::DeviceRejected) {
        tracing::error!(
            event = "device.rejected",
            "the server no longer accepts this device; re-enrolment is needed"
        );
        return Round::Rejected;
    }
    Round::Retry {
        reason: format!("the server answered {status}"),
        after: retry_after.map(|s| Duration::from_secs(u64::from(s))),
    }
}

/// Deterministic per-device, per-version FNV-1a mix used to stagger
/// `policy_apply_window` jitter across a fleet.
fn apply_window_seed(device_id: Option<HostId>, version: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    if let Some(id) = device_id {
        for &b in id.0.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    for b in version.to_be_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn due(last: Option<tokio::time::Instant>, seconds: Option<u32>) -> bool {
    last.zip(seconds)
        .is_none_or(|(last, seconds)| last.elapsed() >= Duration::from_secs(u64::from(seconds)))
}

/// The delay after `failures` consecutive failures: 1 s doubling, capped at
/// four check-in intervals, then jittered to between half and all of it.
#[must_use]
pub fn backoff(failures: u32, interval: Duration, jitter: f64) -> Duration {
    let cap = interval.saturating_mul(4).max(Duration::from_secs(1));
    let base = Duration::from_secs(1u64 << failures.min(20)).min(cap);
    base.mul_f64(0.5 + 0.5 * jitter.clamp(0.0, 1.0))
}

/// Apply the configured symmetric jitter to one device interval.
#[must_use]
pub fn jittered(interval: Duration, jitter: f64, percent: u8) -> Duration {
    let fraction = f64::from(percent.min(100)) / 100.0;
    interval
        .mul_f64(1.0 + fraction * (2.0 * jitter.clamp(0.0, 1.0) - 1.0))
        .max(Duration::from_secs(1))
}

/// A uniform draw in `[0, 1)` from the OS secure random source, or 0.5 if
/// it fails.
#[must_use]
pub fn random_unit() -> f64 {
    let mut b = [0u8; 4];
    match super::tls::provider().secure_random.fill(&mut b) {
        Ok(()) => f64::from(u32::from_be_bytes(b)) / (f64::from(u32::MAX) + 1.0),
        Err(_) => 0.5,
    }
}

/// The shortest wait before a priority check-in (#67).
pub const MIN_NUDGE_GAP: Duration = Duration::from_secs(5);

/// The interval before the first reply arrives.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(DEFAULT_CHECKIN_INTERVAL_S as u64);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_a_cap_with_jitter() {
        let i = Duration::from_secs(60);
        assert_eq!(backoff(0, i, 1.0), Duration::from_secs(1));
        assert_eq!(backoff(3, i, 1.0), Duration::from_secs(8));
        assert_eq!(backoff(30, i, 1.0), Duration::from_secs(240));
        assert_eq!(backoff(30, i, 0.0), Duration::from_secs(120));
        assert_eq!(backoff(0, Duration::ZERO, 1.0), Duration::from_secs(1));
    }

    #[test]
    fn one_thousand_devices_spread_across_the_whole_heartbeat_window() {
        let mut bins = [0usize; 12];
        let mut seed = 0x6db7_132d_u32;
        for _ in 0..1000 {
            // Independent deterministic draws so the distribution check is reproducible.
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let u = f64::from(seed) / (f64::from(u32::MAX) + 1.0);
            let delay = jittered(Duration::from_secs(60), u, 20);
            let bin = usize::try_from((delay.as_secs() - 48) / 2).unwrap();
            *bins.get_mut(bin).unwrap() += 1;
        }
        assert!(
            bins.into_iter().all(|count| (45..120).contains(&count)),
            "{bins:?}"
        );
    }

    #[test]
    fn one_thousand_agent_multi_round_jitter_simulation_prevents_synchronisation_spikes() {
        // 1,000 agents all boot simultaneously at t = 0 with a 60 s interval
        // and 20% jitter. Over 5 consecutive rounds (300 s), check-ins across
        // each 10-second bucket after initial desynchronisation must remain
        // well distributed without a thundering-herd spike.
        const AGENTS: usize = 1_000;
        const INTERVAL: Duration = Duration::from_secs(60);
        const ROUNDS: usize = 5;

        let mut next_at = [0u64; AGENTS];
        let mut seed = 0x9e37_79b9_u64;
        let mut next_unit = || {
            // SplitMix64 deterministic PRNG for reproducible fleet simulation.
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            (z >> 11) as f64 / ((1u64 << 53) as f64)
        };

        let mut buckets = [0usize; 36]; // 10-second buckets covering 0..360 s
        for _round in 0..ROUNDS {
            for t in &mut next_at {
                let wait = jittered(INTERVAL, next_unit(), 20);
                assert!(
                    (Duration::from_secs(48)..=Duration::from_secs(72)).contains(&wait),
                    "jittered wait out of +/-20% bounds: {wait:?}"
                );
                *t = t.saturating_add(wait.as_secs());
                let bucket = usize::try_from(*t / 10).unwrap();
                if let Some(slot) = buckets.get_mut(bucket) {
                    *slot += 1;
                }
            }
        }
        // After round 2 (t >= 180 s, buckets 18..30), expected average is
        // ~167 check-ins per 10 s bucket; no bucket may spike above 350
        // (whereas an unjittered fleet would spike to 1,000 in one bucket).
        let steady_state = &buckets[18..30];
        let max_bucket = steady_state.iter().copied().max().unwrap();
        let active_buckets = steady_state.iter().filter(|&&c| c > 0).count();
        assert!(
            max_bucket < 350,
            "synchronisation spike detected: max={max_bucket}, buckets={steady_state:?}"
        );
        assert!(
            active_buckets >= 10,
            "fleet check-ins clustered too narrowly: active={active_buckets}, buckets={steady_state:?}"
        );
    }

    #[test]
    fn jitter_spreads_twenty_percent_either_way() {
        let i = Duration::from_secs(100);
        assert_eq!(jittered(i, 0.0, 20), Duration::from_secs(80));
        assert_eq!(jittered(i, 1.0, 20), Duration::from_secs(120));
        assert_eq!(jittered(i, 0.5, 20), Duration::from_secs(100));
        let r = random_unit();
        assert!((0.0..1.0).contains(&r));
    }

    #[test]
    fn a_rejected_device_stops_and_other_refusals_retry() {
        assert_eq!(
            refused(403, br#"{"code":"device_rejected"}"#, None),
            Round::Rejected
        );
        assert_eq!(
            refused(429, br#"{"code":"rate_limited"}"#, Some(9)),
            Round::Retry {
                reason: "the server answered 429".to_owned(),
                after: Some(Duration::from_secs(9))
            }
        );
        assert!(matches!(
            refused(500, b"", None),
            Round::Retry { after: None, .. }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_initializes_repo_policy_fail_closed() {
        use super::super::identity::{Identity, IdentityStore};
        use crate::policy_cache::MemoryProtector;
        use palisade_proto::pki::issue::{CaCertificate, LeafCertificate};
        use palisade_proto::pki::leaf_key::LeafKey;
        use palisade_proto::pki::{
            KeyPurpose, KeyStatus, SignatureAlgorithm, SignedTrustSet, Signer as _, SoftwareSigner,
            TrustSet, TrustedKey, Validity,
        };
        use std::str::FromStr as _;

        let now = Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap();
        let day = 86_400 * 1_000_000;
        let validity = Validity::new(
            Timestamp::from_unix_micros(now.unix_micros() - day).unwrap(),
            Timestamp::from_unix_micros(now.unix_micros() + 30 * day).unwrap(),
        )
        .unwrap();
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let mut signer = SoftwareSigner::new();
        let root_kid = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let issuing_kid = signer.generate(KeyPurpose::IssuingCa, p384).unwrap();
        let root =
            CaCertificate::self_signed_root(&signer, &root_kid, "Test Root", validity).unwrap();
        let issuing = CaCertificate::issuing_ca(
            &signer,
            &root,
            &signer.public_key(&issuing_kid).unwrap(),
            "Test Issuing",
            validity,
        )
        .unwrap();
        let (leaf_key, _) = LeafKey::generate().unwrap();
        let id = Uuid7::from_str("019a0000-0000-7000-8000-000000000077").unwrap();
        let cert = LeafCertificate::device(
            &signer,
            &issuing,
            leaf_key.public_key(),
            HostId(id),
            TenantId(id),
            validity,
        )
        .unwrap();
        let mut set = TrustSet::new(1, now, &[p384]).unwrap();
        set.add_trust_key(
            TrustedKey::new(
                root.public_key().clone(),
                KeyPurpose::RootCa,
                p384,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();
        set.add_server_pin(root.public_key().spki_sha256()).unwrap();
        let trust_set = SignedTrustSet::sign(&set, &signer, &[root.kid()])
            .unwrap()
            .encode();
        let identity = Identity {
            device: HostId(id),
            enrolled_at_secs: Some(now.unix_micros().div_euclid(1_000_000)),
            clone_policy: None,
            tenant: TenantId(id),
            group: id,
            chain: vec![cert.der().to_vec(), issuing.der().to_vec()],
            root_key: root.public_key().spki_der().to_vec(),
            trust_set,
            previous_trust: None,
            checkin_url: "https://localhost:8444".to_owned(),
            key: Arc::new(leaf_key),
            key_protection: palisade_proto::comms::KeyProtection::Software,
            hardware_handle: None,
            pending_key: None,
            daily_code_secret: None,
        };
        let dir =
            std::env::temp_dir().join(format!("palisade-checkin-repo-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = IdentityStore::new(&dir, Box::new(MemoryProtector::new().unwrap()));
        let config = super::super::CommsConfig {
            data_dir: dir.clone(),
            ..super::super::CommsConfig::default()
        };
        let ctx = super::super::context(&identity, store, &config, None, None, now).unwrap();
        let repo = ctx.repo.expect("repo should be initialized");
        assert!(
            !repo.policy.allow_executable && !repo.policy.allow_other,
            "RepoSync must start fail-closed until signed policy is loaded"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct MiniPki {
        signer: palisade_proto::pki::SoftwareSigner,
        root: palisade_proto::pki::issue::CaCertificate,
        issuing: palisade_proto::pki::issue::CaCertificate,
        policy_kid: palisade_proto::pki::Kid,
        server_chain: Vec<Vec<u8>>,
        server_key: Vec<u8>,
        trust_set: Vec<u8>,
        validity: palisade_proto::pki::Validity,
        now: Timestamp,
    }

    impl MiniPki {
        fn new() -> Self {
            use palisade_proto::events::DnsName;
            use palisade_proto::pki::Clock as _;
            use palisade_proto::pki::issue::{CaCertificate, LeafCertificate};
            use palisade_proto::pki::leaf_key::LeafKey;
            use palisade_proto::pki::{
                KeyPurpose, KeyStatus, SignatureAlgorithm, SignedTrustSet, Signer as _,
                SoftwareSigner, TrustSet, TrustedKey, Validity,
            };
            use std::str::FromStr as _;

            let now = palisade_proto::pki::SystemClock.now();
            let day = 86_400 * 1_000_000;
            let validity = Validity::new(
                Timestamp::from_unix_micros(now.unix_micros() - day).unwrap(),
                Timestamp::from_unix_micros(now.unix_micros() + 30 * day).unwrap(),
            )
            .unwrap();
            let p384 = SignatureAlgorithm::EcdsaP384Sha384;
            let mut signer = SoftwareSigner::new();
            let root_kid = signer.generate(KeyPurpose::RootCa, p384).unwrap();
            let issuing_kid = signer.generate(KeyPurpose::IssuingCa, p384).unwrap();
            let policy_kid = signer.generate(KeyPurpose::PolicySigning, p384).unwrap();
            let root =
                CaCertificate::self_signed_root(&signer, &root_kid, "Root", validity).unwrap();
            let issuing = CaCertificate::issuing_ca(
                &signer,
                &root,
                &signer.public_key(&issuing_kid).unwrap(),
                "Issuing",
                validity,
            )
            .unwrap();
            let (srv_key, srv_pkcs8) = LeafKey::generate().unwrap();
            let srv = LeafCertificate::server(
                &signer,
                &issuing,
                srv_key.public_key(),
                &[DnsName::from_str("localhost").unwrap()],
                validity,
            )
            .unwrap();
            let mut set = TrustSet::new(1, now, &[p384]).unwrap();
            set.add_trust_key(
                TrustedKey::new(
                    root.public_key().clone(),
                    KeyPurpose::RootCa,
                    p384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
            set.add_server_pin(root.public_key().spki_sha256()).unwrap();
            set.add_policy_key(
                TrustedKey::new(
                    signer.public_key(&policy_kid).unwrap(),
                    KeyPurpose::PolicySigning,
                    p384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
            let trust_set = SignedTrustSet::sign(&set, &signer, &[root.kid()])
                .unwrap()
                .encode();
            let server_chain = vec![
                srv.der().to_vec(),
                issuing.der().to_vec(),
                root.der().to_vec(),
            ];
            Self {
                signer,
                root,
                issuing,
                policy_kid,
                server_chain,
                server_key: srv_pkcs8.expose().to_vec(),
                trust_set,
                validity,
                now,
            }
        }

        fn issue_device_cert(
            &self,
            key: &palisade_proto::pki::PublicKey,
            device: HostId,
            tenant: TenantId,
        ) -> Vec<Vec<u8>> {
            let cert = palisade_proto::pki::issue::LeafCertificate::device(
                &self.signer,
                &self.issuing,
                key,
                device,
                tenant,
                self.validity,
            )
            .unwrap();
            vec![cert.der().to_vec(), self.issuing.der().to_vec()]
        }
    }

    type MiniServerHandler = Arc<dyn Fn(&str, &[u8]) -> (u16, Vec<u8>) + Send + Sync>;

    async fn spawn_mini_mtls_server(pki: Arc<MiniPki>, handler: MiniServerHandler) -> String {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        use rustls::server::WebPkiClientVerifier;
        use rustls::{RootCertStore, ServerConfig};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(pki.root.der().to_vec()))
            .unwrap();
        let provider = Arc::new(super::super::tls::provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .unwrap();
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                pki.server_chain
                    .iter()
                    .cloned()
                    .map(CertificateDer::from)
                    .collect(),
                PrivatePkcs8KeyDer::from(pki.server_key.clone()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = tls.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let path = headers
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    let content_len = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let Ok(n) = tls.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let end = header_end + content_len.min(buf.len() - header_end);
                    let body = &buf[header_end..end];
                    let (status, resp_body) = handler(&path, body);
                    let content_length = if (100..200).contains(&status) || status == 204 {
                        String::new()
                    } else {
                        format!("Content-Length: {}\r\n", resp_body.len())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{content_length}Connection: close\r\n\r\n",
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    if !((100..200).contains(&status) || status == 204) {
                        let _ = tls.write_all(&resp_body).await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });
        format!("https://localhost:{port}")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hardware_renewal_preserves_tpm_backing_and_deletes_old_key_only_after_commit() {
        use super::super::identity::{Identity, IdentityStore};
        use super::super::key_provider::tests::MockHardwareKeyProvider;
        use super::super::tests::Machine;
        use crate::policy_cache::MemoryProtector;
        use palisade_proto::comms::KeyProtection;
        use std::str::FromStr as _;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        let pki = Arc::new(MiniPki::new());
        let id = Uuid7::from_str("019a0000-0000-7000-8000-000000000088").unwrap();
        let device = HostId(id);
        let tenant = TenantId(id);

        let seen_protection = Arc::new(Mutex::new(Vec::<KeyProtection>::new()));
        let seen_prot_srv = Arc::clone(&seen_protection);
        let pki_srv = Arc::clone(&pki);
        let url = spawn_mini_mtls_server(
            Arc::clone(&pki),
            Arc::new(move |path, body| match path {
                comms::PATH_RENEW => {
                    let req: RenewRequest = serde_json::from_slice(body).unwrap();
                    let (payload, pub_key) = req.open().unwrap();
                    seen_prot_srv.lock().unwrap().push(payload.key_protection);
                    let chain = pki_srv.issue_device_cert(&pub_key, device, tenant);
                    let reply = RenewResponse {
                        chain: BoundedVec::new(
                            chain.into_iter().map(|c| Base64::new(c).unwrap()).collect(),
                        )
                        .unwrap(),
                        trust_set: None,
                    };
                    (200, serde_json::to_vec(&reply).unwrap())
                }
                comms::PATH_CHECKIN => {
                    let reply = CheckInResponse {
                        next_checkin_s: 60,
                        server_time: pki_srv.now,
                        trust_version: 1,
                        policy_version: None,
                        bundle_hash: None,
                        commands: BoundedVec::default(),
                        revoked_unlock_nonces: BoundedVec::default(),
                        update_offer: None,
                        revocation_version: 0,
                        quarantined: false,
                        resync_health: false,
                        cli_lockout_reset_id: None,
                        release_command: None,
                    };
                    (200, serde_json::to_vec(&reply).unwrap())
                }
                PATH_COMMANDS => (404, Vec::new()),
                _ => (404, Vec::new()),
            }),
        )
        .await;

        let dir = std::env::temp_dir().join(format!(
            "palisade-hw-renewal-preserve-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
        let provider = Arc::new(MockHardwareKeyProvider::default());
        let gen1_name = allocate_tpm_key_name().unwrap();
        let gen1 = provider.generate(&gen1_name).unwrap();
        let chain1 = pki.issue_device_cert(gen1.key.public_key(), device, tenant);
        let identity = Identity {
            device,
            enrolled_at_secs: Some(pki.now.unix_micros().div_euclid(1_000_000)),
            clone_policy: None,
            tenant,
            group: id,
            chain: chain1,
            root_key: pki.root.public_key().spki_der().to_vec(),
            trust_set: pki.trust_set.clone(),
            previous_trust: None,
            checkin_url: url,
            key: Arc::clone(&gen1.key),
            key_protection: KeyProtection::Hardware,
            hardware_handle: gen1.material.hardware_handle().cloned(),
            pending_key: None,
            daily_code_secret: None,
        };
        let store = IdentityStore::new(&dir, Box::new(machine.clone()));
        store.save_material(&identity, &gen1.material).unwrap();

        let config = super::super::CommsConfig {
            data_dir: dir.clone(),
            ..super::super::CommsConfig::default()
        };
        let mut ctx =
            super::super::context(&identity, store, &config, None, None, pki.now).unwrap();
        ctx.key_provider = Arc::clone(&provider) as Arc<dyn DeviceKeyProvider>;
        ctx.repo = None;
        ctx.force_renew = true;

        // 1. Fail durable commit (`on_renewed`): old TPM key MUST NOT be deleted,
        // and the replacement hardware key stays staged in pending_key for recovery.
        let fail_once = Arc::new(AtomicBool::new(true));
        let fail_flag = Arc::clone(&fail_once);
        let inner = ctx.on_renewed.take().unwrap();
        ctx.on_renewed = Some(Box::new(move |chain, material| {
            if fail_flag.swap(false, Ordering::AcqRel) {
                return Err(std::io::Error::other("simulated disk failure"));
            }
            inner(chain, material)
        }));
        assert!(!ctx.maybe_renew(pki.now).await);
        assert!(provider.deleted_key_names().is_empty());
        assert_eq!(provider.live_key_names().len(), 2);
        assert!(matches!(
            ctx.pending_key.as_deref(),
            Some(PersistedKeyMaterial::Hardware(_))
        ));

        // 2. Retry renewal: preserves KeyProtection::Hardware, commits new handle,
        // and deletes ONLY the superseded gen1 TPM key after durable commit.
        assert!(ctx.maybe_renew(pki.now).await);
        assert!(
            seen_protection
                .lock()
                .unwrap()
                .iter()
                .all(|&p| p == KeyProtection::Hardware)
        );
        let gen2_name = ctx
            .current_hardware_handle
            .as_ref()
            .expect("gen2 handle")
            .key_name
            .clone();
        assert_ne!(gen1_name, gen2_name);
        assert_eq!(provider.deleted_key_names(), vec![gen1_name]);
        assert_eq!(provider.live_key_names(), vec![gen2_name.clone()]);

        let reloaded = IdentityStore::new(&dir, Box::new(machine))
            .load_with_provider(provider.as_ref())
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.key_protection, KeyProtection::Hardware);
        assert_eq!(
            reloaded
                .hardware_handle
                .as_ref()
                .map(|h| h.key_name.as_str()),
            Some(gen2_name.as_str())
        );
        assert!(reloaded.pending_key.is_none());

        // Subsequent mTLS check-in with the renewed hardware key succeeds.
        assert!(matches!(ctx.round(pki.now).await, Round::Ok { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_repository_command_defers_until_sync_repo_and_respects_policy() {
        use super::super::identity::{Identity, IdentityStore};
        use super::super::repo::{
            FileAccess, Located, OpenedFile, Outbox, RepoSync, fileid_lib_version,
        };
        use super::super::tests::Machine;
        use crate::policy_cache::MemoryProtector;
        use palisade_proto::comms::KeyProtection;
        use palisade_proto::comms::commands::{
            COMMAND_FORMAT_VERSION, CommandAction, CommandEnvelope, CommandPayload,
        };
        use palisade_proto::comms::repo::{Command as RepoCommand, FileRefused, FileRequest};
        use palisade_proto::pki::leaf_key::LeafKey;
        use std::str::FromStr as _;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingAccess(Arc<AtomicUsize>);
        impl FileAccess for CountingAccess {
            fn locate(&self, _sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
                Some(Located {
                    path: hint.unwrap_or(r"C:\Program Files\App\tool.exe").to_owned(),
                    size: 16,
                    executable: true,
                })
            }
            fn open(&self, _path: &str) -> std::io::Result<Box<dyn OpenedFile>> {
                self.0.fetch_add(1, Ordering::AcqRel);
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
            fn identity(&self, _sha256: &Sha256Hex, _recompute: bool) -> Option<serde_json::Value> {
                None
            }
        }

        let pki = Arc::new(MiniPki::new());
        let id = Uuid7::from_str("019a0000-0000-7000-8000-000000000099").unwrap();
        let device = HostId(id);
        let tenant = TenantId(id);
        let (leaf_key, leaf_pkcs8) = LeafKey::generate().unwrap();
        let chain = pki.issue_device_cert(leaf_key.public_key(), device, tenant);

        let at = |secs: i64| {
            Timestamp::from_unix_micros(pki.now.unix_micros() + secs * 1_000_000).unwrap()
        };
        let upload_cmd = RepoCommand::UploadFile(FileRequest {
            id: Uuid7::from_str("019a0000-0000-7000-8000-000000000901").unwrap(),
            sha256: Sha256Hex::from_bytes([0xab; 32]),
            path_hint: Some(Text::new(r"C:\Program Files\App\tool.exe").unwrap()),
            reason: Text::new("audit").unwrap(),
            max_size: 1024,
            requested_by: Text::new("admin").unwrap(),
        });
        let payload = CommandPayload {
            version: COMMAND_FORMAT_VERSION,
            command_id: Uuid7::from_str("019a0000-0000-7000-8000-000000000902").unwrap(),
            tenant_id: tenant,
            device_id: device,
            nonce: Base64::new(vec![9; 16]).unwrap(),
            issued_at: at(-60),
            expires_at: at(600),
            action: CommandAction::Repository {
                command: upload_cmd,
            },
        };
        let signed = CommandEnvelope::sign(&payload, &pki.signer, &[pki.policy_kid]).unwrap();
        let commands_queue = Arc::new(Mutex::new(vec![signed]));
        let refused_reasons = Arc::new(Mutex::new(Vec::new()));

        let cmd_srv = Arc::clone(&commands_queue);
        let ref_srv = Arc::clone(&refused_reasons);
        let pki_srv = Arc::clone(&pki);
        let url = spawn_mini_mtls_server(
            Arc::clone(&pki),
            Arc::new(move |path, body| match path {
                PATH_COMMANDS => {
                    let cmds = std::mem::take(&mut *cmd_srv.lock().unwrap());
                    let batch = CommandBatch {
                        commands: BoundedVec::new(cmds).unwrap(),
                    };
                    (200, serde_json::to_vec(&batch).unwrap())
                }
                PATH_COMMANDS_ACK => (200, b"{}".to_vec()),
                palisade_proto::comms::repo::PATH_REPO_FILE_REFUSED => {
                    let r: FileRefused = serde_json::from_slice(body).unwrap();
                    ref_srv.lock().unwrap().push(r.reason);
                    (200, b"{}".to_vec())
                }
                comms::PATH_CHECKIN => {
                    let reply = CheckInResponse {
                        next_checkin_s: 60,
                        server_time: pki_srv.now,
                        trust_version: 1,
                        policy_version: None,
                        bundle_hash: None,
                        commands: BoundedVec::default(),
                        revoked_unlock_nonces: BoundedVec::default(),
                        update_offer: None,
                        revocation_version: 0,
                        quarantined: false,
                        resync_health: false,
                        cli_lockout_reset_id: None,
                        release_command: None,
                    };
                    (200, serde_json::to_vec(&reply).unwrap())
                }
                _ => (200, b"{}".to_vec()),
            }),
        )
        .await;

        let dir =
            std::env::temp_dir().join(format!("palisade-signed-repo-cmd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
        let identity = Identity {
            device,
            enrolled_at_secs: Some(pki.now.unix_micros().div_euclid(1_000_000)),
            clone_policy: None,
            tenant,
            group: id,
            chain,
            root_key: pki.root.public_key().spki_der().to_vec(),
            trust_set: pki.trust_set.clone(),
            previous_trust: None,
            checkin_url: url,
            key: Arc::new(leaf_key),
            key_protection: KeyProtection::Software,
            hardware_handle: None,
            pending_key: None,
            daily_code_secret: None,
        };
        let store = IdentityStore::new(&dir, Box::new(machine));
        store.save(&identity, &leaf_pkcs8).unwrap();
        let config = super::super::CommsConfig {
            data_dir: dir.clone(),
            ..super::super::CommsConfig::default()
        };
        let mut ctx =
            super::super::context(&identity, store, &config, None, None, pki.now).unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        // Even if RepoSync had permissive policy before sync_repo runs, sync_commands
        // must NOT execute it directly; round() refreshes repo.policy to
        // FileUploadPolicy::from_signed(None) (fail-closed) before handling!
        let lib = fileid_lib_version().unwrap();
        ctx.repo = Some(RepoSync::new(
            Outbox::new(lib),
            super::super::repo::policy::FileUploadPolicy::default(),
            Box::new(CountingAccess(Arc::clone(&opens))) as Box<dyn FileAccess>,
        ));

        let acks = ctx.sync_commands(pki.now).await;
        assert_eq!(acks.len(), 1);
        assert_eq!(opens.load(Ordering::Acquire), 0);
        assert_eq!(ctx.pending_repo_commands.len(), 1);

        assert!(matches!(ctx.round(pki.now).await, Round::Ok { .. }));
        assert!(ctx.pending_repo_commands.is_empty());
        assert_eq!(opens.load(Ordering::Acquire), 0);
        assert!(
            refused_reasons
                .lock()
                .unwrap()
                .contains(&palisade_proto::comms::repo::RefusalReason::NotAllowed)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
