//! `\PalisadePort` filter communication port state machine (#110).
//!
//! Enforces:
//! - **Single-connection security**: SYSTEM-only ACL (`S-1-5-18`), minimum
//!   Authenticode/protected signer level, explicit allowed-client binary list,
//!   single active client slot, and `N-1` ABI version negotiation.
//! - **Bounded in-flight queue**: default capacity 256 concurrent verdict
//!   requests with deterministic back-pressure rejection and metrics (zero
//!   unbounded allocations).
//! - **5-second hard timeout fallback**: requests pending longer than
//!   `verdict_timeout_ms` (default 5,000 ms) resolve via [`DriverFailureMode`]
//!   (`FailSafe` → `AuditAllow`; `FailSecure` → `Allow` only for OS-signed or
//!   boot-cached images, otherwise `Deny`).
//! - **Automatic reconnect recovery**: disconnecting fails over all pending
//!   in-flight requests cleanly; once a valid agent reconnects, live verdict
//!   dispatch resumes automatically.

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{
    ABI_VERSION, AbiCompatibility, AccessKind, DEFAULT_MAX_IN_FLIGHT as CORE_DEFAULT_MAX_IN_FLIGHT,
    DEFAULT_VERDICT_TIMEOUT_MS as CORE_DEFAULT_VERDICT_TIMEOUT_MS, DRIVER_PORT_NAME,
    DriverFailureMode, VerdictAction, VerdictReply, check_abi_compatibility,
};

/// Kernel Filter Communication Port object name (`\PalisadePort`).
pub const FILTER_PORT_NAME: &str = DRIVER_PORT_NAME;

/// Well-known Windows LocalSystem SID required to connect to `\PalisadePort`.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// Default maximum concurrent in-flight verdict requests (256).
pub const DEFAULT_MAX_IN_FLIGHT: usize = CORE_DEFAULT_MAX_IN_FLIGHT as usize;

/// Default hard verdict timeout in milliseconds (5,000 ms).
pub const DEFAULT_VERDICT_TIMEOUT_MS: u64 = CORE_DEFAULT_VERDICT_TIMEOUT_MS as u64;

/// Maximum number of allowed-client entries configured on the port.
pub const MAX_ALLOWED_CLIENTS: usize = 8;

/// Maximum UTF-8 byte length of an allowed-client image path.
pub const MAX_CLIENT_PATH_BYTES: usize = 256;

/// Code-signing assurance level verified on a connecting `\PalisadePort` client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignerLevel {
    /// Unsigned or invalid signature.
    Unsigned = 0,
    /// Valid Authenticode signature chaining to a trusted root.
    Authenticode = 1,
    /// Protected Process Light / antimalware or code-signing protected signer.
    ProtectedSigner = 2,
    /// Operating-system kernel/Windows signer.
    WindowsSystem = 3,
}

/// Allowed user-mode client binary permitted to connect to `\PalisadePort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllowedClient {
    path: [u8; MAX_CLIENT_PATH_BYTES],
    path_len: usize,
    /// Expected Authenticode signer certificate SHA-256 thumbprint.
    pub signer_thumbprint: [u8; 32],
    /// Optional exact binary SHA-256 pin (when `Some`, must match the connecting image).
    pub image_sha256: Option<[u8; 32]>,
}

impl AllowedClient {
    /// Constructs an allowed-client entry. Returns `None` if `image_path` is empty
    /// or exceeds [`MAX_CLIENT_PATH_BYTES`].
    #[must_use]
    pub fn new(
        image_path: &str,
        signer_thumbprint: [u8; 32],
        image_sha256: Option<[u8; 32]>,
    ) -> Option<Self> {
        let bytes = image_path.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_CLIENT_PATH_BYTES {
            return None;
        }
        let mut path = [0u8; MAX_CLIENT_PATH_BYTES];
        path.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            path,
            path_len: bytes.len(),
            signer_thumbprint,
            image_sha256,
        })
    }

    /// Configured normalized image path of the allowed client.
    #[must_use]
    pub fn image_path(&self) -> &str {
        self.path
            .get(..self.path_len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// Checks whether connecting client credentials match this entry.
    #[must_use]
    pub fn matches(&self, creds: &ClientCredentials<'_>) -> bool {
        if !self.image_path().eq_ignore_ascii_case(creds.image_path) {
            return false;
        }
        if self.signer_thumbprint != creds.signer_thumbprint {
            return false;
        }
        if let Some(expected_hash) = self.image_sha256
            && creds.image_sha256 != Some(expected_hash)
        {
            return false;
        }
        true
    }
}

/// Security policy enforced by `\PalisadePort` on every `FilterConnectCommunicationPort` call.
#[derive(Debug)]
pub struct PortSecurityPolicy {
    /// Port security descriptor MUST enforce SYSTEM-only DACL (`S-1-5-18`).
    pub require_system_acl: bool,
    /// Minimum [`SignerLevel`] required of the connecting process.
    pub min_signer_level: SignerLevel,
    /// Explicit list of permitted agent binaries.
    allowed_clients: [Option<AllowedClient>; MAX_ALLOWED_CLIENTS],
    allowed_len: usize,
    /// Driver wire ABI version advertised by this build.
    pub driver_abi_version: u32,
}

impl Default for PortSecurityPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl PortSecurityPolicy {
    /// Creates the default hardened port security policy:
    /// SYSTEM-only ACL, minimum [`SignerLevel::Authenticode`], current [`ABI_VERSION`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            require_system_acl: true,
            min_signer_level: SignerLevel::Authenticode,
            allowed_clients: [None; MAX_ALLOWED_CLIENTS],
            allowed_len: 0,
            driver_abi_version: ABI_VERSION,
        }
    }

    /// Adds an allowed client entry. Returns `false` if the allowlist is full.
    pub fn add_allowed_client(&mut self, client: AllowedClient) -> bool {
        if let Some(slot) = self.allowed_clients.get_mut(self.allowed_len) {
            *slot = Some(client);
            self.allowed_len += 1;
            true
        } else {
            false
        }
    }

    /// Returns whether `creds` matches any entry in the allowed-client list.
    #[must_use]
    pub fn is_client_allowed(&self, creds: &ClientCredentials<'_>) -> bool {
        self.allowed_clients
            .iter()
            .take(self.allowed_len)
            .flatten()
            .any(|c| c.matches(creds))
    }
}

/// Identity and security attributes of a process attempting to connect to `\PalisadePort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientCredentials<'a> {
    /// Connecting process ID.
    pub pid: u32,
    /// Connecting process start key.
    pub start_key: u64,
    /// Token user SID string (must be `S-1-5-18` LocalSystem).
    pub caller_sid: &'a str,
    /// Whether the port object security descriptor passed SYSTEM-only ACL verification.
    pub port_acl_system_only: bool,
    /// Verified code-signing level of the connecting process image.
    pub signer_level: SignerLevel,
    /// Verified Authenticode signer certificate SHA-256 thumbprint.
    pub signer_thumbprint: [u8; 32],
    /// Normalized image path of the connecting process.
    pub image_path: &'a str,
    /// Optional verified SHA-256 digest of the connecting image.
    pub image_sha256: Option<[u8; 32]>,
    /// Packed ABI version reported by the agent during connect handshake.
    pub abi_version: u32,
}

/// Active connection descriptor for the single connected agent client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveConnection {
    /// Connected agent PID.
    pub pid: u32,
    /// Connected agent start key.
    pub start_key: u64,
    /// Negotiated agent ABI version.
    pub agent_abi_version: u32,
    /// Timestamp (ms) when the connection was established.
    pub connected_at_ms: u64,
}

/// Why a `\PalisadePort` connection attempt was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionError {
    /// A single agent connection is already active.
    AlreadyConnected,
    /// Port security descriptor did not enforce a SYSTEM-only ACL.
    AclNotSystemOnly,
    /// Connecting token is not `S-1-5-18` (LocalSystem).
    CallerNotSystem,
    /// Connecting binary did not satisfy [`PortSecurityPolicy::min_signer_level`].
    InsufficientSignerLevel,
    /// Connecting binary did not match the explicit allowed-client list.
    ClientNotAllowed,
    /// Agent ABI version is incompatible with the driver's `N-1` compatibility window.
    AbiIncompatible(AbiCompatibility),
}

/// Why a verdict fell back to [`DriverFailureMode`] instead of an agent decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackReason {
    /// Agent is not connected (crashed, stopped, or not yet started).
    AgentDisconnected,
    /// Request exceeded the hard verdict timeout (default 5,000 ms).
    Timeout,
    /// In-flight queue was full (default 256); back-pressure triggered.
    BackPressure,
}

/// Decision produced when the driver falls back to [`DriverFailureMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FallbackDecision {
    /// Resulting verdict (`AuditAllow` for `FailSafe`; `Allow` or `Deny` for `FailSecure`).
    pub action: VerdictAction,
    /// Trigger for the fallback.
    pub reason: FallbackReason,
    /// Active failure mode that produced the decision.
    pub failure_mode: DriverFailureMode,
}

/// Metadata tracked for one pending verdict request in the bounded in-flight queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightEntry {
    /// Unique correlation ID echoed in [`VerdictReply::request_id`].
    pub request_id: u64,
    /// Monotonic timestamp (ms) when the request was enqueued.
    pub enqueued_at_ms: u64,
    /// Target volume serial number.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Case-folded stream hash (`0` for `$DATA`).
    pub stream_hash: u64,
    /// Target file USN or last-write timestamp.
    pub usn_or_last_write: i64,
    /// Whether the target image is OS-signed or present in the signed boot cache.
    pub is_os_signed_or_boot_cached: bool,
    /// Whether this request was triggered by a **Second look** re-evaluation.
    pub second_look: bool,
    /// Calling session ID (for `MessageStub` notifier dispatch if denied).
    pub session_id: u32,
    /// Calling PID.
    pub pid: u32,
    /// Kind of executable mapping.
    pub access_kind: AccessKind,
    /// Whether a concurrent write, rename, hard-link, disposition, or post-write
    /// cleanup invalidated this file while the verdict query was in flight.
    pub invalidated: bool,
}

/// Result of attempting to enqueue a verdict request on [`FilterPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Request was accepted into the in-flight queue and dispatched to the agent.
    Queued {
        /// Assigned unique correlation ID.
        request_id: u64,
    },
    /// Port could not dispatch (disconnected or back-pressure); resolved via fallback.
    Fallback(FallbackDecision),
}

/// Summary of timed-out requests swept by [`FilterPort::poll_timeouts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimeoutBatch {
    /// Number of in-flight requests evicted due to timeout.
    pub timed_out_count: usize,
    /// Number of timed-out requests resolved as `AuditAllow` (`FailSafe`).
    pub fail_safe_allows: usize,
    /// Number of timed-out requests resolved as `Allow` (`FailSecure`, OS-signed/boot-cached).
    pub fail_secure_allows: usize,
    /// Number of timed-out requests resolved as `Deny` (`FailSecure`, unverified).
    pub fail_secure_denies: usize,
}

/// Cumulative health, security, and back-pressure metrics for `\PalisadePort`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortMetrics {
    /// Total valid agent connections accepted.
    pub connections_accepted: u64,
    /// Connections rejected due to missing SYSTEM-only ACL or non-SYSTEM caller.
    pub connections_rejected_acl: u64,
    /// Connections rejected due to insufficient signer level.
    pub connections_rejected_signer: u64,
    /// Connections rejected because client was not on the allowed-client list.
    pub connections_rejected_client: u64,
    /// Connections rejected because a single client was already connected.
    pub connections_rejected_already_connected: u64,
    /// Connections rejected due to ABI incompatibility.
    pub connections_rejected_abi: u64,
    /// Total agent disconnects observed.
    pub disconnects: u64,
    /// Total automatic recoveries upon agent reconnect after a disconnect.
    pub reconnects: u64,
    /// Total verdict requests enqueued.
    pub requests_enqueued: u64,
    /// Total matched agent verdict replies received.
    pub replies_received: u64,
    /// Total replies ignored because no matching in-flight request existed.
    pub replies_unmatched: u64,
    /// Total verdict requests that hit the hard timeout.
    pub timeouts_total: u64,
    /// Total verdict requests rejected by bounded-queue back-pressure.
    pub backpressure_rejections: u64,
    /// High-water mark of simultaneously in-flight requests.
    pub max_in_flight_observed: usize,
    /// Current count of in-flight requests.
    pub current_in_flight: usize,
    /// Fallbacks resolved as `AuditAllow` under `FailSafe`.
    pub fallback_fail_safe_allows: u64,
    /// Fallbacks resolved as `Allow` under `FailSecure` (OS-signed or boot-cached).
    pub fallback_fail_secure_allows: u64,
    /// Fallbacks resolved as `Deny` under `FailSecure`.
    pub fallback_fail_secure_denies: u64,
}

/// Bounded `\PalisadePort` filter communication port state machine (`no_std`).
#[derive(Debug)]
pub struct FilterPort<const MAX_IN_FLIGHT: usize = DEFAULT_MAX_IN_FLIGHT> {
    security: PortSecurityPolicy,
    failure_mode: DriverFailureMode,
    verdict_timeout_ms: u64,
    connection: Option<ActiveConnection>,
    ever_disconnected: bool,
    next_request_id: u64,
    in_flight: [Option<InFlightEntry>; MAX_IN_FLIGHT],
    in_flight_len: usize,
    metrics: PortMetrics,
}

impl<const MAX_IN_FLIGHT: usize> Default for FilterPort<MAX_IN_FLIGHT> {
    fn default() -> Self {
        Self::new(
            PortSecurityPolicy::new(),
            DriverFailureMode::FailSafe,
            DEFAULT_VERDICT_TIMEOUT_MS,
        )
    }
}

impl<const MAX_IN_FLIGHT: usize> FilterPort<MAX_IN_FLIGHT> {
    /// Creates a new disconnected [`FilterPort`] with the given security policy,
    /// failure mode, and hard verdict timeout (ms).
    #[must_use]
    pub const fn new(
        security: PortSecurityPolicy,
        failure_mode: DriverFailureMode,
        verdict_timeout_ms: u64,
    ) -> Self {
        Self {
            security,
            failure_mode,
            verdict_timeout_ms,
            connection: None,
            ever_disconnected: false,
            next_request_id: 1,
            in_flight: [None; MAX_IN_FLIGHT],
            in_flight_len: 0,
            metrics: PortMetrics {
                connections_accepted: 0,
                connections_rejected_acl: 0,
                connections_rejected_signer: 0,
                connections_rejected_client: 0,
                connections_rejected_already_connected: 0,
                connections_rejected_abi: 0,
                disconnects: 0,
                reconnects: 0,
                requests_enqueued: 0,
                replies_received: 0,
                replies_unmatched: 0,
                timeouts_total: 0,
                backpressure_rejections: 0,
                max_in_flight_observed: 0,
                current_in_flight: 0,
                fallback_fail_safe_allows: 0,
                fallback_fail_secure_allows: 0,
                fallback_fail_secure_denies: 0,
            },
        }
    }

    /// Mutable access to the port security policy (for adding allowed clients).
    pub fn security_policy_mut(&mut self) -> &mut PortSecurityPolicy {
        &mut self.security
    }

    /// Current failure mode.
    #[must_use]
    pub const fn failure_mode(&self) -> DriverFailureMode {
        self.failure_mode
    }

    /// Updates the driver failure mode.
    pub fn set_failure_mode(&mut self, mode: DriverFailureMode) {
        self.failure_mode = mode;
    }

    /// Configured hard verdict timeout in milliseconds.
    #[must_use]
    pub const fn verdict_timeout_ms(&self) -> u64 {
        self.verdict_timeout_ms
    }

    /// Updates the hard verdict timeout in milliseconds.
    pub fn set_verdict_timeout_ms(&mut self, verdict_timeout_ms: u64) {
        self.verdict_timeout_ms = verdict_timeout_ms;
    }

    /// Whether a verified agent is currently connected.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.connection.is_some()
    }

    /// Active connection descriptor, if connected.
    #[must_use]
    pub const fn active_connection(&self) -> Option<ActiveConnection> {
        self.connection
    }

    /// Current number of pending in-flight verdict requests.
    #[must_use]
    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_len
    }

    /// Configured bounded in-flight queue capacity.
    #[must_use]
    pub const fn max_in_flight(&self) -> usize {
        MAX_IN_FLIGHT
    }

    /// Snapshot of cumulative port metrics.
    #[must_use]
    pub const fn metrics(&self) -> PortMetrics {
        self.metrics
    }

    /// Validates security credentials, single-connection exclusivity, and `N-1` ABI
    /// compatibility, establishing the agent connection on success.
    ///
    /// Automatically recovers normal verdict dispatch after a prior disconnect.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] if any security, exclusivity, or ABI check fails.
    pub fn connect(
        &mut self,
        creds: &ClientCredentials<'_>,
        now_ms: u64,
    ) -> Result<ActiveConnection, ConnectionError> {
        if self.connection.is_some() {
            self.metrics.connections_rejected_already_connected = self
                .metrics
                .connections_rejected_already_connected
                .saturating_add(1);
            return Err(ConnectionError::AlreadyConnected);
        }

        if self.security.require_system_acl {
            if !creds.port_acl_system_only {
                self.metrics.connections_rejected_acl =
                    self.metrics.connections_rejected_acl.saturating_add(1);
                return Err(ConnectionError::AclNotSystemOnly);
            }
            if !creds.caller_sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID) {
                self.metrics.connections_rejected_acl =
                    self.metrics.connections_rejected_acl.saturating_add(1);
                return Err(ConnectionError::CallerNotSystem);
            }
        }

        if creds.signer_level < self.security.min_signer_level {
            self.metrics.connections_rejected_signer =
                self.metrics.connections_rejected_signer.saturating_add(1);
            return Err(ConnectionError::InsufficientSignerLevel);
        }

        if !self.security.is_client_allowed(creds) {
            self.metrics.connections_rejected_client =
                self.metrics.connections_rejected_client.saturating_add(1);
            return Err(ConnectionError::ClientNotAllowed);
        }

        let compat = check_abi_compatibility(self.security.driver_abi_version, creds.abi_version);
        if !compat.is_compatible() {
            self.metrics.connections_rejected_abi =
                self.metrics.connections_rejected_abi.saturating_add(1);
            return Err(ConnectionError::AbiIncompatible(compat));
        }

        let conn = ActiveConnection {
            pid: creds.pid,
            start_key: creds.start_key,
            agent_abi_version: creds.abi_version,
            connected_at_ms: now_ms,
        };
        self.connection = Some(conn);
        self.metrics.connections_accepted = self.metrics.connections_accepted.saturating_add(1);
        if self.ever_disconnected {
            self.metrics.reconnects = self.metrics.reconnects.saturating_add(1);
        }
        Ok(conn)
    }

    /// Handles an agent disconnect or crash (`FilterDisconnectNotify`).
    ///
    /// Drains every pending in-flight request through the configured failure mode
    /// and returns the number of drained requests.
    pub fn on_disconnect(&mut self) -> usize {
        if self.connection.take().is_some() {
            self.ever_disconnected = true;
            self.metrics.disconnects = self.metrics.disconnects.saturating_add(1);
        }

        let mut drained = 0usize;
        for idx in 0..MAX_IN_FLIGHT {
            if let Some(entry) = self.in_flight.get_mut(idx).and_then(Option::take) {
                let _ = self.record_fallback(
                    FallbackReason::AgentDisconnected,
                    entry.is_os_signed_or_boot_cached,
                );
                drained += 1;
            }
        }
        self.in_flight_len = 0;
        self.metrics.current_in_flight = 0;
        drained
    }

    /// Attempts to enqueue a verdict request into the bounded in-flight queue.
    ///
    /// - If no agent is connected, immediately resolves via [`DriverFailureMode`].
    /// - If `in_flight_len >= MAX_IN_FLIGHT`, increments `backpressure_rejections`
    ///   and resolves via [`DriverFailureMode`] without unbounded queuing.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_verdict(
        &mut self,
        volume_serial: u64,
        file_id: [u8; 16],
        stream_hash: u64,
        usn_or_last_write: i64,
        is_os_signed_or_boot_cached: bool,
        second_look: bool,
        session_id: u32,
        pid: u32,
        access_kind: AccessKind,
        now_ms: u64,
    ) -> EnqueueOutcome {
        if self.connection.is_none() {
            return EnqueueOutcome::Fallback(self.record_fallback(
                FallbackReason::AgentDisconnected,
                is_os_signed_or_boot_cached,
            ));
        }

        if self.in_flight_len >= MAX_IN_FLIGHT {
            self.metrics.backpressure_rejections =
                self.metrics.backpressure_rejections.saturating_add(1);
            return EnqueueOutcome::Fallback(
                self.record_fallback(FallbackReason::BackPressure, is_os_signed_or_boot_cached),
            );
        }

        let Some(empty_slot) = self.in_flight.iter_mut().find(|s| s.is_none()) else {
            self.metrics.backpressure_rejections =
                self.metrics.backpressure_rejections.saturating_add(1);
            return EnqueueOutcome::Fallback(
                self.record_fallback(FallbackReason::BackPressure, is_os_signed_or_boot_cached),
            );
        };

        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        *empty_slot = Some(InFlightEntry {
            request_id,
            enqueued_at_ms: now_ms,
            volume_serial,
            file_id,
            stream_hash,
            usn_or_last_write,
            is_os_signed_or_boot_cached,
            second_look,
            session_id,
            pid,
            access_kind,
            invalidated: false,
        });
        self.in_flight_len += 1;
        self.metrics.requests_enqueued = self.metrics.requests_enqueued.saturating_add(1);
        self.metrics.current_in_flight = self.in_flight_len;
        if self.in_flight_len > self.metrics.max_in_flight_observed {
            self.metrics.max_in_flight_observed = self.in_flight_len;
        }
        EnqueueOutcome::Queued { request_id }
    }

    /// Marks every in-flight verdict request targeting `(volume_serial, file_id)`
    /// as invalidated so late replies for the pre-mutation file cannot be cached
    /// or applied without re-evaluation.
    ///
    /// Returns the number of matching in-flight entries tainted.
    pub fn taint_file(&mut self, volume_serial: u64, file_id: [u8; 16]) -> usize {
        let mut tainted = 0usize;
        for entry in self.in_flight.iter_mut().flatten() {
            if entry.volume_serial == volume_serial && entry.file_id == file_id {
                entry.invalidated = true;
                tainted += 1;
            }
        }
        tainted
    }

    /// Completes an in-flight request when the agent returns a [`VerdictReply`].
    ///
    /// Returns the matched [`InFlightEntry`], or `None` if `reply.abi_version`
    /// has an incompatible major version or `reply.request_id` was already
    /// timed out, cancelled on disconnect, or unknown.
    pub fn complete_reply(&mut self, reply: &VerdictReply) -> Option<InFlightEntry> {
        if crate::abi_major(reply.abi_version) != crate::abi_major(self.security.driver_abi_version)
        {
            self.metrics.replies_unmatched = self.metrics.replies_unmatched.saturating_add(1);
            return None;
        }
        for slot in &mut self.in_flight {
            if let Some(entry) = slot
                && entry.request_id == reply.request_id
            {
                let taken = slot.take();
                self.in_flight_len = self.in_flight_len.saturating_sub(1);
                self.metrics.current_in_flight = self.in_flight_len;
                self.metrics.replies_received = self.metrics.replies_received.saturating_add(1);
                return taken;
            }
        }
        self.metrics.replies_unmatched = self.metrics.replies_unmatched.saturating_add(1);
        None
    }

    /// Checks whether a specific in-flight request has exceeded [`Self::verdict_timeout_ms`].
    ///
    /// If timed out, removes it from the queue and returns the fallback decision.
    pub fn check_request_timeout(
        &mut self,
        request_id: u64,
        now_ms: u64,
    ) -> Option<FallbackDecision> {
        let mut matched_signed = None;
        for slot in &mut self.in_flight {
            if let Some(entry) = slot
                && entry.request_id == request_id
                && now_ms.saturating_sub(entry.enqueued_at_ms) >= self.verdict_timeout_ms
            {
                matched_signed = Some(entry.is_os_signed_or_boot_cached);
                *slot = None;
                break;
            }
        }
        let is_os_signed = matched_signed?;
        self.in_flight_len = self.in_flight_len.saturating_sub(1);
        self.metrics.current_in_flight = self.in_flight_len;
        self.metrics.timeouts_total = self.metrics.timeouts_total.saturating_add(1);
        Some(self.record_fallback(FallbackReason::Timeout, is_os_signed))
    }

    /// Sweeps all in-flight requests that have exceeded [`Self::verdict_timeout_ms`]
    /// at `now_ms`, resolving each via [`DriverFailureMode`].
    pub fn poll_timeouts(&mut self, now_ms: u64) -> TimeoutBatch {
        let mut batch = TimeoutBatch::default();
        let timeout_ms = self.verdict_timeout_ms;
        for idx in 0..MAX_IN_FLIGHT {
            let expired = self
                .in_flight
                .get(idx)
                .and_then(|s| *s)
                .filter(|entry| now_ms.saturating_sub(entry.enqueued_at_ms) >= timeout_ms);
            if let Some(entry) = expired {
                if let Some(slot) = self.in_flight.get_mut(idx) {
                    *slot = None;
                }
                self.in_flight_len = self.in_flight_len.saturating_sub(1);
                self.metrics.timeouts_total = self.metrics.timeouts_total.saturating_add(1);
                let decision = self
                    .record_fallback(FallbackReason::Timeout, entry.is_os_signed_or_boot_cached);
                batch.timed_out_count += 1;
                match decision.action {
                    VerdictAction::AuditAllow => batch.fail_safe_allows += 1,
                    VerdictAction::Allow => batch.fail_secure_allows += 1,
                    VerdictAction::Deny => batch.fail_secure_denies += 1,
                }
            }
        }
        self.metrics.current_in_flight = self.in_flight_len;
        batch
    }

    fn record_fallback(
        &mut self,
        reason: FallbackReason,
        is_os_signed_or_boot_cached: bool,
    ) -> FallbackDecision {
        let action = match self.failure_mode {
            DriverFailureMode::FailSafe => {
                self.metrics.fallback_fail_safe_allows =
                    self.metrics.fallback_fail_safe_allows.saturating_add(1);
                VerdictAction::AuditAllow
            }
            DriverFailureMode::FailSecure => {
                if is_os_signed_or_boot_cached {
                    self.metrics.fallback_fail_secure_allows =
                        self.metrics.fallback_fail_secure_allows.saturating_add(1);
                    VerdictAction::Allow
                } else {
                    self.metrics.fallback_fail_secure_denies =
                        self.metrics.fallback_fail_secure_denies.saturating_add(1);
                    VerdictAction::Deny
                }
            }
        };
        FallbackDecision {
            action,
            reason,
            failure_mode: self.failure_mode,
        }
    }
}
