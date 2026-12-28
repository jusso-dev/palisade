//! Minifilter exclusions, trusted-agent / break-glass exemptions, NX pool tags,
//! and dev-only unload guard (#110).
//!
//! Security model:
//! - There is **no** implicit administrator or `SYSTEM` exemption. Only the
//!   explicit trusted-agent list, an active time-bounded break-glass window, or
//!   explicitly audited exclusions can bypass section-sync enforcement.
//! - Every process exclusion requires **both** a path/wildcard pattern and an
//!   Authenticode signer identifier, and always emits an audited exception with
//!   a prominent warning.
//! - Every path interoperability exclusion requires a mandatory non-empty
//!   justification.
//! - Kernel memory allocations use Non-Paged NX pool tags `PlsD` (driver state)
//!   and `PlsC` (cache entries) for HVCI readiness.
//! - Production builds refuse driver unload; only development builds with
//!   `allow_unload_dev_only = true` permit non-mandatory unload.

#![forbid(unsafe_code)]

/// Non-Paged NX kernel pool tag for Palisade minifilter driver allocations (`"PlsD"`).
pub const POOL_TAG_DRIVER: [u8; 4] = *b"PlsD";

/// Little-endian `u32` form of [`POOL_TAG_DRIVER`] passed to `ExAllocatePool2`.
pub const POOL_TAG_DRIVER_U32: u32 = u32::from_le_bytes(POOL_TAG_DRIVER);

/// Non-Paged NX kernel pool tag for Palisade `StreamContext` cache allocations (`"PlsC"`).
pub const POOL_TAG_CACHE: [u8; 4] = *b"PlsC";

/// Little-endian `u32` form of [`POOL_TAG_CACHE`] passed to `ExAllocatePool2`.
pub const POOL_TAG_CACHE_U32: u32 = u32::from_le_bytes(POOL_TAG_CACHE);

/// WDK `POOL_FLAG_NON_PAGED` (NX non-paged pool, never executable; HVCI compliant).
pub const POOL_FLAG_NON_PAGED_NX: u64 = 0x0000_0000_0000_0040;

/// `STATUS_FLT_DO_NOT_DETACH` (`0xC01C0010`), returned when production builds refuse unload.
pub const STATUS_FLT_DO_NOT_DETACH: i32 = i32::from_le_bytes(0xC01C_0010_u32.to_le_bytes());

/// Hard upper bound on a break-glass maintenance window in milliseconds (4 hours).
pub const MAX_BREAK_GLASS_WINDOW_MS: u64 = 4 * 60 * 60 * 1_000;

/// Maximum UTF-8 byte length of a stored exclusion path or wildcard pattern.
pub const MAX_EXCLUSION_PATTERN_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a stored process exclusion signer identifier.
pub const MAX_EXCLUSION_SIGNER_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a path interoperability exclusion justification.
pub const MAX_JUSTIFICATION_BYTES: usize = 192;

/// Default maximum number of process exclusions held in the kernel table.
pub const MAX_PROCESS_EXCLUSIONS: usize = 32;

/// Default maximum number of path interoperability exclusions held in the kernel table.
pub const MAX_PATH_INTEROP_EXCLUSIONS: usize = 32;

/// Maximum number of trusted Palisade agent identities exempted from blocking.
pub const MAX_TRUSTED_AGENTS: usize = 8;

/// Prominent warning emitted whenever a process exclusion is configured or matched.
pub const PROCESS_EXCLUSION_WARNING: &str = "WARNING: process exclusion bypasses pre-execution enforcement for a signed process; audited security exception";

/// Kernel pool allocation descriptor confirming NX-only HVCI-safe allocation policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolTagSpec {
    /// Four-byte ASCII pool tag.
    pub tag: [u8; 4],
    /// Little-endian `u32` representation for `ExAllocatePool2`.
    pub tag_u32: u32,
    /// `POOL_FLAG_*` mask (always Non-Paged NX).
    pub pool_flags: u64,
    /// Must always be `true` so no executable pool pages are ever allocated.
    pub non_executable: bool,
}

impl PoolTagSpec {
    /// Driver state pool specification (`PlsD`, Non-Paged NX).
    pub const DRIVER: Self = Self {
        tag: POOL_TAG_DRIVER,
        tag_u32: POOL_TAG_DRIVER_U32,
        pool_flags: POOL_FLAG_NON_PAGED_NX,
        non_executable: true,
    };

    /// Stream-context verdict cache pool specification (`PlsC`, Non-Paged NX).
    pub const CACHE: Self = Self {
        tag: POOL_TAG_CACHE,
        tag_u32: POOL_TAG_CACHE_U32,
        pool_flags: POOL_FLAG_NON_PAGED_NX,
        non_executable: true,
    };
}

/// Policy controlling whether `FilterUnloadCallback` permits detaching the minifilter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnloadPolicy {
    /// Permits non-mandatory unload **only** in development builds.
    ///
    /// Always `false` in production configurations to prevent local administrator
    /// tampering (`fltmc unload`).
    pub allow_unload_dev_only: bool,
}

/// Reason why a driver unload request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnloadDenyReason {
    /// Production build never permits non-mandatory unload.
    ProductionBuildProtected,
    /// Development build, but `allow_unload_dev_only` is disabled.
    DevUnloadDisabled,
}

/// Outcome of evaluating a `FilterUnloadCallback` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnloadDecision {
    /// Unload is permitted (`STATUS_SUCCESS`).
    Allow,
    /// Unload is refused (`STATUS_FLT_DO_NOT_DETACH`).
    Deny {
        /// Why unload was refused.
        reason: UnloadDenyReason,
        /// `NTSTATUS` returned to Filter Manager.
        ntstatus: i32,
    },
}

impl UnloadPolicy {
    /// Evaluates whether the minifilter may unload.
    ///
    /// Mandatory OS shutdown unloads (`is_mandatory == true`) are honoured so the
    /// machine can shut down cleanly; all interactive/voluntary unload requests
    /// require **both** `is_dev_build == true` and `self.allow_unload_dev_only == true`.
    #[must_use]
    pub const fn evaluate(&self, is_dev_build: bool, is_mandatory: bool) -> UnloadDecision {
        if is_mandatory {
            return UnloadDecision::Allow;
        }
        if !is_dev_build {
            return UnloadDecision::Deny {
                reason: UnloadDenyReason::ProductionBuildProtected,
                ntstatus: STATUS_FLT_DO_NOT_DETACH,
            };
        }
        if !self.allow_unload_dev_only {
            return UnloadDecision::Deny {
                reason: UnloadDenyReason::DevUnloadDisabled,
                ntstatus: STATUS_FLT_DO_NOT_DETACH,
            };
        }
        UnloadDecision::Allow
    }
}

/// Error returned when adding an exclusion rule fails validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExclusionError {
    /// Path or wildcard pattern was empty or whitespace-only.
    EmptyPattern,
    /// Pattern exceeded [`MAX_EXCLUSION_PATTERN_BYTES`].
    PatternTooLong,
    /// Process exclusion was missing a required Authenticode signer.
    MissingSigner,
    /// Signer string exceeded [`MAX_EXCLUSION_SIGNER_BYTES`].
    SignerTooLong,
    /// Path interoperability exclusion was missing a mandatory justification.
    MissingJustification,
    /// Justification exceeded [`MAX_JUSTIFICATION_BYTES`].
    JustificationTooLong,
    /// Fixed-capacity exclusion table is full.
    TableFull,
}

/// Fixed-capacity UTF-8 text buffer (no heap allocation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FixedStr<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> FixedStr<N> {
    const fn empty() -> Self {
        Self {
            bytes: [0u8; N],
            len: 0,
        }
    }

    fn from_str_checked(s: &str) -> Option<Self> {
        let src = s.as_bytes();
        if src.len() > N {
            return None;
        }
        let mut out = Self::empty();
        if let Some(dst) = out.bytes.get_mut(..src.len()) {
            dst.copy_from_slice(src);
            out.len = src.len();
            Some(out)
        } else {
            None
        }
    }

    fn as_str(&self) -> &str {
        self.bytes
            .get(..self.len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }
}

/// Process exclusion entry requiring both a path/wildcard pattern and verified signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessExclusion {
    id: u32,
    pattern: FixedStr<MAX_EXCLUSION_PATTERN_BYTES>,
    signer: FixedStr<MAX_EXCLUSION_SIGNER_BYTES>,
    match_count: u64,
}

impl ProcessExclusion {
    /// Unique identifier of this exclusion rule.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Configured full path or wildcard pattern (`*`, `?`).
    #[must_use]
    pub fn pattern(&self) -> &str {
        self.pattern.as_str()
    }

    /// Required Authenticode signer subject or thumbprint.
    #[must_use]
    pub fn signer(&self) -> &str {
        self.signer.as_str()
    }

    /// Number of times this audited exception has matched.
    #[must_use]
    pub const fn match_count(&self) -> u64 {
        self.match_count
    }
}

/// Path interoperability exclusion entry with mandatory justification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathInteropExclusion {
    id: u32,
    pattern: FixedStr<MAX_EXCLUSION_PATTERN_BYTES>,
    justification: FixedStr<MAX_JUSTIFICATION_BYTES>,
    match_count: u64,
}

impl PathInteropExclusion {
    /// Unique identifier of this interoperability exclusion.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Path prefix or wildcard pattern.
    #[must_use]
    pub fn pattern(&self) -> &str {
        self.pattern.as_str()
    }

    /// Mandatory operational justification recorded with this exclusion.
    #[must_use]
    pub fn justification(&self) -> &str {
        self.justification.as_str()
    }

    /// Number of times this exclusion matched.
    #[must_use]
    pub const fn match_count(&self) -> u64 {
        self.match_count
    }
}

/// Outcome of registering a process exclusion (carries mandatory prominent warning).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessExclusionRegistered {
    /// Assigned exclusion ID.
    pub id: u32,
    /// Prominent warning text surfaced to logs and management console.
    pub warning: &'static str,
}

/// Audited result when an exclusion rule matches a section-sync event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExclusionMatch {
    /// Matched a signed process exclusion (always audited with prominent warning).
    Process {
        /// Matching rule ID.
        exclusion_id: u32,
        /// Prominent warning text attached to the audit event.
        warning: &'static str,
    },
    /// Matched a justified path interoperability exclusion (audited).
    PathInterop {
        /// Matching rule ID.
        exclusion_id: u32,
    },
}

/// Explicit identity of a trusted Palisade agent process allowed to bypass blocking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedAgentEntry {
    /// Live process ID (`0` matches any PID with the same image file ID and signer).
    pub pid: u32,
    /// Process start key (`0` matches any start key when PID is `0`).
    pub start_key: u64,
    /// 128-bit file ID of the agent binary (all zeroes disables file-ID check).
    pub image_file_id: [u8; 16],
    /// Required Authenticode signer identifier.
    signer: FixedStr<MAX_EXCLUSION_SIGNER_BYTES>,
}

impl TrustedAgentEntry {
    /// Creates a trusted agent entry.
    ///
    /// Returns `None` if `signer` is empty or too long, or if both `pid == 0`
    /// and `image_file_id == [0; 16]` (which would create a signer-only wildcard).
    #[must_use]
    pub fn new(pid: u32, start_key: u64, image_file_id: [u8; 16], signer: &str) -> Option<Self> {
        if signer.trim().is_empty() || (pid == 0 && image_file_id == [0u8; 16]) {
            return None;
        }
        let signer = FixedStr::from_str_checked(signer)?;
        Some(Self {
            pid,
            start_key,
            image_file_id,
            signer,
        })
    }

    /// Returns whether a caller matches this trusted agent entry.
    #[must_use]
    pub fn matches(
        &self,
        pid: u32,
        start_key: u64,
        image_file_id: [u8; 16],
        signer: Option<&str>,
    ) -> bool {
        if self.pid == 0 && self.image_file_id == [0u8; 16] {
            return false;
        }
        let Some(caller_signer) = signer else {
            return false;
        };
        if !caller_signer.eq_ignore_ascii_case(self.signer.as_str()) {
            return false;
        }
        if self.image_file_id != [0u8; 16] && self.image_file_id != image_file_id {
            return false;
        }
        if self.pid != 0 && (self.pid != pid || self.start_key != start_key) {
            return false;
        }
        true
    }
}

/// Fixed-capacity list of trusted Palisade agent processes.
#[derive(Debug)]
pub struct TrustedAgentList {
    entries: [Option<TrustedAgentEntry>; MAX_TRUSTED_AGENTS],
    len: usize,
}

impl Default for TrustedAgentList {
    fn default() -> Self {
        Self::new()
    }
}

impl TrustedAgentList {
    /// Creates an empty trusted-agent list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_TRUSTED_AGENTS],
            len: 0,
        }
    }

    /// Adds a trusted agent entry. Returns `false` if full or if the entry is
    /// an invalid signer-only wildcard (`pid == 0` and `image_file_id == [0; 16]`).
    pub fn add(&mut self, entry: TrustedAgentEntry) -> bool {
        if entry.pid == 0 && entry.image_file_id == [0u8; 16] {
            return false;
        }
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = Some(entry);
            self.len += 1;
            true
        } else {
            false
        }
    }

    /// Checks whether the caller is an explicitly trusted agent.
    #[must_use]
    pub fn is_trusted(
        &self,
        pid: u32,
        start_key: u64,
        image_file_id: [u8; 16],
        signer: Option<&str>,
    ) -> bool {
        self.entries
            .iter()
            .take(self.len)
            .flatten()
            .any(|e| e.matches(pid, start_key, image_file_id, signer))
    }

    /// Clears all entries.
    pub fn clear(&mut self) {
        self.entries = [None; MAX_TRUSTED_AGENTS];
        self.len = 0;
    }
}

/// Time-bounded break-glass maintenance state (hard-capped at [`MAX_BREAK_GLASS_WINDOW_MS`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BreakGlassState {
    active_until_ms: Option<u64>,
    activations: u64,
}

impl BreakGlassState {
    /// Creates an inactive break-glass state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_until_ms: None,
            activations: 0,
        }
    }

    /// Activates break-glass for `duration_ms` starting at `now_ms`, clamped to
    /// [`MAX_BREAK_GLASS_WINDOW_MS`].
    pub fn activate(&mut self, now_ms: u64, duration_ms: u64) {
        let clamped = duration_ms.min(MAX_BREAK_GLASS_WINDOW_MS);
        self.active_until_ms = Some(now_ms.saturating_add(clamped));
        self.activations = self.activations.saturating_add(1);
    }

    /// Cancels any active break-glass window immediately.
    pub fn deactivate(&mut self) {
        self.active_until_ms = None;
    }

    /// Returns `true` when break-glass is active at `now_ms`.
    #[must_use]
    pub const fn is_active(&self, now_ms: u64) -> bool {
        match self.active_until_ms {
            Some(until) => now_ms < until,
            None => false,
        }
    }

    /// Total number of break-glass activations observed.
    #[must_use]
    pub const fn activations(&self) -> u64 {
        self.activations
    }
}

/// Fixed-capacity registry of process and path interoperability exclusions.
#[derive(Debug)]
pub struct ExclusionRegistry {
    process: [Option<ProcessExclusion>; MAX_PROCESS_EXCLUSIONS],
    process_len: usize,
    path_interop: [Option<PathInteropExclusion>; MAX_PATH_INTEROP_EXCLUSIONS],
    path_interop_len: usize,
    next_id: u32,
    process_warnings_emitted: u64,
    path_interop_matches: u64,
}

impl Default for ExclusionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ExclusionRegistry {
    /// Creates an empty exclusion registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            process: [None; MAX_PROCESS_EXCLUSIONS],
            process_len: 0,
            path_interop: [None; MAX_PATH_INTEROP_EXCLUSIONS],
            path_interop_len: 0,
            next_id: 1,
            process_warnings_emitted: 0,
            path_interop_matches: 0,
        }
    }

    /// Registers a process exclusion requiring both a path/wildcard pattern and
    /// an Authenticode signer. Emits a prominent warning upon registration.
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError`] if the pattern or signer is missing/too long
    /// or the table is full.
    pub fn add_process_exclusion(
        &mut self,
        pattern: &str,
        signer: &str,
    ) -> Result<ProcessExclusionRegistered, ExclusionError> {
        if pattern.trim().is_empty() {
            return Err(ExclusionError::EmptyPattern);
        }
        if signer.trim().is_empty() {
            return Err(ExclusionError::MissingSigner);
        }
        let pattern = FixedStr::from_str_checked(pattern).ok_or(ExclusionError::PatternTooLong)?;
        let signer = FixedStr::from_str_checked(signer).ok_or(ExclusionError::SignerTooLong)?;
        let slot = self
            .process
            .get_mut(self.process_len)
            .ok_or(ExclusionError::TableFull)?;
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        *slot = Some(ProcessExclusion {
            id,
            pattern,
            signer,
            match_count: 0,
        });
        self.process_len += 1;
        self.process_warnings_emitted = self.process_warnings_emitted.saturating_add(1);
        Ok(ProcessExclusionRegistered {
            id,
            warning: PROCESS_EXCLUSION_WARNING,
        })
    }

    /// Registers a path interoperability exclusion with a mandatory non-empty justification.
    ///
    /// # Errors
    ///
    /// Returns [`ExclusionError`] if `pattern` or `justification` is empty/whitespace-only,
    /// exceeds its maximum length, or the table is full.
    pub fn add_path_interop_exclusion(
        &mut self,
        pattern: &str,
        justification: &str,
    ) -> Result<u32, ExclusionError> {
        if pattern.trim().is_empty() {
            return Err(ExclusionError::EmptyPattern);
        }
        if justification.trim().is_empty() {
            return Err(ExclusionError::MissingJustification);
        }
        let pattern = FixedStr::from_str_checked(pattern).ok_or(ExclusionError::PatternTooLong)?;
        let justification = FixedStr::from_str_checked(justification)
            .ok_or(ExclusionError::JustificationTooLong)?;
        let slot = self
            .path_interop
            .get_mut(self.path_interop_len)
            .ok_or(ExclusionError::TableFull)?;
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        *slot = Some(PathInteropExclusion {
            id,
            pattern,
            justification,
            match_count: 0,
        });
        self.path_interop_len += 1;
        Ok(id)
    }

    /// Checks whether a requesting process (by normalized image path and verified signer)
    /// matches a configured process exclusion.
    pub fn match_process(
        &mut self,
        process_path: &str,
        process_signer: Option<&str>,
    ) -> Option<ExclusionMatch> {
        let signer = process_signer?;
        for slot in self.process.iter_mut().take(self.process_len) {
            if let Some(rule) = slot.as_mut()
                && rule.signer().eq_ignore_ascii_case(signer)
                && wildcard_match_ascii_ci(rule.pattern(), process_path)
            {
                rule.match_count = rule.match_count.saturating_add(1);
                self.process_warnings_emitted = self.process_warnings_emitted.saturating_add(1);
                return Some(ExclusionMatch::Process {
                    exclusion_id: rule.id,
                    warning: PROCESS_EXCLUSION_WARNING,
                });
            }
        }
        None
    }

    /// Checks whether a normalized target path matches a configured path interoperability
    /// exclusion.
    pub fn match_path_interop(&mut self, target_path: &str) -> Option<ExclusionMatch> {
        for slot in self.path_interop.iter_mut().take(self.path_interop_len) {
            if let Some(rule) = slot.as_mut()
                && wildcard_match_ascii_ci(rule.pattern(), target_path)
            {
                rule.match_count = rule.match_count.saturating_add(1);
                self.path_interop_matches = self.path_interop_matches.saturating_add(1);
                return Some(ExclusionMatch::PathInterop {
                    exclusion_id: rule.id,
                });
            }
        }
        None
    }

    /// Number of configured process exclusions.
    #[must_use]
    pub const fn process_exclusion_count(&self) -> usize {
        self.process_len
    }

    /// Number of configured path interoperability exclusions.
    #[must_use]
    pub const fn path_interop_exclusion_count(&self) -> usize {
        self.path_interop_len
    }

    /// Total prominent warnings emitted for process exclusions (registration + runtime hits).
    #[must_use]
    pub const fn process_warnings_emitted(&self) -> u64 {
        self.process_warnings_emitted
    }

    /// Total path interoperability exclusion matches audited.
    #[must_use]
    pub const fn path_interop_matches(&self) -> u64 {
        self.path_interop_matches
    }
}

/// Non-recursive ASCII case-insensitive wildcard matcher supporting `*` and `?`.
///
/// Runs in `O(pattern.len() * text.len())` worst-case time with constant stack space,
/// suitable for `no_std` kernel execution.
#[must_use]
pub fn wildcard_match_ascii_ci(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        let pc = p.get(pi).copied();
        let tc = t.get(ti).copied();
        match (pc, tc) {
            (Some(b'*'), _) => {
                star_pi = Some(pi);
                star_ti = ti;
                pi += 1;
            }
            (Some(b'?'), Some(_)) => {
                pi += 1;
                ti += 1;
            }
            (Some(pb), Some(tb)) if pb.eq_ignore_ascii_case(&tb) => {
                pi += 1;
                ti += 1;
            }
            _ => {
                if let Some(sp) = star_pi {
                    star_ti += 1;
                    ti = star_ti;
                    pi = sp + 1;
                } else {
                    return false;
                }
            }
        }
    }

    while p.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == p.len()
}
