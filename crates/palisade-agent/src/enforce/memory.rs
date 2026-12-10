//! Memory protection and exploit-mitigation enforcement (#108).
//!
//! The policy side ([`palisade_policy::memory`]) decides what each process
//! gets. This module carries it out:
//!
//! - [`apply_registry_plan`] writes the per-image `MitigationOptions` and
//!   `MitigationAuditOptions` values the OS reads at the next launch, under
//!   Palisade's ownership marker, and [`uninstall_registry_mitigations`]
//!   removes them. Values another tool wrote are never overwritten.
//! - [`CreationMitigations`] is what Palisade sets with the process-thread
//!   mitigation attribute when it launches a process itself.
//! - [`KillOnBanPlanner`] decides which running processes a newly banned
//!   image or module terminates, and [`execute_kills`] records each one
//!   before it terminates it. Protected, critical and never-kill processes
//!   are never terminated; they raise an alert instead.
//! - [`MemoryRuntime`] turns driver and ETW observations into
//!   `memory.*` events and verdicts.
//!
//! The OS seams are traits ([`MitigationRegistry`], [`ProcessTerminator`])
//! with in-memory doubles, so all of this is tested on any OS. Termination
//! goes through the driver's handle (#111); until that lands there is no
//! production [`ProcessTerminator`], and without a driver `kill_on_ban`
//! only reports.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use palisade_policy::memory::events::TerminationReason;
use palisade_policy::memory::plan::relocation_exemption;
use palisade_policy::memory::{
    ApiCallOrigin, ChildImageObservation, FeatureMode, ImageMatcher, ImageRef, MemoryBypass,
    MemoryCapabilities, MemoryEvent, MemoryFeature, MemoryProtectionSettings, MitigationMask,
    ProcessMitigationPlan, ProcessTarget, RegistryImagePlan, classify_api_call,
    detect_image_hijack, plan_process,
};
use palisade_policy::model::Timestamp;

/// The per-image value the OS reads for enforced mitigations.
pub const MITIGATION_OPTIONS: &str = "MitigationOptions";
/// The per-image value the OS reads for audited mitigations.
pub const MITIGATION_AUDIT_OPTIONS: &str = "MitigationAuditOptions";
/// Palisade's ownership marker next to them.
pub const OWNERSHIP_MARKER: &str = "PalisadeMitigationOwner";

// ---------------------------------------------------------------------------
// Per-image registry configuration
// ---------------------------------------------------------------------------

/// The mitigation values of one image's configuration key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageMitigationValues {
    /// `MitigationOptions`, if present.
    pub enforce: Option<MitigationMask>,
    /// `MitigationAuditOptions`, if present.
    pub audit: Option<MitigationMask>,
    /// Whether Palisade's ownership marker is present.
    pub owned: bool,
}

impl ImageMitigationValues {
    fn has_values(&self) -> bool {
        self.enforce.is_some() || self.audit.is_some()
    }
}

/// The per-image mitigation configuration store (the OS registry in
/// production).
pub trait MitigationRegistry {
    /// Reads the values for `image` (a file name such as `app.exe`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the store cannot be read.
    fn read(&self, image: &str) -> io::Result<ImageMitigationValues>;

    /// Writes both values and the ownership marker for `image`, creating
    /// its key if needed. An absent value is written as zero.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the store cannot be written.
    fn write(
        &mut self,
        image: &str,
        enforce: MitigationMask,
        audit: MitigationMask,
    ) -> io::Result<()>;

    /// Removes both values and the marker for `image`. Other values in the
    /// key, and the key itself, are left alone.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the store cannot be written.
    fn clear(&mut self, image: &str) -> io::Result<()>;

    /// Every image name that carries Palisade's ownership marker.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the store cannot be enumerated.
    fn owned_images(&self) -> io::Result<Vec<String>>;
}

/// An in-memory [`MitigationRegistry`] for tests.
#[derive(Clone, Debug, Default)]
pub struct InMemoryMitigationRegistry {
    /// Values by lowercase image name.
    pub images: BTreeMap<String, ImageMitigationValues>,
    /// Image names whose reads or writes fail.
    pub failing: BTreeSet<String>,
}

impl InMemoryMitigationRegistry {
    /// Sets values another tool wrote (no ownership marker).
    pub fn set_foreign(&mut self, image: &str, enforce: MitigationMask) {
        self.images.insert(
            image.to_lowercase(),
            ImageMitigationValues {
                enforce: Some(enforce),
                audit: None,
                owned: false,
            },
        );
    }

    fn check(&self, image: &str) -> io::Result<String> {
        let key = image.to_lowercase();
        if self.failing.contains(&key) {
            return Err(io::Error::other(format!("{image}: simulated failure")));
        }
        Ok(key)
    }
}

impl MitigationRegistry for InMemoryMitigationRegistry {
    fn read(&self, image: &str) -> io::Result<ImageMitigationValues> {
        let key = self.check(image)?;
        Ok(self.images.get(&key).copied().unwrap_or_default())
    }

    fn write(
        &mut self,
        image: &str,
        enforce: MitigationMask,
        audit: MitigationMask,
    ) -> io::Result<()> {
        let key = self.check(image)?;
        self.images.insert(
            key,
            ImageMitigationValues {
                enforce: Some(enforce),
                audit: Some(audit),
                owned: true,
            },
        );
        Ok(())
    }

    fn clear(&mut self, image: &str) -> io::Result<()> {
        let key = self.check(image)?;
        self.images.remove(&key);
        Ok(())
    }

    fn owned_images(&self) -> io::Result<Vec<String>> {
        Ok(self
            .images
            .iter()
            .filter(|(_, v)| v.owned)
            .map(|(k, _)| k.clone())
            .collect())
    }
}

/// What [`apply_registry_plan`] did.
#[derive(Debug, Default)]
pub struct RegistryApplyReport {
    /// One `memory.mitigation_applied` event per image written.
    pub applied: Vec<MemoryEvent>,
    /// Images whose values already matched.
    pub unchanged: Vec<String>,
    /// Palisade-owned images no longer in the plan, whose values were removed.
    pub removed: Vec<String>,
    /// Images configured by another tool, left alone.
    pub managed_elsewhere: Vec<String>,
    /// Images that failed, with the error.
    pub errors: Vec<(String, io::Error)>,
}

/// Whether `name` is a plain image file name, safe to use as a key name.
#[must_use]
pub fn valid_image_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['\\', '/', '\0'])
}

/// Brings the per-image configuration in line with `plans`.
///
/// Images carrying values another tool wrote are reported and skipped.
/// Palisade-owned images that are no longer planned are cleared. The OS
/// reads these values at process launch, so running processes keep their
/// mitigations until they restart.
pub fn apply_registry_plan(
    registry: &mut dyn MitigationRegistry,
    plans: &[RegistryImagePlan],
) -> RegistryApplyReport {
    let mut report = RegistryApplyReport::default();
    let mut planned = BTreeSet::new();
    for plan in plans {
        let name = plan.image_name.to_lowercase();
        if !valid_image_name(&name) {
            report.errors.push((
                plan.image_name.clone(),
                io::Error::new(io::ErrorKind::InvalidInput, "not a plain image file name"),
            ));
            continue;
        }
        planned.insert(name.clone());
        let current = match registry.read(&name) {
            Ok(v) => v,
            Err(e) => {
                report.errors.push((name, e));
                continue;
            }
        };
        if current.has_values() && !current.owned {
            report.managed_elsewhere.push(name);
            continue;
        }
        if current.owned
            && current.enforce == Some(plan.enforce)
            && current.audit == Some(plan.audit)
        {
            report.unchanged.push(name);
            continue;
        }
        match registry.write(&name, plan.enforce, plan.audit) {
            Ok(()) => report.applied.push(MemoryEvent::MitigationApplied {
                image: name,
                flags: plan.enforce,
                audit_flags: plan.audit,
                features: palisade_policy::memory::flags::features_in(
                    plan.enforce.union(plan.audit),
                ),
            }),
            Err(e) => report.errors.push((name, e)),
        }
    }
    match registry.owned_images() {
        Ok(owned) => {
            for name in owned {
                let lower = name.to_lowercase();
                if planned.contains(&lower) {
                    continue;
                }
                match registry.clear(&lower) {
                    Ok(()) => report.removed.push(lower),
                    Err(e) => report.errors.push((lower, e)),
                }
            }
        }
        Err(e) => report.errors.push((String::new(), e)),
    }
    report
}

/// Removes every Palisade-owned per-image value, for uninstall.
///
/// # Errors
///
/// Returns the first error; images before it are already cleared.
pub fn uninstall_registry_mitigations(
    registry: &mut dyn MitigationRegistry,
) -> io::Result<Vec<String>> {
    let mut removed = Vec::new();
    for name in registry.owned_images()? {
        registry.clear(&name)?;
        removed.push(name);
    }
    Ok(removed)
}

/// The OS registry backend, under the image file execution options key.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsMitigationRegistry;

#[cfg(windows)]
mod win_registry {
    use std::io;

    const NOT_FOUND: i32 = 0x8007_0002_u32.cast_signed();
    const PATH_NOT_FOUND: i32 = 0x8007_0003_u32.cast_signed();
    const ACCESS_DENIED: i32 = 0x8007_0005_u32.cast_signed();

    pub fn is_not_found(code: i32) -> bool {
        matches!(code, NOT_FOUND | PATH_NOT_FOUND)
    }

    pub fn to_io(context: &str, code: i32) -> io::Error {
        let kind = match code {
            NOT_FOUND | PATH_NOT_FOUND => io::ErrorKind::NotFound,
            ACCESS_DENIED => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, format!("{context}: HRESULT {code:#010x}"))
    }

    pub fn key_path(image: &str) -> String {
        format!("{}\\{image}", crate::profile::os_ids::IFEO)
    }
}

#[cfg(windows)]
impl MitigationRegistry for WindowsMitigationRegistry {
    fn read(&self, image: &str) -> io::Result<ImageMitigationValues> {
        use win_registry::{is_not_found, key_path, to_io};
        let path = key_path(image);
        let key = match windows_registry::LOCAL_MACHINE.open(&path) {
            Ok(k) => k,
            Err(e) if is_not_found(e.code().0) => return Ok(ImageMitigationValues::default()),
            Err(e) => return Err(to_io(&path, e.code().0)),
        };
        let mask = |name: &str| -> io::Result<Option<MitigationMask>> {
            match key.get_value(name) {
                Ok(v) => MitigationMask::from_registry_bytes(&v)
                    .map(Some)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{path}\\{name}: unexpected length {}", v.len()),
                        )
                    }),
                Err(e) if is_not_found(e.code().0) => Ok(None),
                Err(e) => Err(to_io(name, e.code().0)),
            }
        };
        let owned = match key.get_u32(OWNERSHIP_MARKER) {
            Ok(v) => v == 1,
            Err(e) if is_not_found(e.code().0) => false,
            Err(e) => return Err(to_io(OWNERSHIP_MARKER, e.code().0)),
        };
        Ok(ImageMitigationValues {
            enforce: mask(MITIGATION_OPTIONS)?,
            audit: mask(MITIGATION_AUDIT_OPTIONS)?,
            owned,
        })
    }

    fn write(
        &mut self,
        image: &str,
        enforce: MitigationMask,
        audit: MitigationMask,
    ) -> io::Result<()> {
        use win_registry::{key_path, to_io};
        let path = key_path(image);
        let key = windows_registry::LOCAL_MACHINE
            .create(&path)
            .map_err(|e| to_io(&path, e.code().0))?;
        // Marker first, so a partial write is still recognised as ours.
        key.set_u32(OWNERSHIP_MARKER, 1)
            .map_err(|e| to_io(OWNERSHIP_MARKER, e.code().0))?;
        key.set_bytes(
            MITIGATION_OPTIONS,
            windows_registry::Type::Bytes,
            &enforce.to_registry_bytes(),
        )
        .map_err(|e| to_io(MITIGATION_OPTIONS, e.code().0))?;
        key.set_bytes(
            MITIGATION_AUDIT_OPTIONS,
            windows_registry::Type::Bytes,
            &audit.to_registry_bytes(),
        )
        .map_err(|e| to_io(MITIGATION_AUDIT_OPTIONS, e.code().0))
    }

    fn clear(&mut self, image: &str) -> io::Result<()> {
        use win_registry::{is_not_found, key_path, to_io};
        let path = key_path(image);
        let key = match windows_registry::LOCAL_MACHINE.open(&path) {
            Ok(k) => k,
            Err(e) if is_not_found(e.code().0) => return Ok(()),
            Err(e) => return Err(to_io(&path, e.code().0)),
        };
        // Marker last, so an interrupted clear is retried.
        for name in [
            MITIGATION_OPTIONS,
            MITIGATION_AUDIT_OPTIONS,
            OWNERSHIP_MARKER,
        ] {
            match key.remove_value(name) {
                Ok(()) => {}
                Err(e) if is_not_found(e.code().0) => {}
                Err(e) => return Err(to_io(name, e.code().0)),
            }
        }
        Ok(())
    }

    fn owned_images(&self) -> io::Result<Vec<String>> {
        use win_registry::{is_not_found, to_io};
        let root = crate::profile::os_ids::IFEO;
        let key = match windows_registry::LOCAL_MACHINE.open(root) {
            Ok(k) => k,
            Err(e) if is_not_found(e.code().0) => return Ok(Vec::new()),
            Err(e) => return Err(to_io(root, e.code().0)),
        };
        let mut out = Vec::new();
        for name in key.keys().map_err(|e| to_io(root, e.code().0))? {
            if self.read(&name).is_ok_and(|v| v.owned) {
                out.push(name);
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Launch-time mitigations
// ---------------------------------------------------------------------------

/// The no-child-process value of the child-process creation attribute.
pub const CHILD_PROCESS_RESTRICTED: u32 = 0x1;

/// What Palisade sets when it creates a process itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CreationMitigations {
    /// The mitigation-policy attribute words.
    pub mitigation_policy: MitigationMask,
    /// The child-process attribute, if set.
    pub child_process_policy: Option<u32>,
}

impl CreationMitigations {
    /// The attributes for a process Palisade launches with `plan`.
    #[must_use]
    pub fn from_plan(plan: &ProcessMitigationPlan) -> Self {
        Self {
            mitigation_policy: plan.enforce,
            child_process_policy: plan
                .child_process_attribute
                .then_some(CHILD_PROCESS_RESTRICTED),
        }
    }

    /// Whether nothing is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mitigation_policy.is_empty() && self.child_process_policy.is_none()
    }
}

// ---------------------------------------------------------------------------
// Processes and the never-kill guard
// ---------------------------------------------------------------------------

/// A running process, as the agent enumerated it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunningProcess {
    /// Process ID.
    pub pid: u32,
    /// Main image.
    pub image: ImageRef,
    /// Ancestors, nearest first.
    pub ancestors: Vec<ImageRef>,
    /// The process user's SID.
    pub user: Option<String>,
    /// Loaded modules.
    pub modules: Vec<ImageRef>,
    /// Mitigations the OS reports for it.
    pub mitigations: MitigationMask,
    /// The OS marks it critical: terminating it stops the system.
    pub critical: bool,
    /// It runs as a protected process.
    pub protected: bool,
}

impl RunningProcess {
    /// The planner's view of it.
    #[must_use]
    pub fn target(&self) -> ProcessTarget {
        ProcessTarget {
            image: self.image.clone(),
            ancestors: self.ancestors.clone(),
            existing: self.mitigations,
            launched_by_palisade: false,
        }
    }
}

/// OS processes the agent never terminates, under the system directory.
pub const BUILTIN_NEVER_KILL: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "fontdrvhost.exe",
    "dwm.exe",
];

/// Decides whether a process may be terminated.
#[derive(Clone, Debug)]
pub struct NeverKillGuard {
    system32: String,
    agent_pid: u32,
    extra: Vec<ImageMatcher>,
}

impl NeverKillGuard {
    /// A guard for a system whose root is `system_root` (such as
    /// `C:\Windows`), the agent's own PID, and the policy's extra list.
    #[must_use]
    pub fn new(system_root: &str, agent_pid: u32, extra: Vec<ImageMatcher>) -> Self {
        let root = system_root.trim_end_matches(['\\', '/']);
        Self {
            system32: palisade_core::upcase::fold(&format!("{root}\\System32\\")),
            agent_pid,
            extra,
        }
    }

    /// Why `p` must never be terminated, or `None` if it may be.
    #[must_use]
    pub fn spared(&self, p: &RunningProcess) -> Option<&'static str> {
        if p.pid <= 4 {
            return Some("system_process");
        }
        if p.pid == self.agent_pid {
            return Some("agent");
        }
        if p.critical {
            return Some("critical_process");
        }
        if p.protected {
            return Some("protected_process");
        }
        let path = palisade_core::upcase::fold(&p.image.path.replace('/', "\\"));
        if let Some(name) = path.strip_prefix(&self.system32)
            && BUILTIN_NEVER_KILL
                .iter()
                .any(|n| palisade_core::upcase::fold(n) == name)
        {
            return Some("builtin_never_kill");
        }
        if self.extra.iter().any(|m| m.matches(&p.image)) {
            return Some("never_kill_list");
        }
        None
    }
}

/// Terminates processes. Production goes through the driver's handle (#111).
pub trait ProcessTerminator {
    /// Terminates `pid`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the process could not be terminated.
    fn terminate(&mut self, pid: u32) -> io::Result<()>;
}

/// A [`ProcessTerminator`] that records the PIDs it was asked to terminate.
#[derive(Clone, Debug, Default)]
pub struct RecordingTerminator {
    /// Terminated PIDs, in order.
    pub terminated: Vec<u32>,
    /// PIDs whose termination fails.
    pub failing: BTreeSet<u32>,
}

impl ProcessTerminator for RecordingTerminator {
    fn terminate(&mut self, pid: u32) -> io::Result<()> {
        if self.failing.contains(&pid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("pid {pid}: access denied"),
            ));
        }
        self.terminated.push(pid);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Kill on ban
// ---------------------------------------------------------------------------

/// An image or module a policy change just banned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BannedImage {
    /// The rule that bans it.
    pub rule_id: String,
    /// What it matches.
    pub matcher: ImageMatcher,
}

/// One process `kill_on_ban` acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillDecision {
    /// The process.
    pub pid: u32,
    /// The event recorded before anything else happens.
    pub event: MemoryEvent,
    /// Whether to terminate it.
    pub terminate: bool,
}

/// Plans `kill_on_ban` after a policy change.
#[derive(Clone, Debug)]
pub struct KillOnBanPlanner {
    mode: FeatureMode,
    guard: NeverKillGuard,
}

impl KillOnBanPlanner {
    /// A planner for `settings` on an endpoint with `caps`. Without the
    /// driver, `enforce` degrades to report-only (#113).
    #[must_use]
    pub fn new(
        settings: &MemoryProtectionSettings,
        caps: MemoryCapabilities,
        guard: NeverKillGuard,
    ) -> Self {
        let mut mode = settings.mode(MemoryFeature::KillOnBan);
        if mode == FeatureMode::Enforce && !caps.driver {
            mode = FeatureMode::Audit;
        }
        Self { mode, guard }
    }

    /// The mode it runs in.
    #[must_use]
    pub const fn mode(&self) -> FeatureMode {
        self.mode
    }

    /// Every process running, or with a module loaded from, a banned image.
    #[must_use]
    pub fn plan(&self, processes: &[RunningProcess], bans: &[BannedImage]) -> Vec<KillDecision> {
        if self.mode == FeatureMode::Off || bans.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for p in processes {
            let (rule, reason, modules) =
                if let Some(b) = bans.iter().find(|b| b.matcher.matches(&p.image)) {
                    (
                        b.rule_id.clone(),
                        TerminationReason::BannedImage,
                        Vec::new(),
                    )
                } else {
                    let hits: Vec<(&BannedImage, &ImageRef)> = p
                        .modules
                        .iter()
                        .filter_map(|m| bans.iter().find(|b| b.matcher.matches(m)).map(|b| (b, m)))
                        .collect();
                    let Some((first, _)) = hits.first() else {
                        continue;
                    };
                    (
                        first.rule_id.clone(),
                        TerminationReason::BannedModule,
                        hits.iter().map(|(_, m)| m.path.clone()).collect(),
                    )
                };
            let spared = self.guard.spared(p);
            let terminate = self.mode == FeatureMode::Enforce && spared.is_none();
            out.push(KillDecision {
                pid: p.pid,
                terminate,
                event: MemoryEvent::ProcessTerminated {
                    pid: p.pid,
                    image: p.image.path.clone(),
                    user: p.user.clone(),
                    modules,
                    rule,
                    reason,
                    terminated: terminate,
                    spared: match (spared, self.mode) {
                        (Some(why), _) => Some(why.to_owned()),
                        (None, FeatureMode::Audit) => Some("report_only".to_owned()),
                        (None, _) => None,
                    },
                },
            });
        }
        out
    }
}

/// Records each decision's event, then terminates the processes marked for
/// it. A failed termination adds a second event saying so.
pub fn execute_kills(
    decisions: Vec<KillDecision>,
    terminator: &mut dyn ProcessTerminator,
    sink: &mut Vec<MemoryEvent>,
) -> Vec<(u32, io::Error)> {
    let mut errors = Vec::new();
    for d in decisions {
        let failed = d.event.clone();
        sink.push(d.event);
        if !d.terminate {
            continue;
        }
        if let Err(e) = terminator.terminate(d.pid) {
            if let MemoryEvent::ProcessTerminated {
                pid,
                image,
                user,
                modules,
                rule,
                reason,
                ..
            } = failed
            {
                sink.push(MemoryEvent::ProcessTerminated {
                    pid,
                    image,
                    user,
                    modules,
                    rule,
                    reason,
                    terminated: false,
                    spared: Some(format!("terminate_failed: {e}")),
                });
            }
            errors.push((d.pid, e));
        }
    }
    errors
}

// ---------------------------------------------------------------------------
// Runtime observations
// ---------------------------------------------------------------------------

/// What to do about one observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeAction {
    /// Report only.
    Report,
    /// Deny the operation (the driver fails the callback).
    Block,
    /// Terminate this process.
    Terminate(u32),
}

/// The events and action for one observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeVerdict {
    /// Events, in order.
    pub events: Vec<MemoryEvent>,
    /// What to do.
    pub action: RuntimeAction,
}

/// A loaded library, for the relocation check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryLoad {
    /// The library.
    pub library: ImageRef,
    /// The image opted into address randomisation.
    pub dynamic_base: bool,
    /// The image has a relocation section.
    pub has_relocations: bool,
}

/// Turns driver and ETW observations into verdicts (#108).
#[derive(Clone, Debug)]
pub struct MemoryRuntime {
    settings: MemoryProtectionSettings,
    bypasses: Vec<MemoryBypass>,
    caps: MemoryCapabilities,
    guard: NeverKillGuard,
}

impl MemoryRuntime {
    /// A runtime for `settings`, the active bypasses, and the endpoint's
    /// capabilities.
    #[must_use]
    pub fn new(
        settings: MemoryProtectionSettings,
        bypasses: Vec<MemoryBypass>,
        caps: MemoryCapabilities,
        guard: NeverKillGuard,
    ) -> Self {
        Self {
            settings,
            bypasses,
            caps,
            guard,
        }
    }

    /// The plan for `p` at `now`.
    #[must_use]
    pub fn plan(&self, p: &RunningProcess, now: Timestamp) -> ProcessMitigationPlan {
        plan_process(&self.settings, &self.bypasses, self.caps, &p.target(), now)
    }

    fn mode(&self, p: &RunningProcess, feature: MemoryFeature, now: Timestamp) -> FeatureMode {
        self.plan(p, now).effective(feature)
    }

    fn terminate_or_spare(
        &self,
        p: &RunningProcess,
        mut events: Vec<MemoryEvent>,
        rule: &str,
        reason: TerminationReason,
    ) -> RuntimeVerdict {
        let spared = self.guard.spared(p);
        events.push(MemoryEvent::ProcessTerminated {
            pid: p.pid,
            image: p.image.path.clone(),
            user: p.user.clone(),
            modules: Vec::new(),
            rule: rule.to_owned(),
            reason,
            terminated: spared.is_none(),
            spared: spared.map(str::to_owned),
        });
        RuntimeVerdict {
            events,
            action: if spared.is_none() {
                RuntimeAction::Terminate(p.pid)
            } else {
                RuntimeAction::Report
            },
        }
    }

    /// Code in `p` ran from a data page.
    #[must_use]
    pub fn on_nx_violation(&self, p: &RunningProcess, now: Timestamp) -> Option<RuntimeVerdict> {
        let mode = self.mode(p, MemoryFeature::NxEnforce, now);
        if mode == FeatureMode::Off {
            return None;
        }
        let events = vec![MemoryEvent::NxViolation {
            image: p.image.path.clone(),
            mode,
        }];
        Some(if mode == FeatureMode::Enforce {
            self.terminate_or_spare(
                p,
                events,
                MemoryFeature::NxEnforce.as_str(),
                TerminationReason::NxViolation,
            )
        } else {
            RuntimeVerdict {
                events,
                action: RuntimeAction::Report,
            }
        })
    }

    /// `p` is loading `load`. Reports, or blocks, a library that cannot be
    /// relocated when `force_relocate_images` is on and no bypass exempts it.
    #[must_use]
    pub fn on_library_load(
        &self,
        p: &RunningProcess,
        load: &LibraryLoad,
        now: Timestamp,
    ) -> Option<RuntimeVerdict> {
        let mode = self.mode(p, MemoryFeature::ForceRelocateImages, now);
        if mode == FeatureMode::Off || load.has_relocations {
            return None;
        }
        if relocation_exemption(&self.bypasses, &p.target(), &load.library, now).is_some() {
            return None;
        }
        Some(RuntimeVerdict {
            events: vec![MemoryEvent::RelocationViolation {
                image: p.image.path.clone(),
                library: Some(load.library.path.clone()),
                mode,
            }],
            action: if mode == FeatureMode::Enforce && self.caps.driver {
                RuntimeAction::Block
            } else {
                RuntimeAction::Report
            },
        })
    }

    /// A sensitive API call in `p`.
    #[must_use]
    pub fn on_api_call(
        &self,
        p: &RunningProcess,
        origin: &ApiCallOrigin,
        now: Timestamp,
    ) -> Option<RuntimeVerdict> {
        let mode = self.mode(p, MemoryFeature::ShellcodeApiGuard, now);
        if mode == FeatureMode::Off {
            return None;
        }
        let finding = classify_api_call(origin, &self.settings.effective_shellcode_apis())?;
        let events = vec![MemoryEvent::ShellcodeApiCall {
            image: p.image.path.clone(),
            api: finding.api,
            caller_region: finding.caller_region,
            protection: finding.protection,
            mode,
        }];
        Some(if mode == FeatureMode::Enforce {
            // Deny the call first; repeated attempts are the driver's to
            // count. The process is terminated as the issue requires for
            // unauthorised calls, unless it may never be.
            let mut v = self.terminate_or_spare(
                p,
                events,
                MemoryFeature::ShellcodeApiGuard.as_str(),
                TerminationReason::ShellcodeApiCall,
            );
            if v.action == RuntimeAction::Report {
                v.action = RuntimeAction::Block;
            }
            v
        } else {
            RuntimeVerdict {
                events,
                action: RuntimeAction::Report,
            }
        })
    }

    /// `child` was just created from `obs.parent`. Verifies its image when
    /// the parent is listed.
    #[must_use]
    pub fn on_child_created(
        &self,
        child: &RunningProcess,
        obs: &ChildImageObservation,
        now: Timestamp,
    ) -> Option<RuntimeVerdict> {
        if !self.settings.verifies_children_of(&obs.parent) {
            return None;
        }
        // The parent's plan decides, so a bypass for the parent covers it.
        let parent = RunningProcess {
            image: obs.parent.clone(),
            ..RunningProcess::default()
        };
        let mode = self.mode(&parent, MemoryFeature::ImageHijackDetect, now);
        if mode == FeatureMode::Off {
            return None;
        }
        let indicators = detect_image_hijack(obs);
        if indicators.is_empty() {
            return None;
        }
        let events = vec![MemoryEvent::ImageHijack {
            parent: obs.parent.path.clone(),
            requested_image: obs.requested_path.clone(),
            actual_image: obs.mapped_path.clone(),
            indicators,
            mode,
        }];
        Some(if mode == FeatureMode::Enforce {
            self.terminate_or_spare(
                child,
                events,
                MemoryFeature::ImageHijackDetect.as_str(),
                TerminationReason::ImageHijack,
            )
        } else {
            RuntimeVerdict {
                events,
                action: RuntimeAction::Report,
            }
        })
    }
}

#[cfg(test)]
mod tests;
