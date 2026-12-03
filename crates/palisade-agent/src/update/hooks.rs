//! Pre- and post-update hook interfaces for enforcement continuity and
//! future kernel-driver upgrade ordering (#66).
//!
//! Hooks run in registration order during [`HookChain::run_pre_update`] and in
//! reverse order during [`HookChain::run_post_update`]. A pre-update failure
//! aborts the update before the running service is stopped, and any hooks that
//! already ran receive a [`HookOutcome::Aborted`] post-update callback so they
//! can restore enforcement state cleanly.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;

use palisade_proto::events::Timestamp;
use palisade_proto::update::AgentVersion;

/// Context passed to pre- and post-update hooks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookContext {
    /// Currently installed agent version prior to the update.
    pub from_version: AgentVersion,
    /// Target version being installed.
    pub to_version: AgentVersion,
    /// Agent data directory holding policy cache, records, and update state.
    pub data_dir: PathBuf,
    /// Path to the verified staged package about to be installed.
    pub package_path: PathBuf,
    /// Whether this transition is an authorised downgrade.
    pub is_downgrade: bool,
    /// Trusted timestamp when the hook is invoked.
    pub now: Timestamp,
}

/// Final outcome reported to [`UpdateHook::post_update`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookOutcome {
    /// The new version installed and passed health-verified commit.
    Committed,
    /// The update failed or timed out and rolled back to the previous version.
    RolledBack,
    /// Pre-update or installation failed without completing rollback.
    Failed,
    /// A subsequent pre-update hook aborted the update before installation began.
    Aborted,
}

/// Error returned by an [`UpdateHook`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookError {
    /// Name of the hook that failed.
    pub hook: String,
    /// Human-readable reason for the failure.
    pub message: String,
}

impl HookError {
    /// Creates a new hook error.
    #[must_use]
    pub fn new(hook: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            hook: hook.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "update hook `{}` failed: {}", self.hook, self.message)
    }
}

impl std::error::Error for HookError {}

/// Lifecycle hook invoked before and after an agent self-update.
///
/// Future kernel-driver upgrades (#8) and enforcement subsystems implement this
/// trait so driver unloading/reloading and cached-policy continuity happen in a
/// deterministic order without leaving an unprotected gap.
pub trait UpdateHook: Send + Sync {
    /// Stable diagnostic name for this hook.
    fn name(&self) -> &'static str;

    /// Runs before the agent service is stopped and the installer executes.
    ///
    /// Returning `Err` aborts the update and rolls back earlier hooks.
    ///
    /// # Errors
    ///
    /// Returns [`HookError`] if the subsystem is not safe to update right now.
    fn pre_update(&self, ctx: &HookContext) -> Result<(), HookError>;

    /// Runs after the update commits, rolls back, fails, or is aborted.
    ///
    /// # Errors
    ///
    /// Returns [`HookError`] if post-update cleanup or re-engagement fails.
    fn post_update(&self, ctx: &HookContext, outcome: HookOutcome) -> Result<(), HookError>;
}

/// Ordered sequence of [`UpdateHook`]s.
#[derive(Default)]
pub struct HookChain {
    hooks: Vec<Box<dyn UpdateHook>>,
}

impl fmt::Debug for HookChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.hooks.iter().map(|h| h.name()).collect();
        f.debug_struct("HookChain").field("hooks", &names).finish()
    }
}

impl HookChain {
    /// Creates an empty hook chain.
    #[must_use]
    pub fn new() -> Self {
        Self { hooks: Vec::new() }
    }

    /// Registers `hook` at the end of the pre-update sequence (and start of the
    /// reverse post-update sequence).
    pub fn push(&mut self, hook: Box<dyn UpdateHook>) {
        self.hooks.push(hook);
    }

    /// Returns the number of registered hooks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.hooks.len()
    }

    /// Returns `true` when no hooks are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }

    /// Runs `pre_update` on every hook in registration order.
    ///
    /// If hook `k` fails, `post_update(..., HookOutcome::Aborted)` is invoked
    /// in reverse order for hooks `0..k` before returning the error.
    ///
    /// # Errors
    ///
    /// Returns the [`HookError`] from the first failing hook.
    pub fn run_pre_update(&self, ctx: &HookContext) -> Result<(), HookError> {
        for (idx, hook) in self.hooks.iter().enumerate() {
            if let Err(err) = hook.pre_update(ctx) {
                for prev in self.hooks[..idx].iter().rev() {
                    if let Err(cleanup_err) = prev.post_update(ctx, HookOutcome::Aborted) {
                        tracing::warn!(
                            hook = prev.name(),
                            error = %cleanup_err,
                            "post_update abort hook failed"
                        );
                    }
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Runs `post_update` on every hook in reverse registration order, returning
    /// any errors encountered without short-circuiting remaining hooks.
    pub fn run_post_update(&self, ctx: &HookContext, outcome: HookOutcome) -> Vec<HookError> {
        let mut errors = Vec::new();
        for hook in self.hooks.iter().rev() {
            if let Err(err) = hook.post_update(ctx, outcome) {
                errors.push(err);
            }
        }
        errors
    }
}

/// Built-in hook that persists an enforcement-continuity marker across the
/// update boundary so the incoming agent (or future driver) knows an authorised
/// update is in progress and preserves active policy enforcement.
#[derive(Clone, Copy, Debug, Default)]
pub struct EnforcementContinuityHook;

/// File name inside `<data_dir>/update/` written by [`EnforcementContinuityHook`].
pub const CONTINUITY_MARKER_FILE: &str = "enforcement-continuity.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct ContinuityMarker {
    from_version: AgentVersion,
    to_version: AgentVersion,
    started_at: Timestamp,
}

impl UpdateHook for EnforcementContinuityHook {
    fn name(&self) -> &'static str {
        "enforcement_continuity"
    }

    fn pre_update(&self, ctx: &HookContext) -> Result<(), HookError> {
        let update_dir = ctx.data_dir.join("update");
        std::fs::create_dir_all(&update_dir)
            .map_err(|e| HookError::new(self.name(), format!("create update dir: {e}")))?;
        let marker = ContinuityMarker {
            from_version: ctx.from_version,
            to_version: ctx.to_version,
            started_at: ctx.now,
        };
        let bytes = serde_json::to_vec(&marker)
            .map_err(|e| HookError::new(self.name(), format!("encode continuity marker: {e}")))?;
        let path = update_dir.join(CONTINUITY_MARKER_FILE);
        let tmp = update_dir.join(format!("{CONTINUITY_MARKER_FILE}.tmp"));
        std::fs::write(&tmp, bytes)
            .map_err(|e| HookError::new(self.name(), format!("write continuity marker: {e}")))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| HookError::new(self.name(), format!("commit continuity marker: {e}")))?;
        Ok(())
    }

    fn post_update(&self, ctx: &HookContext, _outcome: HookOutcome) -> Result<(), HookError> {
        let path = ctx.data_dir.join("update").join(CONTINUITY_MARKER_FILE);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(HookError::new(
                self.name(),
                format!("remove continuity marker: {e}"),
            )),
        }
    }
}
