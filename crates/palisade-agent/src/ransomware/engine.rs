//! [`RansomwareEngine`]: every layer, for one activity at a time (#180).
//!
//! The minifilter (#8) and the process, service and registry monitors call
//! [`RansomwareEngine::observe`] **before** an operation takes effect, with
//! the data being written when there is any. The [`Outcome`] says whether to
//! let it happen, whether a detection fired, and what was logged. When the
//! operation would destroy a protected original and is let through, the
//! engine has already copied the original into the first-offence buffer.
//!
//! In `restrict` mode, once a process tree is detected every later
//! modification by that tree is blocked, so a tree that survives containment
//! (or races it) still cannot encrypt more files.
//!
//! The decision path is in memory and bounded (no file reads besides the
//! buffer copy), well inside the 200 ms the kill decision must take.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use palisade_core::platform::{Clock, MonotonicTime, ProcessKey, UtcTime};

use super::{
    Actor, Detection, DetectionKind, Mode, Severity, Verdict,
    behaviour::{Counts, FileEvent, Scorer, Trigger},
    buffer::{BackupStore, FirstOffenceBuffer, Preserve},
    canary::{CanaryCheck, CanarySet},
    config::RansomwareProtection,
    locations::{self, FileOp, ProtectedSet},
    matcher::any_matches,
    recovery::{self, ServiceChange, Technique},
    response::{Containment, EvidenceBundle, Responder},
};

/// One thing a process is about to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Activity {
    /// A file operation.
    File(FileEvent),
    /// The process is starting, with its command line in the actor.
    ProcessStart,
    /// The process is deleting shadow copies through the shadow-copy API.
    ShadowApiDelete,
    /// The process is changing a service.
    Service {
        /// The service's short name.
        name: String,
        /// The change.
        change: ServiceChange,
    },
    /// The process is writing to a registry key.
    RegistryWrite {
        /// The key, as `HKLM\...` or `HKU\...`.
        key: String,
    },
}

/// What to do about one activity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Allow, log or block.
    pub verdict: Verdict,
    /// The detection it raised, if any.
    pub detection: Option<Detection>,
    /// What was logged without a detection: a canary read, or an operation
    /// `restrict` would refuse, in `detect`.
    pub logged: Option<String>,
    /// Whether an original was copied into the first-offence buffer first.
    pub backed_up: bool,
}

impl Outcome {
    const fn allow() -> Self {
        Self {
            verdict: Verdict::Allow,
            detection: None,
            logged: None,
            backed_up: false,
        }
    }
}

/// The engine.
#[derive(Debug)]
pub struct RansomwareEngine {
    config: RansomwareProtection,
    protected: ProtectedSet,
    canaries: CanarySet,
    scorer: Scorer,
    buffer: FirstOffenceBuffer,
    containment: Containment,
    detected: BTreeSet<ProcessKey>,
}

impl RansomwareEngine {
    /// An engine for `config`, with the resolved protected locations and
    /// planned canaries.
    ///
    /// # Errors
    ///
    /// The configuration's problems ([`RansomwareProtection::validate`]).
    pub fn new(
        config: RansomwareProtection,
        protected: ProtectedSet,
        canaries: CanarySet,
    ) -> Result<Self, Vec<String>> {
        config.validate()?;
        Ok(Self {
            scorer: Scorer::new(&config.behaviour, config.response.top_files),
            buffer: FirstOffenceBuffer::new(&config.buffer),
            config,
            protected,
            canaries,
            containment: Containment::new(),
            detected: BTreeSet::new(),
        })
    }

    /// The settings.
    #[must_use]
    pub const fn config(&self) -> &RansomwareProtection {
        &self.config
    }

    /// The planted canaries, so inventory and learning can skip them.
    #[must_use]
    pub const fn canaries(&self) -> &CanarySet {
        &self.canaries
    }

    /// The first-offence buffer.
    #[must_use]
    pub const fn buffer(&self) -> &FirstOffenceBuffer {
        &self.buffer
    }

    /// Whether `tree` has been detected.
    #[must_use]
    pub fn is_detected(&self, tree: ProcessKey) -> bool {
        self.detected.contains(&tree)
    }

    /// Decides `activity` by `actor`, before it takes effect.
    pub fn observe<S: BackupStore + ?Sized, C: Clock + ?Sized>(
        &mut self,
        store: &mut S,
        clock: &C,
        actor: &Actor,
        activity: &Activity,
    ) -> Outcome {
        if self.config.mode == Mode::Off || actor.is_agent {
            return Outcome::allow();
        }
        match activity {
            Activity::File(event) => self.on_file(store, clock, actor, event),
            Activity::ProcessStart => {
                let found = recovery::check_process(&self.config, actor);
                self.on_recovery(clock, actor, found)
            }
            Activity::ShadowApiDelete => {
                let found = recovery::check_api_delete(&self.config, actor);
                self.on_recovery(clock, actor, found)
            }
            Activity::Service { name, change } => {
                let found = recovery::check_service(&self.config, actor, name, *change);
                self.on_recovery(clock, actor, found)
            }
            Activity::RegistryWrite { key } => {
                let verdict = locations::check_registry(&self.config, actor, key);
                Outcome {
                    verdict,
                    logged: (verdict != Verdict::Allow)
                        .then(|| format!("registry write to frozen key {key}")),
                    ..Outcome::allow()
                }
            }
        }
    }

    /// Runs the containment for `detection` once per tree, and builds the
    /// evidence bundle. `started` is when the triggering activity was seen.
    pub fn contain<R: Responder + ?Sized, C: Clock + ?Sized>(
        &mut self,
        responder: &mut R,
        clock: &C,
        detection: &Detection,
        started: MonotonicTime,
    ) -> Option<EvidenceBundle> {
        let backed_up = self.buffer.kept_for(detection.tree_root());
        self.containment.respond(
            responder,
            detection,
            self.config.response.auto_block,
            started,
            || clock.monotonic(),
            backed_up,
        )
    }

    /// Forgets `tree` once it has exited.
    pub fn tree_exited(&mut self, tree: ProcessKey) {
        self.scorer.forget(tree);
        self.containment.forget(tree);
        self.detected.remove(&tree);
    }

    fn on_file<S: BackupStore + ?Sized, C: Clock + ?Sized>(
        &mut self,
        store: &mut S,
        clock: &C,
        actor: &Actor,
        event: &FileEvent,
    ) -> Outcome {
        let mode = self.config.mode;
        let (path, op) = file_op(event);

        // A canary: any change is a detection at once.
        if self.config.canary.enabled {
            // Renaming another file over a canary replaces it, too.
            let check = match (&op, self.canaries.check(path, &op, false)) {
                (FileOp::Rename { to }, CanaryCheck::NotCanary) => {
                    self.canaries.check(to, &op, false)
                }
                (_, check) => check,
            };
            match check {
                CanaryCheck::Tripped { path, operation } => {
                    let verdict = Verdict::refused_in(mode);
                    let detection = self.detect(
                        clock,
                        actor,
                        DetectionKind::Canary {
                            path: path.clone(),
                            operation: operation.to_owned(),
                        },
                        verdict == Verdict::Block,
                        None,
                        vec![path],
                    );
                    if mode == Mode::Restrict {
                        self.detected.insert(actor.tree_root);
                    }
                    return Outcome {
                        verdict,
                        detection: Some(detection),
                        ..Outcome::allow()
                    };
                }
                CanaryCheck::Read(path) => {
                    return Outcome {
                        logged: Some(format!("canary read: {path}")),
                        ..Outcome::allow()
                    };
                }
                CanaryCheck::NotCanary => {}
            }
        }

        // A detected tree may change nothing more in `restrict`.
        if mode == Mode::Restrict && op.modifies() && self.detected.contains(&actor.tree_root) {
            return Outcome {
                verdict: Verdict::Block,
                logged: Some(format!("{} by a detected process tree", op.name())),
                ..Outcome::allow()
            };
        }

        let (mut verdict, refusal) = self.protected.check(&self.config, actor, path, &op);
        let mut logged = refusal.map(|r| format!("{} of protected file {}", r.operation, r.path));

        let mut detection = None;
        if self.config.behaviour.enabled && !any_matches(&self.config.behaviour.exclusions, actor) {
            let observation = self
                .scorer
                .observe(actor.tree_root, clock.monotonic(), event);
            if let Some(trigger) = observation.triggered {
                let refused = Verdict::refused_in(mode);
                if refused == Verdict::Block {
                    verdict = Verdict::Block;
                } else if verdict == Verdict::Allow && op.modifies() {
                    verdict = refused;
                }
                detection = Some(self.behaviour_detection(
                    clock,
                    actor,
                    trigger,
                    verdict == Verdict::Block,
                ));
                self.detected.insert(actor.tree_root);
                logged.get_or_insert_with(|| "behavioural detection".to_owned());
            }
        }

        let mut backed_up = false;
        if verdict != Verdict::Block
            && op.destroys_original()
            && !locations::is_authorised(&self.config, actor)
            && self.worth_keeping(path)
        {
            backed_up = matches!(
                self.buffer
                    .preserve(store, actor.tree_root, path, clock.monotonic()),
                Preserve::Kept(_) | Preserve::AlreadyKept
            );
        }

        Outcome {
            verdict,
            detection,
            logged,
            backed_up,
        }
    }

    /// Whether the buffer keeps `path`'s original: a file with a protected
    /// extension anywhere (behavioural blocking also covers files outside
    /// the protected locations), or any file in a protected location when
    /// every extension is protected.
    fn worth_keeping(&self, path: &str) -> bool {
        if self.config.protected_extensions.is_empty() {
            self.protected.in_location(path)
        } else {
            self.config
                .is_protected_extension(super::extension(path).as_deref())
        }
    }

    fn on_recovery<C: Clock + ?Sized>(
        &mut self,
        clock: &C,
        actor: &Actor,
        found: Option<(Technique, Verdict)>,
    ) -> Outcome {
        let Some((technique, verdict)) = found else {
            return Outcome::allow();
        };
        let detection = self.detect(
            clock,
            actor,
            DetectionKind::RecoveryTamper { technique },
            verdict == Verdict::Block,
            None,
            Vec::new(),
        );
        if self.config.mode == Mode::Restrict {
            self.detected.insert(actor.tree_root);
        }
        Outcome {
            verdict,
            detection: Some(detection),
            ..Outcome::allow()
        }
    }

    fn behaviour_detection<C: Clock + ?Sized>(
        &self,
        clock: &C,
        actor: &Actor,
        trigger: Trigger,
        blocked: bool,
    ) -> Detection {
        let age = clock.monotonic().0.saturating_sub(trigger.first_seen.0);
        let first_seen = clock
            .now_utc()
            .saturating_add_micros(-i64::try_from(age).unwrap_or(i64::MAX));
        let mut d = self.detect(
            clock,
            actor,
            DetectionKind::Behaviour {
                signals: trigger.signals,
                score: trigger.score,
            },
            blocked,
            Some(first_seen),
            Vec::new(),
        );
        d.top_files = trigger.top_files;
        d.counts = trigger.counts;
        d
    }

    fn detect<C: Clock + ?Sized>(
        &self,
        clock: &C,
        actor: &Actor,
        kind: DetectionKind,
        blocked: bool,
        first_seen: Option<UtcTime>,
        canary_hits: Vec<String>,
    ) -> Detection {
        let now = clock.now_utc();
        let mode = self.config.mode;
        let image = actor.image_name();
        let user_notice = self.config.notify_user.then(|| match &kind {
            DetectionKind::Canary { .. } => format!(
                "A decoy file that protects your documents was touched by {image}. Your administrator has been told."
            ),
            DetectionKind::Behaviour { .. } if blocked => {
                format!("{image} was stopped because it was changing many of your files.")
            }
            DetectionKind::Behaviour { .. } => format!(
                "{image} is changing many of your files. Your administrator has been told."
            ),
            DetectionKind::RecoveryTamper { .. } if blocked => {
                format!("{image} was stopped from removing the computer's recovery copies.")
            }
            DetectionKind::RecoveryTamper { .. } => format!(
                "{image} tried to remove the computer's recovery copies. Your administrator has been told."
            ),
        });
        Detection {
            kind,
            severity: Severity::High,
            mode,
            blocked,
            actions: self.config.response.for_mode(mode).to_vec(),
            pid: actor.key.pid,
            process_created: actor.key.created.0,
            tree_root_pid: actor.tree_root.pid,
            tree_root_created: actor.tree_root.created.0,
            image_path: actor.image_path.clone(),
            sha256: actor.sha256.clone(),
            user_sid: actor.user_sid.clone(),
            first_seen: first_seen.unwrap_or(now).0,
            detected_at: now.0,
            top_files: Vec::new(),
            counts: Counts::default(),
            canary_hits,
            user_notice,
        }
    }
}

/// The path and operation of a file event (the source path of a rename).
fn file_op(event: &FileEvent) -> (&str, FileOp) {
    match event {
        FileEvent::Read { path } => (path, FileOp::Read),
        FileEvent::Create { path } => (path, FileOp::Create),
        FileEvent::Write {
            path, overwrite, ..
        } => (
            path,
            FileOp::Write {
                overwrite: *overwrite,
            },
        ),
        FileEvent::Rename { from, to } => (from, FileOp::Rename { to: to.clone() }),
        FileEvent::Delete { path } => (path, FileOp::Delete),
    }
}

/// The health check name the engine's self-test reports.
pub const HEALTH_CHECK: &str = "ransomware_engine_healthy";

/// How often the engine tests itself: every 2 minutes.
pub const SELF_TEST_INTERVAL_SECS: u64 = 120;

/// Runs a synthetic, in-memory attack through a fresh engine with the
/// default settings in `restrict` mode, and checks that every layer fires:
/// a high-entropy overwrite run is detected and then blocked, a canary
/// write is detected, and a shadow-copy deletion command is blocked. No
/// file is touched; nothing leaves memory.
///
/// # Errors
///
/// Which layer failed.
pub fn self_test() -> Result<(), String> {
    use super::memory::{MemoryStore, StepClock, pseudo_random};

    let mut config = RansomwareProtection {
        mode: Mode::Restrict,
        ..RansomwareProtection::default()
    };
    config.canary.folders = vec![r"C:\selftest".to_owned()];
    let protected = ProtectedSet::from_folders(&[r"C:\selftest"], false);
    let canaries = CanarySet::plan(&config.canary, &[], &[], b"self-test");
    let canary = canaries
        .plans()
        .next()
        .map(|p| p.path.clone())
        .ok_or("no canary planned")?;
    let mut engine =
        RansomwareEngine::new(config, protected, canaries).map_err(|p| p.join("; "))?;
    let clock = StepClock::new(1_700_000_000_000_000, 1_000_000);
    let mut store = MemoryStore::default();
    let key = ProcessKey {
        pid: 4242,
        created: UtcTime(1),
    };
    let actor = Actor::new(key, key, r"C:\selftest\synthetic.exe");

    let mut detected = false;
    for i in 0..5 {
        let path = format!(r"C:\selftest\file{i}.docx");
        store.files.put(&path, b"PK\x03\x04 original".to_vec());
        let out = engine.observe(
            &mut store,
            &clock,
            &actor,
            &Activity::File(FileEvent::Write {
                path,
                overwrite: true,
                head: pseudo_random(4096, i + 1),
                tail: Vec::new(),
            }),
        );
        clock.advance(100_000);
        if out.detection.is_some() {
            detected = true;
            if out.verdict != Verdict::Block {
                return Err("behaviour detection did not block in restrict".to_owned());
            }
            break;
        }
    }
    if !detected {
        return Err("behaviour scoring did not detect synthetic encryption".to_owned());
    }

    let other = ProcessKey {
        pid: 4243,
        created: UtcTime(2),
    };
    let out = engine.observe(
        &mut store,
        &clock,
        &Actor::new(other, other, r"C:\selftest\other.exe"),
        &Activity::File(FileEvent::Write {
            path: canary,
            overwrite: true,
            head: Vec::new(),
            tail: Vec::new(),
        }),
    );
    if !matches!(
        out.detection.map(|d| d.kind),
        Some(DetectionKind::Canary { .. })
    ) {
        return Err("canary write was not detected".to_owned());
    }

    let third = ProcessKey {
        pid: 4244,
        created: UtcTime(3),
    };
    let mut tool = Actor::new(third, third, r"C:\Windows\System32\vssadmin.exe");
    tool.command_line = Some("vssadmin.exe delete shadows /all /quiet".to_owned());
    let out = engine.observe(&mut store, &clock, &tool, &Activity::ProcessStart);
    if out.verdict != Verdict::Block {
        return Err("shadow copy deletion was not blocked".to_owned());
    }
    Ok(())
}

/// Runs [`self_test`] every [`SELF_TEST_INTERVAL_SECS`] and remembers the
/// result for the health report.
#[derive(Debug, Default)]
pub struct HealthMonitor {
    last_run: Option<MonotonicTime>,
    last: Option<Result<(), String>>,
}

impl HealthMonitor {
    /// Not run yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs the self-test if it is due at `now`. Returns whether it ran.
    pub fn tick(&mut self, now: MonotonicTime) -> bool {
        let due = self.last_run.is_none_or(|t| {
            now.0.saturating_sub(t.0) >= SELF_TEST_INTERVAL_SECS.saturating_mul(1_000_000)
        });
        if due {
            self.last_run = Some(now);
            self.last = Some(self_test());
        }
        due
    }

    /// `ransomware_engine_healthy`: `None` before the first run.
    #[must_use]
    pub fn healthy(&self) -> Option<bool> {
        self.last.as_ref().map(Result::is_ok)
    }

    /// Why the last run failed.
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        self.last
            .as_ref()
            .and_then(|r| r.as_ref().err())
            .map(String::as_str)
    }
}
