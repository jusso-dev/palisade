//! Trusted-application protection evaluation (#182). Pure and deterministic.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::ControlLevel;
use crate::scripts::{IsmCategory, ScriptRegistry};
use crate::trust::{TrustValidationIssue, has_errors};

use super::model::{
    AppCategory, ExeContentAction, ImageIdentity, ProtectedApp, TapControl, TapException,
    TapStrength, TrustedAppProtection, eq_ci_opt,
};

/// `PROCESS_CREATE_THREAD`.
pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
/// `PROCESS_VM_OPERATION`.
pub const PROCESS_VM_OPERATION: u32 = 0x0008;
/// `PROCESS_VM_WRITE`.
pub const PROCESS_VM_WRITE: u32 = 0x0020;
/// Access rights stripped from handles a protected application opens to
/// another process (#174 process-access strip rule).
pub const INJECTION_PROCESS_ACCESS: u32 =
    PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE;
/// `THREAD_SET_CONTEXT`, the right `SetThreadContext` and `QueueUserAPC` need.
pub const THREAD_SET_CONTEXT: u32 = 0x0010;

/// Bytes of a written file inspected for executable content.
pub const EXE_CONTENT_INSPECT_BYTES: usize = 4096;

/// Executable file extensions a shortcut target is checked against.
const EXECUTABLE_EXTENSIONS: &[&str] = &["exe", "dll", "scr", "com", "pif", "cpl", "sys", "ocx"];

/// Outcome of one trusted-application protection decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapOutcome {
    /// Not restricted.
    Allow,
    /// Would have been blocked; recorded only (audit mode).
    Audit,
    /// Blocked.
    Block,
}

impl TapOutcome {
    /// Whether the operation is stopped.
    #[must_use]
    pub const fn stops(self) -> bool {
        matches!(self, Self::Block)
    }
}

/// Why a decision restricted (or would restrict) the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapReason {
    /// The child is on the exploitables list.
    Exploitable,
    /// The child is not allowlisted by the main execution policy.
    NotAllowlisted,
    /// A descendant has no trusted publisher, owner trust, trusted origin or zone tag.
    UntrustedDescendant,
    /// A portable executable was written.
    PeContent,
    /// A script was written.
    ScriptContent,
    /// A shortcut to an executable was written.
    ShortcutContent,
    /// Injection access rights were requested on another process.
    InjectionAccess,
    /// A thread-context or APC injection pattern was observed.
    ThreadInjection,
    /// A DLL is not OS-signed, publisher-trusted or allowlisted.
    UntrustedDll,
}

/// How the block is shown to the user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapDelivery {
    /// Desktop notification.
    #[default]
    Toast,
    /// Console error returned to a remote PowerShell session.
    ConsoleError,
    /// Nothing is shown (allowed or audited).
    None,
}

/// Directive for executable content written by a protected application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentDirective {
    /// Leave the file alone.
    Keep,
    /// Tag the file deny-execute.
    DenyExecuteTag,
    /// Delete the file.
    Delete,
    /// A browser download: keep it and apply the zone tag (Mark-of-the-Web),
    /// which the execution policy honours through origin tracking.
    ApplyZoneTag,
}

/// Decision of the trusted-application protection, with its event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapVerdict {
    /// Outcome.
    pub outcome: TapOutcome,
    /// Control that decided.
    pub control: TapControl,
    /// Reason, when the operation was restricted or audited.
    pub reason: Option<TapReason>,
    /// Event name (`tap.child.blocked`, `tap.dll.passive`, ...), when one is raised.
    pub event: Option<String>,
    /// Protected application definition ID.
    pub app_id: Option<String>,
    /// Protected application category.
    pub app_category: Option<AppCategory>,
    /// Lineage chain from the protected application down to the offending process.
    pub lineage: Vec<String>,
    /// Strength in force.
    pub strength: TapStrength,
    /// Exception that relaxed the decision.
    pub exception_id: Option<String>,
    /// Essential Eight / ISM references.
    pub ism_refs: Vec<String>,
    /// How the block is shown.
    pub delivery: TapDelivery,
    /// Access mask granted after stripping (injection only).
    pub granted_access: Option<u32>,
    /// File directive (executable content only).
    pub content: Option<ContentDirective>,
}

impl TapVerdict {
    fn allow(control: TapControl, strength: TapStrength) -> Self {
        Self {
            outcome: TapOutcome::Allow,
            control,
            reason: None,
            event: None,
            app_id: None,
            app_category: None,
            lineage: Vec::new(),
            strength,
            exception_id: None,
            ism_refs: Vec::new(),
            delivery: TapDelivery::None,
            granted_access: None,
            content: None,
        }
    }

    fn with_app(mut self, app: &ProtectedApp) -> Self {
        self.app_id = Some(app.id.clone());
        self.app_category = Some(app.category);
        self
    }
}

/// The main execution policy's decision on a child process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MainPolicyDecision {
    /// An allow rule matched the child.
    Allowed,
    /// The main policy denies the child.
    Denied,
    /// The main policy has not decided, or nothing matched.
    NotAllowed,
}

/// Provenance trust facts for a descendant (E09 origin tracking).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DescendantTrust {
    /// Owner-based trust applies to the image.
    pub owner_trusted: bool,
    /// The image was downloaded from an approved URL.
    pub trusted_source_origin: bool,
    /// The image carries a trusted zone tag.
    pub trusted_zone_tag: bool,
}

/// A process launch to validate.
#[derive(Clone, Copy, Debug)]
pub struct ChildLaunch<'a> {
    /// The new process.
    pub child: &'a ImageIdentity,
    /// Its command line.
    pub command_line: Option<&'a str>,
    /// Spoof-aware creator chain, nearest first (at most 16 are read).
    pub ancestors: &'a [ImageIdentity],
    /// The main execution policy's decision on the child.
    pub main_policy: MainPolicyDecision,
    /// Provenance trust of the child.
    pub trust: DescendantTrust,
    /// The launch originates from a remote PowerShell session.
    pub remote_session: bool,
}

/// A file written by a process, inspected at cleanup or close.
#[derive(Clone, Copy, Debug)]
pub struct FileWrite<'a> {
    /// The writing process.
    pub writer: &'a ImageIdentity,
    /// Normalised path of the written file.
    pub path: &'a str,
    /// The first bytes of the file (up to [`EXE_CONTENT_INSPECT_BYTES`]).
    pub head: &'a [u8],
    /// Target of a shortcut file, when the file is one and it was resolved.
    pub shortcut_target: Option<&'a str>,
    /// The write originates from a remote PowerShell session.
    pub remote_session: bool,
}

/// What kind of handle or operation targets another process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// A process handle is opened or duplicated with `desired_access`.
    OpenProcess,
    /// A thread handle is opened with `desired_access`.
    OpenThread,
    /// `QueueUserAPC` into a thread of another process was observed.
    QueueApc,
    /// `SetThreadContext` on a thread of another process was observed.
    SetThreadContext,
}

/// A cross-process access by a (possibly) protected application.
#[derive(Clone, Copy, Debug)]
pub struct ProcessAccess<'a> {
    /// The process asking for access.
    pub source: &'a ImageIdentity,
    /// The process (or the owner of the thread) being accessed.
    pub target: &'a ImageIdentity,
    /// Requested access mask.
    pub desired_access: u32,
    /// Kind of access.
    pub kind: AccessKind,
    /// The target is the source process itself.
    pub target_is_self: bool,
}

/// Where in the image-load path a DLL decision is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadStage {
    /// Before the section is mapped executable; the load can be refused.
    SectionSync,
    /// Load-image notification after the mapping; the load cannot be refused.
    Notify,
}

/// A DLL load into a process.
#[derive(Clone, Copy, Debug)]
pub struct DllLoad<'a> {
    /// The loading process.
    pub process: &'a ImageIdentity,
    /// The DLL.
    pub dll: &'a ImageIdentity,
    /// Where the decision is made.
    pub stage: LoadStage,
}

/// Kind of executable content found in a written file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExeContentKind {
    /// `MZ` header with a valid `PE\0\0` signature.
    Pe,
    /// Script, by extension.
    Script,
    /// Shortcut pointing to an executable.
    Shortcut,
}

/// Whether `head` starts a portable executable: `MZ`, then `e_lfanew` pointing
/// at `PE\0\0` inside the inspected bytes.
#[must_use]
pub fn is_pe(head: &[u8]) -> bool {
    if head.get(..2) != Some(b"MZ") {
        return false;
    }
    let Some(raw) = head.get(0x3c..0x40) else {
        return false;
    };
    let mut lfanew = [0u8; 4];
    lfanew.copy_from_slice(raw);
    let Ok(off) = usize::try_from(u32::from_le_bytes(lfanew)) else {
        return false;
    };
    off >= 0x40
        && off
            .checked_add(4)
            .and_then(|end| head.get(off..end))
            .is_some_and(|sig| sig == b"PE\0\0")
}

fn extension(path: &str) -> Option<String> {
    // The extension is the base file's: an NTFS stream suffix
    // (`file.js:Zone.Identifier`) is not part of it.
    let name = crate::trust::basename(path);
    let name = name.split(':').next().unwrap_or(name);
    let (_, ext) = name.rsplit_once('.')?;
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// A compiled trusted-application protection configuration.
#[derive(Clone, Debug)]
pub struct TapEvaluator {
    config: TrustedAppProtection,
    script_extensions: BTreeSet<String>,
}

impl TapEvaluator {
    /// Compiles `config`, rejecting it if validation reports an error.
    ///
    /// # Errors
    /// The validation issues, if any is an error.
    pub fn new(config: TrustedAppProtection) -> Result<Self, Vec<TrustValidationIssue>> {
        let issues = config.validate();
        if has_errors(&issues) {
            return Err(issues);
        }
        let registry = ScriptRegistry::builtin();
        let mut script_extensions: BTreeSet<String> = registry
            .types
            .iter()
            .filter(|t| {
                !matches!(t.ism_category, IsmCategory::Library)
                    && !t
                        .extensions
                        .iter()
                        .any(|e| matches!(e.as_str(), "lnk" | "url" | "scf"))
            })
            .flat_map(|t| t.extensions.iter().cloned())
            .collect();
        for e in &config.extra_script_extensions {
            let e = e.trim_start_matches('.').to_ascii_lowercase();
            if !e.is_empty() {
                script_extensions.insert(e);
            }
        }
        Ok(Self {
            config,
            script_extensions,
        })
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &TrustedAppProtection {
        &self.config
    }

    /// Classifies a written file.
    #[must_use]
    pub fn classify_content(
        &self,
        path: &str,
        head: &[u8],
        shortcut_target: Option<&str>,
    ) -> Option<ExeContentKind> {
        let head = head.get(..EXE_CONTENT_INSPECT_BYTES).unwrap_or(head);
        if is_pe(head) {
            return Some(ExeContentKind::Pe);
        }
        let ext = extension(path);
        if let Some(ext) = ext.as_deref() {
            if matches!(ext, "lnk" | "url" | "scf") {
                let points_to_exe = shortcut_target.and_then(extension).is_some_and(|t| {
                    EXECUTABLE_EXTENSIONS.contains(&t.as_str())
                        || self.script_extensions.contains(&t)
                });
                return points_to_exe.then_some(ExeContentKind::Shortcut);
            }
            if self.script_extensions.contains(ext) {
                return Some(ExeContentKind::Script);
            }
        }
        None
    }

    fn exceptions_for<'s>(
        &'s self,
        control: TapControl,
        app: &'s ProtectedApp,
    ) -> impl Iterator<Item = &'s TapException> + 's {
        self.config
            .exceptions
            .iter()
            .filter(move |x| x.applies_to(control, app))
    }

    fn restricted(
        &self,
        control: TapControl,
        level: ControlLevel,
        reason: TapReason,
        app: &ProtectedApp,
        remote: bool,
    ) -> TapVerdict {
        let (outcome, suffix) = match level {
            ControlLevel::Enforce => (TapOutcome::Block, "blocked"),
            ControlLevel::Audit | ControlLevel::Off => (TapOutcome::Audit, "audited"),
        };
        let mut v = TapVerdict::allow(control, self.config.strength).with_app(app);
        v.outcome = outcome;
        v.reason = Some(reason);
        v.event = Some(format!("tap.{}.{suffix}", control.as_str()));
        v.delivery = match (outcome, remote) {
            (TapOutcome::Block, true) => TapDelivery::ConsoleError,
            (TapOutcome::Block, false) => TapDelivery::Toast,
            _ => TapDelivery::None,
        };
        v
    }

    /// Validates a process launch (#182 child-process validation).
    #[must_use]
    pub fn evaluate_child(&self, launch: &ChildLaunch<'_>) -> TapVerdict {
        let cfg = &self.config;
        let allow = TapVerdict::allow(TapControl::ChildProcess, cfg.strength);
        if cfg.mode == ControlLevel::Off {
            return allow;
        }
        let ancestors = launch
            .ancestors
            .get(..super::model::MAX_TAP_LINEAGE_DEPTH)
            .unwrap_or(launch.ancestors);
        let found = match cfg.strength {
            TapStrength::Flexibility => ancestors
                .first()
                .and_then(|a| cfg.identify(a).map(|app| (0, a, app))),
            TapStrength::Security => ancestors
                .iter()
                .enumerate()
                .find_map(|(i, a)| cfg.identify(a).map(|app| (i, a, app))),
        };
        let Some((depth, app_image, app)) = found else {
            return allow;
        };
        // Without `evaluate_first`, an explicit allow rule of the main policy wins.
        if !cfg.evaluate_first && launch.main_policy == MainPolicyDecision::Allowed {
            return allow.with_app(app);
        }
        let child = launch.child;
        let exploitable = cfg.exploitable(child);
        let reason = if exploitable.is_some() {
            Some(TapReason::Exploitable)
        } else if launch.main_policy != MainPolicyDecision::Allowed {
            Some(TapReason::NotAllowlisted)
        } else if cfg.strength == TapStrength::Security
            && !self.descendant_trusted(child, launch.trust)
        {
            Some(TapReason::UntrustedDescendant)
        } else {
            None
        };
        let mut lineage: Vec<String> = ancestors
            .get(..=depth)
            .unwrap_or_default()
            .iter()
            .rev()
            .map(|a| a.label().to_owned())
            .collect();
        lineage.push(child.label().to_owned());
        let Some(reason) = reason else {
            let mut v = allow.with_app(app);
            v.lineage = lineage;
            return v;
        };
        // An exception relaxes an exploitable only when it names the tool
        // literally, so a broad wildcard can never re-enable a shell.
        let exception = self
            .exceptions_for(TapControl::ChildProcess, app)
            .filter(|x| reason != TapReason::Exploitable || x.subject.names_literally(child))
            .find(|x| x.subject.matches(child, app_image, launch.command_line));
        let mut v = if let Some(x) = exception {
            let mut v = allow.with_app(app);
            v.exception_id = Some(x.id.clone());
            v
        } else {
            self.restricted(
                TapControl::ChildProcess,
                cfg.mode,
                reason,
                app,
                launch.remote_session,
            )
        };
        v.lineage = lineage;
        v.ism_refs = app
            .category
            .child_process_ism()
            .map(|r| vec![r.to_owned()])
            .unwrap_or_default();
        v
    }

    fn descendant_trusted(&self, child: &ImageIdentity, trust: DescendantTrust) -> bool {
        (self.config.trust_os_signed && child.os_signed)
            || self
                .config
                .trusted_publishers
                .iter()
                .any(|p| p.matches(child))
            || trust.owner_trusted
            || trust.trusted_source_origin
            || trust.trusted_zone_tag
    }

    /// Decides on a file written by a process (#182 executable-content creation).
    #[must_use]
    pub fn evaluate_write(&self, write: &FileWrite<'_>) -> TapVerdict {
        let cfg = &self.config;
        let allow = TapVerdict::allow(TapControl::ExecutableContent, cfg.strength);
        if cfg.mode == ControlLevel::Off || !cfg.block_exe_content {
            return allow;
        }
        let Some(app) = cfg.identify(write.writer) else {
            return allow;
        };
        let Some(kind) = self.classify_content(write.path, write.head, write.shortcut_target)
        else {
            return allow.with_app(app);
        };
        let lineage = vec![write.writer.label().to_owned(), write.path.to_owned()];
        if app.category.downloads_executables() {
            let mut v = allow.with_app(app);
            v.content = Some(ContentDirective::ApplyZoneTag);
            v.lineage = lineage;
            return v;
        }
        let file = ImageIdentity::from_path(write.path);
        if let Some(x) = self
            .exceptions_for(TapControl::ExecutableContent, app)
            .find(|x| x.subject.matches(&file, write.writer, None))
        {
            let mut v = allow.with_app(app);
            v.exception_id = Some(x.id.clone());
            v.lineage = lineage;
            return v;
        }
        let reason = match kind {
            ExeContentKind::Pe => TapReason::PeContent,
            ExeContentKind::Script => TapReason::ScriptContent,
            ExeContentKind::Shortcut => TapReason::ShortcutContent,
        };
        let mut v = self.restricted(
            TapControl::ExecutableContent,
            cfg.mode,
            reason,
            app,
            write.remote_session,
        );
        v.lineage = lineage;
        v.content = Some(match (v.outcome, cfg.exe_content_action) {
            (TapOutcome::Block, ExeContentAction::DenyExecuteTag) => {
                ContentDirective::DenyExecuteTag
            }
            (TapOutcome::Block, ExeContentAction::Delete) => ContentDirective::Delete,
            _ => ContentDirective::Keep,
        });
        if matches!(
            app.category,
            AppCategory::OfficeSuite | AppCategory::MailClient
        ) {
            v.ism_refs = vec!["ISM-1668".to_owned()];
        }
        v
    }

    /// Decides on a cross-process access (#182 injection).
    #[must_use]
    pub fn evaluate_access(&self, access: &ProcessAccess<'_>) -> TapVerdict {
        let cfg = &self.config;
        let mut allow = TapVerdict::allow(TapControl::Injection, cfg.strength);
        allow.granted_access = Some(access.desired_access);
        if cfg.mode == ControlLevel::Off || !cfg.block_injection || access.target_is_self {
            return allow;
        }
        let Some(app) = cfg.identify(access.source) else {
            return allow;
        };
        let (reason, strip) = match access.kind {
            AccessKind::OpenProcess => (TapReason::InjectionAccess, INJECTION_PROCESS_ACCESS),
            AccessKind::OpenThread => (TapReason::ThreadInjection, THREAD_SET_CONTEXT),
            AccessKind::QueueApc | AccessKind::SetThreadContext => {
                (TapReason::ThreadInjection, u32::MAX)
            }
        };
        let requested = access.desired_access & strip;
        let observed_pattern = matches!(
            access.kind,
            AccessKind::QueueApc | AccessKind::SetThreadContext
        );
        if requested == 0 && !observed_pattern {
            return allow.with_app(app);
        }
        let lineage = vec![
            access.source.label().to_owned(),
            access.target.label().to_owned(),
        ];
        if let Some(x) = self
            .exceptions_for(TapControl::Injection, app)
            .find(|x| x.subject.matches(access.target, access.source, None))
        {
            let mut v = allow.with_app(app);
            v.exception_id = Some(x.id.clone());
            v.lineage = lineage;
            return v;
        }
        let mut v = self.restricted(TapControl::Injection, cfg.mode, reason, app, false);
        v.lineage = lineage;
        v.granted_access = Some(if v.outcome == TapOutcome::Block {
            access.desired_access & !strip
        } else {
            access.desired_access
        });
        if matches!(
            app.category,
            AppCategory::OfficeSuite | AppCategory::MailClient
        ) {
            v.ism_refs = vec!["ISM-1669".to_owned()];
        }
        v
    }

    /// Decides on a DLL load into a process (#182 DLL trust).
    ///
    /// Events: `tap.dll.passive` (audit mode), `tap.dll.blocked` (enforce mode,
    /// refused before mapping) and `tap.dll.cancelled` (enforce mode, but only
    /// the post-mapping notification was seen, so enforcement could not apply).
    #[must_use]
    pub fn evaluate_dll(&self, load: &DllLoad<'_>) -> TapVerdict {
        let cfg = &self.config;
        let allow = TapVerdict::allow(TapControl::DllLoad, cfg.strength);
        if cfg.dll_trust == ControlLevel::Off {
            return allow;
        }
        let Some(app) = cfg.identify(load.process) else {
            return allow;
        };
        let dll = load.dll;
        let lineage = vec![load.process.label().to_owned(), dll.path.clone()];
        let trusted = dll.os_signed
            || cfg.trusted_publishers.iter().any(|p| p.matches(dll))
            || (app.publisher.is_some()
                && eq_ci_opt(dll.publisher.as_deref(), app.publisher.as_deref()))
            || cfg.dll_allowlist.iter().any(|e| e.matches(dll))
            || cfg.trusted_addin_folders.iter().any(|f| {
                (f.categories.is_empty() || f.categories.contains(&app.category))
                    && eq_ci_opt(dll.publisher.as_deref(), Some(&f.publisher))
                    && crate::native::simulate::wildcard_match_ci(&f.path_pattern, &dll.path)
            });
        if trusted {
            return allow.with_app(app);
        }
        if let Some(x) = self
            .exceptions_for(TapControl::DllLoad, app)
            .find(|x| x.subject.matches(dll, load.process, None))
        {
            let mut v = allow.with_app(app);
            v.exception_id = Some(x.id.clone());
            v.lineage = lineage;
            return v;
        }
        let mut v = TapVerdict::allow(TapControl::DllLoad, cfg.strength).with_app(app);
        v.reason = Some(TapReason::UntrustedDll);
        v.lineage = lineage;
        let (outcome, event) = match (cfg.dll_trust, load.stage) {
            (ControlLevel::Enforce, LoadStage::SectionSync) => (TapOutcome::Block, "blocked"),
            (ControlLevel::Enforce, LoadStage::Notify) => (TapOutcome::Audit, "cancelled"),
            _ => (TapOutcome::Audit, "passive"),
        };
        v.outcome = outcome;
        v.event = Some(format!("tap.dll.{event}"));
        if outcome == TapOutcome::Block {
            v.delivery = TapDelivery::Toast;
        }
        v
    }
}
