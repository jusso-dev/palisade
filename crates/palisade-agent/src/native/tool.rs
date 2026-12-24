//! The backend that deploys through the operating system's policy tool.
//!
//! The tool copies a `.cip` file into the active folder, checks it and makes
//! the kernel load it, without a restart. It runs by its absolute path in the
//! system folder, with a time limit, and answers in JSON; without that switch
//! it waits for a key press.
//!
//! OS builds without the tool can only load a changed policy at the next
//! start, so a bad one could not be rolled back. The agent does not deploy
//! there ([`super::subsystem`]) and says so.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use palisade_core::Guid;
use palisade_core::codeintegrity::{VersionEx, is_inbox_policy_guid, is_reserved_policy_guid};
use palisade_policy::native::ci::bin::{decompile_cip, inspect_cip};
use palisade_policy::native::ci::translate::parse_flexible_version;
use serde::Deserialize;

use crate::native::compile::is_marked;
use crate::native::deployer::{DeployCaps, DeployError, NativeDeployBackend, StagedBinaryUnit};
use crate::native::reconcile::{ActivePolicySnapshot, ObservedPolicy};
use crate::native::rollback::atomic_write;

/// How long one run of the tool may take.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(60);
/// The most output read from the tool.
pub(crate) const TOOL_OUTPUT_LIMIT: usize = 1 << 20;
/// The option the tool lists for a policy that only audits.
const AUDIT_OPTION: &str = "Enabled:Audit Mode";

/// Runs the OS policy tool.
pub trait PolicyTool: Send + Sync {
    /// Runs it with `args` and returns what it wrote to standard output.
    ///
    /// # Errors
    ///
    /// It could not start, did not finish in time or wrote too much. A
    /// failure it reports itself is in the output.
    fn run(&self, args: &[&str]) -> io::Result<Vec<u8>>;
}

/// The installed tool.
#[derive(Clone, Debug)]
pub struct InstalledTool {
    path: PathBuf,
    timeout: Duration,
}

impl InstalledTool {
    /// The tool at `path`, which must be absolute.
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self {
            path,
            timeout: TOOL_TIMEOUT,
        }
    }
}

impl PolicyTool for InstalledTool {
    fn run(&self, args: &[&str]) -> io::Result<Vec<u8>> {
        run_bounded(Command::new(&self.path).args(args), self.timeout)
    }
}

/// Runs `command` to its end, or kills it after `timeout`.
fn run_bounded(command: &mut Command, timeout: Duration) -> io::Result<Vec<u8>> {
    let started = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    crate::telemetry::own::started(child.id());
    let Some(stdout) = child.stdout.take() else {
        return Err(io::Error::other("no output from the policy tool"));
    };
    // Read on another thread, so a full pipe cannot stall the child and a
    // silent child cannot stall the agent.
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        stdout
            .take(TOOL_OUTPUT_LIMIT as u64 + 1)
            .read_to_end(&mut out)
            .map(|_| out)
    });
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("the policy tool did not finish in {} s", timeout.as_secs()),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = reader
        .join()
        .map_err(|_| io::Error::other("reading the policy tool's output failed"))??;
    if out.len() > TOOL_OUTPUT_LIMIT {
        return Err(io::Error::other("the policy tool wrote too much"));
    }
    Ok(out)
}

/// The tool's output as text: UTF-8, or UTF-16 as some builds write to a pipe.
pub(crate) fn decode_output(raw: &[u8]) -> io::Result<String> {
    if raw.len() > TOOL_OUTPUT_LIMIT {
        return Err(io::Error::other("native policy list exceeds size limit"));
    }
    if raw.starts_with(&[0xff, 0xfe]) || raw.starts_with(b"{\0") {
        let raw = raw.strip_prefix(&[0xff, 0xfe]).unwrap_or(raw);
        let (pairs, tail) = raw.as_chunks::<2>();
        if !tail.is_empty() {
            return Err(io::Error::other("incomplete policy list encoding"));
        }
        let words: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        return String::from_utf16(&words).map_err(io::Error::other);
    }
    let raw = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw);
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(io::Error::other)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Listing {
    policies: Vec<Listed>,
}

#[derive(Deserialize)]
struct Listed {
    #[serde(rename = "PolicyID")]
    policy_id: String,
    #[serde(rename = "BasePolicyID")]
    base_policy_id: String,
    #[serde(rename = "FriendlyName", default)]
    friendly_name: Option<String>,
    #[serde(rename = "VersionString", default)]
    version: Option<String>,
    #[serde(rename = "IsSystemPolicy", default)]
    system: bool,
    #[serde(rename = "IsSignedPolicy", default)]
    signed: bool,
    #[serde(rename = "IsOnDisk", default)]
    on_disk: bool,
    /// The kernel applies it, in audit mode too.
    #[serde(rename = "IsEnforced", default)]
    active: bool,
    #[serde(rename = "IsAuthorized", default)]
    authorized: bool,
    #[serde(rename = "PolicyOptions", default)]
    options: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "OperationResult")]
    result: i64,
}

fn failed(what: &str, error: impl std::fmt::Display) -> DeployError {
    DeployError::BackendFailed(format!("{what}: {error}"))
}

/// Deploys with the OS policy tool.
pub struct ToolBackend {
    tool: Box<dyn PolicyTool>,
    active_dir: PathBuf,
    staging_dir: PathBuf,
    secure_boot: bool,
    /// Staged, not activated yet.
    pending: Mutex<Vec<PathBuf>>,
}

impl std::fmt::Debug for ToolBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolBackend")
            .field("active_dir", &self.active_dir)
            .finish_non_exhaustive()
    }
}

impl ToolBackend {
    /// Deploys with `tool` into the OS folder `active_dir`, keeping files to
    /// activate in `staging_dir`, which only administrators may write.
    #[must_use]
    pub fn new(
        tool: Box<dyn PolicyTool>,
        active_dir: PathBuf,
        staging_dir: PathBuf,
        secure_boot: bool,
    ) -> Self {
        Self {
            tool,
            active_dir,
            staging_dir,
            secure_boot,
            pending: Mutex::default(),
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Vec<PathBuf>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn file_of(&self, policy_id: Guid) -> PathBuf {
        self.active_dir
            .join(format!("{}.cip", policy_id.to_braced_upper()))
    }

    fn command(&self, what: &str, args: &[&str]) -> Result<(), DeployError> {
        let raw = self.tool.run(args).map_err(|e| failed(what, e))?;
        let text = decode_output(&raw).map_err(|e| failed(what, e))?;
        let answer: Answer = serde_json::from_str(&text).map_err(|e| failed(what, e))?;
        if answer.result == 0 {
            return Ok(());
        }
        // An HRESULT, which is easier to look up as one.
        let code = u32::try_from(answer.result & 0xffff_ffff).unwrap_or(u32::MAX);
        Err(failed(what, format_args!("the OS answered 0x{code:08X}")))
    }
}

impl NativeDeployBackend for ToolBackend {
    fn capabilities(&self) -> DeployCaps {
        DeployCaps {
            rebootless_add: true,
            rebootless_remove: true,
            supports_multiple_format: true,
            supports_signed: false,
            supports_rule_collection: false,
            max_payload_bytes: None,
        }
    }

    fn stage_unit(&self, unit: &StagedBinaryUnit) -> Result<(), DeployError> {
        let path = self
            .staging_dir
            .join(format!("{}.cip", unit.policy_id.to_braced_upper()));
        atomic_write(&path, &unit.bytes)?;
        self.pending().push(path);
        Ok(())
    }

    fn remove_unit(&self, policy_id: Guid, _signed: bool) -> Result<(), DeployError> {
        if is_inbox_policy_guid(policy_id) || is_reserved_policy_guid(policy_id) {
            return Err(DeployError::InboxPolicyRemovalForbidden(policy_id));
        }
        let id = policy_id.to_braced_upper();
        let removed = self.command(
            "removing a policy",
            &["--remove-policy", id.as_str(), "-json"],
        );
        // Without its file the policy ends at the next start at the latest,
        // whatever the tool did.
        let file = self.file_of(policy_id);
        match fs::remove_file(&file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                removed?;
                Err(failed("deleting a policy file", e))
            }
            _ => removed,
        }
    }

    fn activate_refresh(&self) -> Result<(), DeployError> {
        let staged = std::mem::take(&mut *self.pending());
        let result = staged.iter().try_for_each(|path| {
            self.command(
                "activating a policy",
                &["--update-policy", &path.to_string_lossy(), "-json"],
            )
        });
        for path in &staged {
            let _ = fs::remove_file(path);
        }
        result
    }

    fn observe_active(&self, now_unix: i64) -> Result<ActivePolicySnapshot, DeployError> {
        let what = "listing policies";
        let raw = self
            .tool
            .run(&["-lp", "-json"])
            .map_err(|e| failed(what, e))?;
        let text = decode_output(&raw).map_err(|e| failed(what, e))?;
        let listing: Listing = serde_json::from_str(&text).map_err(|e| failed(what, e))?;
        let mut policies = BTreeMap::new();
        for p in listing.policies {
            let id = Guid::parse_lenient(&p.policy_id).map_err(|e| failed(what, e))?;
            let base = Guid::parse_lenient(&p.base_policy_id).map_err(|e| failed(what, e))?;
            if !p.active && !p.on_disk {
                continue;
            }
            let bytes = fs::read(self.file_of(id)).ok();
            let audits = p
                .options
                .as_ref()
                .is_some_and(|o| o.iter().any(|o| o == AUDIT_OPTION));
            policies.insert(
                id,
                ObservedPolicy {
                    policy_id: id,
                    base_policy_id: base,
                    friendly_name: p.friendly_name.unwrap_or_default(),
                    version: p
                        .version
                        .as_deref()
                        .and_then(parse_flexible_version)
                        .unwrap_or(VersionEx::ZERO),
                    is_system_policy: p.system || is_inbox_policy_guid(id),
                    is_signed: p.signed,
                    has_file_on_disk: bytes.is_some(),
                    is_enforced: p.active && !audits,
                    is_authorized: p.authorized,
                    is_effective: p.active,
                    raw_sha256: bytes
                        .as_deref()
                        .and_then(|b| inspect_cip(b).ok())
                        .map(|f| f.raw_sha256)
                        .unwrap_or_default(),
                    status: 0,
                    is_owned: bytes
                        .as_deref()
                        .and_then(|b| decompile_cip(b).ok())
                        .is_some_and(|p| is_marked(&p)),
                },
            );
        }
        Ok(ActivePolicySnapshot::from_observed(
            now_unix,
            self.secure_boot,
            policies.into_values().collect(),
            Vec::new(),
        ))
    }

    fn read_staged_bytes(&self, policy_id: Guid) -> Result<Option<(String, Vec<u8>)>, DeployError> {
        match fs::read(self.file_of(policy_id)) {
            Ok(bytes) => Ok(Some((
                format!("{}.cip", policy_id.to_braced_upper()),
                bytes,
            ))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(failed("reading a policy file", e)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::native::compile::mark;
    use palisade_core::codeintegrity::RuleOption;
    use palisade_policy::native::ci::bin::compile_cip;
    use palisade_policy::native::ci::ir::{CiPolicy, deterministic_guid};
    use std::path::Path;
    use std::sync::Arc;

    /// The OS, as far as the tool shows it: active policies, and their files.
    #[derive(Clone)]
    pub(crate) struct FakeOs {
        pub(crate) dir: PathBuf,
        pub(crate) state: Arc<Mutex<FakeState>>,
    }

    #[derive(Default)]
    pub(crate) struct FakeState {
        /// Active policies, by the bytes the kernel loaded.
        pub(crate) active: BTreeMap<Guid, Vec<u8>>,
        /// What the next activations answer, instead of succeeding.
        pub(crate) refuse: Vec<i64>,
        /// Enforcing policies the OS put in audit mode at start.
        pub(crate) audits: bool,
        /// Runs once while a policy is activated.
        pub(crate) during_activation: Option<Box<dyn FnOnce() + Send>>,
        /// How many times the OS cannot say what is active after the next
        /// activation.
        pub(crate) silent_after_activation: u32,
        silent: u32,
        pub(crate) runs: Vec<String>,
    }

    impl FakeOs {
        pub(crate) fn new(dir: &Path) -> Self {
            fs::create_dir_all(dir.join("Active")).unwrap();
            Self {
                dir: dir.to_owned(),
                state: Arc::default(),
            }
        }
        pub(crate) fn backend(&self) -> ToolBackend {
            ToolBackend::new(
                Box::new(self.clone()),
                self.dir.join("Active"),
                self.dir.join("staged"),
                true,
            )
        }
        pub(crate) fn file(&self, id: Guid) -> PathBuf {
            self.dir
                .join("Active")
                .join(format!("{}.cip", id.to_braced_upper()))
        }
        pub(crate) fn install(&self, bytes: &[u8]) -> Guid {
            let id = inspect_cip(bytes).unwrap().policy_id;
            fs::write(self.file(id), bytes).unwrap();
            self.state.lock().unwrap().active.insert(id, bytes.to_vec());
            id
        }
    }

    impl PolicyTool for FakeOs {
        fn run(&self, args: &[&str]) -> io::Result<Vec<u8>> {
            let mut st = self.state.lock().unwrap();
            st.runs.push(args.join(" "));
            let answer = |code: i64| Ok(format!("{{\"OperationResult\":{code}}}").into_bytes());
            match args {
                ["-lp", "-json"] if st.silent > 0 => {
                    st.silent -= 1;
                    Err(io::Error::other("no answer"))
                }
                ["-lp", "-json"] => {
                    let audits = st.audits;
                    let policies: Vec<_> = st
                        .active
                        .iter()
                        .map(|(id, bytes)| {
                            let p = decompile_cip(bytes).unwrap();
                            let audit = audits || p.options.contains(&RuleOption::EnabledAuditMode);
                            serde_json::json!({
                                "PolicyID": id.to_string(),
                                "BasePolicyID": p.base_policy_id.to_string(),
                                "FriendlyName": p.friendly_name,
                                "VersionString": p.version.to_string(),
                                "IsSystemPolicy": false,
                                "IsSignedPolicy": false,
                                "IsOnDisk": self.file(*id).exists(),
                                "IsEnforced": true,
                                "IsAuthorized": true,
                                "PolicyOptions": if audit { vec![AUDIT_OPTION] } else { vec![] },
                            })
                        })
                        .collect();
                    Ok(
                        serde_json::json!({"Policies": policies, "OperationResult": 0})
                            .to_string()
                            .into_bytes(),
                    )
                }
                ["--update-policy", path, "-json"] => {
                    if let Some(code) = st.refuse.pop() {
                        return answer(code);
                    }
                    let bytes = fs::read(path)?;
                    // As Windows Server 2025 answers an older version.
                    let new = inspect_cip(&bytes).unwrap();
                    let old = st.active.get(&new.policy_id);
                    if old.is_some_and(|b| inspect_cip(b).unwrap().version > new.version) {
                        return answer(-2_147_020_345);
                    }
                    st.silent = std::mem::take(&mut st.silent_after_activation);
                    let during = st.during_activation.take();
                    drop(st);
                    if let Some(during) = during {
                        during();
                    }
                    self.install(&bytes);
                    answer(0)
                }
                ["--remove-policy", id, "-json"] => {
                    let id = Guid::parse_braced(id).unwrap();
                    let _ = fs::remove_file(self.file(id));
                    answer(if st.active.remove(&id).is_some() {
                        0
                    } else {
                        -2_147_024_894
                    })
                }
                other => panic!("unexpected call {other:?}"),
            }
        }
    }

    pub(crate) fn temp(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "palisade-native-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn unit(name: &str, marked: bool) -> StagedBinaryUnit {
        let mut p = CiPolicy::new_base(deterministic_guid(name), name);
        p.options.insert(RuleOption::EnabledUmci);
        if marked {
            mark(&mut p);
        }
        StagedBinaryUnit {
            policy_id: p.policy_id,
            base_policy_id: p.policy_id,
            filename: format!("{}.cip", p.policy_id.to_braced_upper()),
            signed: false,
            bytes: compile_cip(&p).unwrap(),
        }
    }

    #[test]
    fn a_unit_is_activated_listed_and_removed_through_the_tool() {
        let dir = temp("tool");
        let os = FakeOs::new(&dir);
        let backend = os.backend();
        let foreign = os.install(&unit("foreign", false).bytes);
        let ours = unit("ours", true);
        backend.stage_unit(&ours).unwrap();
        assert!(!os.file(ours.policy_id).exists(), "only the tool installs");
        backend.activate_refresh().unwrap();

        let seen = backend.observe_active(5).unwrap();
        let find = |id| seen.policies.iter().find(|p| p.policy_id == id).unwrap();
        assert!(find(ours.policy_id).is_owned && find(ours.policy_id).is_enforced);
        assert!(!find(foreign).is_owned);
        assert_eq!(
            find(ours.policy_id).raw_sha256,
            crate::native::rollback::sha256_lower(&ours.bytes)
        );

        backend.remove_unit(ours.policy_id, false).unwrap();
        assert!(!os.file(ours.policy_id).exists());
        assert_eq!(backend.observe_active(6).unwrap().policies.len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_refusal_names_the_os_code_and_leaves_nothing_staged() {
        let dir = temp("refused");
        let os = FakeOs::new(&dir);
        let backend = os.backend();
        os.state.lock().unwrap().refuse.push(-2_147_020_344);
        backend.stage_unit(&unit("ours", true)).unwrap();
        let error = backend.activate_refresh().unwrap_err().to_string();
        assert!(error.contains("0x800711C8"), "{error}");
        assert_eq!(fs::read_dir(dir.join("staged")).unwrap().count(), 0);
        // The refused unit is not tried again with the next one.
        backend.activate_refresh().unwrap();
        assert!(matches!(
            backend.remove_unit(palisade_core::codeintegrity::INBOX_POLICY_GUIDS[0].0, true),
            Err(DeployError::InboxPolicyRemovalForbidden(_))
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_tool_that_hangs_is_stopped() {
        let started = Instant::now();
        let error =
            run_bounded(Command::new("sleep").arg("30"), Duration::from_millis(50)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
        let out = run_bounded(Command::new("echo").arg("{}"), Duration::from_secs(10)).unwrap();
        assert_eq!(decode_output(&out).unwrap().trim(), "{}");
    }

    #[test]
    fn output_is_read_in_either_encoding() {
        let utf16: Vec<u8> = "{\"a\":1}"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_output(&utf16).unwrap(), "{\"a\":1}");
        assert_eq!(decode_output(b"\xef\xbb\xbf{}").unwrap(), "{}");
        assert!(decode_output(&[0xff, 0xfe, 0x7b]).is_err());
    }
}
