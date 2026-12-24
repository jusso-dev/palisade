//! The native policy subsystem on Windows: where things are, and the
//! administrator's removal command.

#![forbid(unsafe_code)]

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;

use palisade_core::platform::Clock as _;
use palisade_fileid::fsctx::AdminSids;
use palisade_fileid::identity::{Tier, Tiers};
use palisade_policy::native::ci::translate::{FileIdentityRecord, TargetProfile};
use palisade_policy::native::os_ids::OS_POLICY_TOOL_EXE;
use palisade_policy::native::simulate::SimulatedFile;

use crate::native::compile::{OwnFiles, simulated};
use crate::native::deployer::NativeDeployer;
use crate::native::lock::DeployLock;
use crate::native::resolve::record_of;
use crate::native::rollback::LkgStore;
use crate::native::subsystem::{
    COMMAND_WAIT, Device, FILES_FILE, NativePolicySubsystem, STATE_DIR, Sources,
    UnsupportedSubsystem,
};
use crate::native::tool::{InstalledTool, ToolBackend};
use crate::platform::SystemClock;
use crate::subsystem::Subsystem;
use crate::telemetry::eval::{FileIdentifier, FsFileIdentifier};

/// Palisade's programs, the agent first.
const PROGRAMS: [&str; 6] = [
    "palisade-agent.exe",
    "palisade-watchdog.exe",
    "palisade-updater.exe",
    "palisade-session.exe",
    "palisade-tray.exe",
    "pal.exe",
];

/// Programs without which the machine does not start, nobody can log on, or
/// the agent cannot take a policy back.
const ESSENTIAL: [&str; 13] = [
    "ntoskrnl.exe",
    "winload.efi",
    "ntdll.dll",
    "kernel32.dll",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "userinit.exe",
    OS_POLICY_TOOL_EXE,
];

/// The OS refused to start a program because a code integrity policy blocks
/// it (`ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION`).
const BLOCKED_BY_POLICY: i32 = 4551;

/// The root and extended key usage of OS components, as the baseline trusts
/// them.
const COMPONENT_ROOT: u8 = 0x06;
const COMPONENT_EKU: &str = "010A2B0601040182370A0306";

fn identify(files: &FsFileIdentifier, path: &Path, tiers: &[Tier]) -> Option<FileIdentityRecord> {
    let tiers = tiers
        .iter()
        .fold(Tiers::only(Tier::Stat), |t, x| t.union(Tiers::only(*x)));
    files
        .identify(&path.to_string_lossy(), tiers, &AdminSids::default())
        .map(|id| record_of(&id))
}

/// The size and time of each of Palisade's programs, which change when they
/// are replaced.
fn stamp(dir: &Path) -> String {
    PROGRAMS
        .iter()
        .map(|name| {
            std::fs::metadata(dir.join(name)).map_or_else(
                |_| "-".to_owned(),
                |m| format!("{}@{:?}", m.len(), m.modified().ok()),
            )
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn own_files(
    files: &FsFileIdentifier,
    dir: &Path,
    data_dir: &Path,
    program_files: Option<&Path>,
) -> OwnFiles {
    let under = |parent: &Path| {
        dir.to_string_lossy()
            .to_lowercase()
            .starts_with(&format!("{}\\", parent.to_string_lossy().to_lowercase()))
    };
    let mut dirs = Vec::new();
    if program_files.is_some_and(under) {
        dirs.push(dir.to_string_lossy().into_owned());
    }
    // Packages wait here to be installed, and the updater runs from here. The
    // agent keeps the folder to administrators, and the OS checks that for
    // itself before it applies an allow by path.
    dirs.push(data_dir.join("update").to_string_lossy().into_owned());
    OwnFiles {
        files: PROGRAMS
            .iter()
            .filter_map(|name| {
                identify(
                    files,
                    &dir.join(name),
                    &[Tier::Classify, Tier::Hash, Tier::Trust],
                )
            })
            .collect(),
        dirs,
    }
}

fn essential(files: &FsFileIdentifier, system: &Path) -> Vec<SimulatedFile> {
    let found: Vec<_> = ESSENTIAL
        .iter()
        .filter_map(|name| {
            let path = system.join(name);
            identify(
                files,
                &path,
                &[Tier::Classify, Tier::Hash, Tier::Trust, Tier::Deep],
            )
        })
        .collect();
    // Most are signed through a catalog, which names the same publisher and
    // authority as the ones that carry their signature.
    let signer = found.iter().find(|r| r.leaf_cn.is_some()).cloned();
    found
        .iter()
        .map(|record| {
            let mut file = simulated(record);
            if let Some(s) = &signer {
                file.publisher_cn.clone_from(&s.leaf_cn);
                file.issuer_cn.clone_from(&s.issuer_cn);
                file.signer_tbs_hashes = [&s.leaf_tbs_hash, &s.pca_tbs_hash]
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect();
            }
            file.wellknown_roots = vec![COMPONENT_ROOT];
            file.eku_hex_values = vec![COMPONENT_EKU.to_owned()];
            file
        })
        .collect()
}

/// Starts the agent's own program, which prints its version and ends.
fn probe(agent: &Path) -> Result<(), String> {
    let run = || {
        Command::new(agent)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    // A start can fail for reasons that pass, such as low memory; a policy
    // that blocks the file does not change its mind.
    let mut last = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        match run() {
            Ok(status) if status.success() => return Ok(()),
            Ok(status) => last = format!("the agent's program does not start: {status}"),
            Err(e) if e.raw_os_error() == Some(BLOCKED_BY_POLICY) => {
                return Err("the policy blocks the agent's own program".to_owned());
            }
            Err(e) => last = format!("the agent's program does not start: {e}"),
        }
    }
    Err(last)
}

fn os_build() -> Option<u32> {
    windows_registry::LOCAL_MACHINE
        .open(crate::profile::os_ids::CURRENT_VERSION)
        .and_then(|k| k.get_string(crate::profile::os_ids::CURRENT_BUILD_NUMBER))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn target(build: u32, server: bool) -> TargetProfile {
    let known = match (server, build) {
        (true, 26_100..) => TargetProfile::server_2025(),
        (true, _) => TargetProfile::server_2022(),
        (false, 22_000..) => TargetProfile::win11_24h2(),
        (false, _) => TargetProfile::win10_22h2(),
    };
    TargetProfile {
        os_build: build,
        ..known
    }
}

fn secure_boot() -> bool {
    windows_registry::LOCAL_MACHINE
        .open(crate::profile::os_ids::SECURE_BOOT_STATE)
        .and_then(|k| k.get_u32("UEFISecureBootEnabled"))
        .is_ok_and(|v| v == 1)
}

struct Places {
    tool: PathBuf,
    active: PathBuf,
    state: PathBuf,
    system: PathBuf,
}

fn places(data_dir: &Path) -> io::Result<Places> {
    let system = crate::ffi::eventlog::system_directory()?;
    Ok(Places {
        tool: system.join(OS_POLICY_TOOL_EXE),
        active: system
            .join("CodeIntegrity")
            .join("CiPolicies")
            .join("Active"),
        state: data_dir.join(STATE_DIR),
        system,
    })
}

/// The subsystem for this machine.
///
/// # Errors
///
/// The system folder or the agent's own program cannot be found.
pub(crate) fn subsystem(sources: Sources) -> io::Result<Arc<dyn Subsystem>> {
    let places = places(&sources.data_dir)?;
    let build = os_build().unwrap_or(0);
    if !places.tool.is_file() {
        return Ok(Arc::new(UnsupportedSubsystem::new(
            Arc::clone(&sources.cache),
            sources.config.clone(),
            &sources.data_dir,
            format!(
                "this OS build ({build}) has no {OS_POLICY_TOOL_EXE}, so a policy could not be \
                 loaded, or taken back, without a restart"
            ),
        )));
    }
    let agent = std::env::current_exe()?;
    let dir = agent
        .parent()
        .ok_or_else(|| io::Error::other("the agent's program has no folder"))?
        .to_owned();
    let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let data_dir = sources.data_dir.clone();
    // Where an administrator puts a new installer: the one folder outside the
    // program folder that an enforced policy lets it run from.
    if let Err(error) = std::fs::create_dir_all(data_dir.join("update")) {
        tracing::warn!(%error, "cannot make the folder for new installers");
    }
    let files = Arc::new(FsFileIdentifier::new(Arc::new(SystemClock)));
    let (own_reader, essential_reader) = (Arc::clone(&files), files);
    let system = places.system.clone();
    let kept = std::sync::Mutex::new(None::<(OwnFiles, String)>);
    let device = Device {
        backend: Arc::new(ToolBackend::new(
            Box::new(InstalledTool::new(places.tool)),
            places.active,
            places.state.join("staged"),
            secure_boot(),
        )),
        target: target(
            build,
            !matches!(
                crate::profile::Profile::current().product_type,
                Some(crate::profile::ProductType::Workstation) | None
            ),
        ),
        own: Box::new(move || {
            let now = stamp(&dir);
            let mut kept = kept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(k) = kept.as_ref().filter(|k| k.1 == now) {
                return k.clone();
            }
            let own = own_files(&own_reader, &dir, &data_dir, program_files.as_deref());
            kept.insert((own, now)).clone()
        }),
        essential: Box::new(move || essential(&essential_reader, &system)),
        probe: Box::new(move || probe(&agent)),
        volumes: crate::telemetry::windows::volume_map(),
        system: places.system,
        variables: crate::telemetry::windows::learning_path_variables(),
    };
    Ok(Arc::new(NativePolicySubsystem::new(device, sources)))
}

/// Removes every policy Palisade deployed. Works without the agent running,
/// and without its state: each policy file says whose it is.
///
/// # Errors
///
/// The OS tool is missing or refuses.
fn remove_all(data_dir: &Path) -> Result<usize, String> {
    let places = places(data_dir).map_err(|e| e.to_string())?;
    // A state file that says a policy is deployed would have the next agent
    // put it back.
    if !places.tool.is_file() {
        // Nothing was ever deployed here.
        return Ok(0);
    }
    let backend = ToolBackend::new(
        Box::new(InstalledTool::new(places.tool)),
        places.active,
        places.state.join("staged"),
        secure_boot(),
    );
    let mut deployer = NativeDeployer::new(backend, LkgStore::new(places.state.join("lkg")));
    deployer.set_owned(crate::native::enforcer::owned_by_state(&places.state));
    let now = SystemClock.now_utc().0.div_euclid(1_000_000);
    let removed = deployer.remove_owned(now).map_err(|e| e.to_string())?;
    for name in ["state.json", "status.json"] {
        delete(&places.state, name);
    }
    Ok(removed.len())
}

fn delete(state: &Path, name: &str) {
    match std::fs::remove_file(state.join(name)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            eprintln!("palisade-agent: cannot delete the native policy {name}: {e}");
        }
        _ => {}
    }
}

/// Runs `change` while the service does not change the policies itself.
fn alone<T>(data_dir: &Path, change: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let lock =
        DeployLock::acquire(&data_dir.join(STATE_DIR), COMMAND_WAIT).map_err(|e| e.to_string())?;
    let result = change();
    drop(lock);
    result
}

fn forget(data_dir: &Path) -> Result<usize, String> {
    let removed = remove_all(data_dir)?;
    delete(&data_dir.join(STATE_DIR), FILES_FILE);
    Ok(removed)
}

/// Removes Palisade's policies for good, with what the agent learned about
/// the files on this device.
///
/// # Errors
///
/// As [`remove_all`], or the service does not finish what it is doing.
pub(crate) fn remove_and_forget(data_dir: &Path) -> Result<usize, String> {
    alone(data_dir, || forget(data_dir))
}

/// Removes Palisade's policies because it is being uninstalled.
///
/// # Errors
///
/// As [`remove_and_forget`].
pub(crate) fn remove_for_uninstall(data_dir: &Path) -> Result<usize, String> {
    crate::native::subsystem::remove_for_uninstall(
        data_dir,
        SystemClock.now_utc(),
        COMMAND_WAIT,
        || forget(data_dir),
    )
}

/// `palisade-agent --remove-native-policy`.
pub fn run_remove() -> ExitCode {
    let data_dir = match crate::comms::data_dir(|k| std::env::var(k).ok()) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("palisade-agent: cannot determine data directory: {e}");
            return ExitCode::FAILURE;
        }
    };
    match alone(&data_dir, || remove_all(&data_dir)) {
        Ok(n) => {
            println!("palisade-agent: removed {n} OS-native policy(ies) of Palisade's");
            println!(
                "A running agent deploys its policy again. Stop the service first, or set \
                 native = \"off\" under [policy] in agent.toml."
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: cannot remove the OS-native policy: {e}");
            ExitCode::FAILURE
        }
    }
}
