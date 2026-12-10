//! Hypervisor backend abstraction ([`VmBackend`]) and implementations.
//!
//! All VM lifecycle operations go through [`VmBackend`], allowing scenarios and
//! the Essential Eight matrix runner to execute identically against Linux
//! QEMU/KVM (or TCG on ARM64), the Windows built-in hypervisor, an optional
//! ARM64 desktop OS virtualization backend, or the deterministic in-memory
//! [`MockVmBackend`].

pub mod hyperv;
pub mod mock;
pub mod qemu;
pub mod virtualization;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;

pub use hyperv::HyperVBackend;
pub use mock::{MockEnforcementMode, MockVmBackend, SimulatedEvent};
pub use qemu::QemuKvmBackend;
pub use virtualization::VirtualizationBackend;

/// Target CPU architecture of a guest VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmArch {
    /// 64-bit x86 (`x86_64`).
    X64,
    /// 64-bit ARM (`aarch64`).
    Arm64,
}

impl VmArch {
    /// Canonical lowercase CLI identifier (`x64` or `arm64`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }

    /// Windows `autounattend.xml` processorArchitecture attribute value.
    #[must_use]
    pub const fn unattend_arch(self) -> &'static str {
        match self {
            Self::X64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    /// Parses an architecture string (`x64`, `amd64`, `x86_64`, `arm64`, `aarch64`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::VmError::InvalidInput`] for unrecognised values.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "x64" | "amd64" | "x86_64" => Ok(Self::X64),
            "arm64" | "aarch64" => Ok(Self::Arm64),
            other => Err(crate::error::VmError::InvalidInput(format!(
                "unsupported architecture `{other}`; expected `x64` or `arm64`"
            ))),
        }
    }
}

impl fmt::Display for VmArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Guest networking policy for disposable test VMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    /// Host-only or private switch with external internet egress blocked.
    #[default]
    HostOnlyNoEgress,
    /// Restricted NAT (`restrict=on`) allowing only host-forwarded management ports.
    RestrictedNatNoEgress,
}

/// Guest management transport used for [`VmBackend::exec`], `copy_in`, and `copy_out`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TransportKind {
    /// OpenSSH server running inside the Windows guest over a host-forwarded port.
    #[default]
    OpenSsh,
    /// WinRM over HTTPS (port 5986) using a self-signed guest certificate.
    WinRmHttps,
}

/// Principal under which a guest command executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExecAs {
    /// Unprivileged standard user (`paluser`).
    #[default]
    PalUser,
    /// Local administrator (`paladmin`).
    PalAdmin,
    /// `NT AUTHORITY\SYSTEM`.
    System,
}

impl ExecAs {
    /// Canonical lowercase name used in scenario YAML and CLI flags.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PalUser => "paluser",
            Self::PalAdmin => "paladmin",
            Self::System => "system",
        }
    }
}

impl fmt::Display for ExecAs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Specification for creating a new disposable VM instance or linked clone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSpec {
    /// Unique instance name (for example `vmtest-block-unsigned-01`).
    pub name: String,
    /// Guest OS identifier (for example `win11-24h2`).
    pub os: String,
    /// Target CPU architecture.
    pub arch: VmArch,
    /// Path to the base image disk (used read-only as backing file for overlays).
    pub base_disk: PathBuf,
    /// Directory where per-run overlay disks and runtime sockets live.
    pub work_dir: PathBuf,
    /// Allocated RAM in MiB.
    pub memory_mib: u32,
    /// Number of virtual CPUs.
    pub vcpus: u32,
    /// Whether UEFI Secure Boot is enabled (must be `false` for `--test-signing`).
    pub secure_boot: bool,
    /// Whether UEFI TPM 2.0 emulation is attached.
    pub tpm: bool,
    /// Guest network isolation mode (egress blocked by default).
    pub network: NetworkMode,
    /// Guest command/file transport (no writable shared folders).
    pub transport: TransportKind,
    /// Optional host TCP port forwarded to the guest transport (0 = auto-select).
    pub host_port: u16,
    /// Optional path to host-side credentials JSON for guest authentication.
    pub credentials_file: Option<PathBuf>,
    /// Guest-to-host TCP forwards, the only destinations a no-egress guest
    /// can reach (#240: the fleet lab's server listeners). Empty for every
    /// harness scenario.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest_forwards: Vec<GuestForward>,
    /// A host bridge (or switch) the guest also joins, for a fleet lab on a
    /// LAN or an operator's overlay network (#240). `None` keeps the guest
    /// on its isolated network only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<String>,
    /// The MAC address of the bridge NIC. Guests sharing a bridge need
    /// distinct addresses, and a guest keeps its address across restarts.
    /// `None` lets the backend choose one when the VM is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_mac: Option<[u8; 6]>,
}

/// One guest-to-host TCP forward: a connection from the guest to
/// `guest_addr:guest_port` reaches `host_addr:host_port` on the host. With
/// QEMU user networking this is a `guestfwd`; `restrict=on` still blocks
/// every other destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestForward {
    /// Address inside the guest's virtual network, for example `10.0.2.100`.
    pub guest_addr: std::net::Ipv4Addr,
    /// Port the guest connects to.
    pub guest_port: u16,
    /// Host address the connection is forwarded to.
    pub host_addr: std::net::Ipv4Addr,
    /// Host port the connection is forwarded to.
    pub host_port: u16,
}

impl VmSpec {
    /// Builds a default isolated VM specification backed by `base_disk`.
    #[must_use]
    pub fn isolated(
        name: impl Into<String>,
        os: impl Into<String>,
        arch: VmArch,
        base_disk: PathBuf,
        work_dir: PathBuf,
    ) -> Self {
        Self {
            name: name.into(),
            os: os.into(),
            arch,
            base_disk,
            work_dir,
            memory_mib: 4096,
            vcpus: 2,
            secure_boot: true,
            tpm: true,
            network: NetworkMode::HostOnlyNoEgress,
            transport: TransportKind::OpenSsh,
            host_port: 0,
            credentials_file: None,
            guest_forwards: Vec::new(),
            bridge: None,
            bridge_mac: None,
        }
    }
}

/// Opaque handle referencing a created VM instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHandle {
    /// Instance identifier.
    pub id: String,
    /// Guest OS identifier.
    pub os: String,
    /// Guest CPU architecture.
    pub arch: VmArch,
    /// Path to the instance's overlay/differencing disk.
    pub overlay_disk: PathBuf,
    /// Runtime directory holding sockets, logs, and temporary files.
    pub work_dir: PathBuf,
    /// Host TCP port forwarded to the guest management transport.
    pub transport_port: u16,
    /// Selected management transport.
    pub transport: TransportKind,
    /// Whether this instance is backed by software emulation (for example QEMU TCG).
    pub slow_emulation: bool,
}

/// Request to execute a command inside a running guest VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    /// Program or shell command to run inside the guest.
    pub command: String,
    /// Arguments passed to `command`.
    pub args: Vec<String>,
    /// Principal under which to run the command.
    pub run_as: ExecAs,
    /// Optional working directory inside the guest.
    pub cwd: Option<String>,
    /// Optional environment variables passed to the guest process.
    pub env: BTreeMap<String, String>,
    /// Timeout in seconds.
    pub timeout_secs: u64,
}

impl ExecRequest {
    /// Creates a new [`ExecRequest`] with default 120-second timeout.
    #[must_use]
    pub fn new(command: impl Into<String>, args: Vec<String>, run_as: ExecAs) -> Self {
        Self {
            command: command.into(),
            args,
            run_as,
            cwd: None,
            env: BTreeMap::new(),
            timeout_secs: 120,
        }
    }
}

/// Output captured from a guest command execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutput {
    /// Process exit code (`0` on success).
    pub exit_code: i32,
    /// Captured UTF-8 standard output.
    pub stdout: String,
    /// Captured UTF-8 standard error.
    pub stderr: String,
}

/// Screenshot image captured from a guest VM display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screenshot {
    /// File extension / format (for example `"png"` or `"ppm"`).
    pub format: String,
    /// Raw encoded image bytes.
    pub bytes: Vec<u8>,
}

/// Supported hypervisor backend selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    /// Linux QEMU/KVM with TCG fallback for ARM64.
    QemuKvm,
    /// Windows built-in hypervisor driven via PowerShell.
    HyperV,
    /// Desktop OS virtualization framework on ARM64 hosts.
    Virtualization,
    /// Deterministic in-memory mock backend for unit and integration tests.
    Mock,
}

impl BackendKind {
    /// Parses a backend selector string.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::VmError::InvalidInput`] for unknown backend names.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "qemu" | "qemu-kvm" | "kvm" => Ok(Self::QemuKvm),
            "hyperv" | "hyper-v" => Ok(Self::HyperV),
            "virtualization" | "vz" | "vfkit" => Ok(Self::Virtualization),
            "mock" => Ok(Self::Mock),
            other => Err(crate::error::VmError::InvalidInput(format!(
                "unknown backend `{other}`; expected `qemu-kvm`, `hyper-v`, `virtualization`, or `mock`"
            ))),
        }
    }

    /// Selects the default hypervisor backend for the current host OS.
    #[must_use]
    pub const fn host_default() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::HyperV
        }
        #[cfg(target_os = "macos")]
        {
            Self::Virtualization
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Self::QemuKvm
        }
    }
}

/// Hypervisor backend interface for managing disposable Windows test VMs.
pub trait VmBackend: Send + Sync {
    /// Human-readable backend name.
    fn name(&self) -> &'static str;

    /// Verifies that all required host tools are installed and ready.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::VmError::ToolMissing`] with an actionable install
    /// hint when a required hypervisor or transport CLI is missing.
    fn check_prerequisites(&self, arch: VmArch) -> Result<()>;

    /// Creates a VM instance backed by a copy-on-write overlay of `spec.base_disk`.
    ///
    /// # Errors
    ///
    /// Returns an error if the base disk is missing or overlay creation fails.
    fn create(&self, spec: &VmSpec) -> Result<VmHandle>;

    /// Boots the VM and waits until its guest management transport is reachable.
    ///
    /// # Errors
    ///
    /// Returns an error if the VM fails to boot or transport readiness times out.
    fn start(&self, vm: &VmHandle) -> Result<()>;

    /// Cleanly powers off (or forcefully stops after timeout) the VM.
    ///
    /// # Errors
    ///
    /// Returns an error if the hypervisor cannot stop the VM.
    fn stop(&self, vm: &VmHandle) -> Result<()>;

    /// Creates a named snapshot (for example `clean`) of the VM state.
    ///
    /// # Errors
    ///
    /// Returns an error if snapshotting is unsupported or fails.
    fn snapshot(&self, vm: &VmHandle, name: &str) -> Result<()>;

    /// Reverts the VM to a previously created named snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot does not exist or revert fails.
    fn revert(&self, vm: &VmHandle, name: &str) -> Result<()>;

    /// Executes a command inside the guest over the configured transport.
    ///
    /// # Errors
    ///
    /// Returns an error if transport communication fails or the command times out.
    fn exec(&self, vm: &VmHandle, request: &ExecRequest) -> Result<ExecOutput>;

    /// Copies a host file into the guest at `guest_path`.
    ///
    /// Implementations must use the management transport (SSH/SFTP or WinRM),
    /// never a host-writable shared folder.
    ///
    /// # Errors
    ///
    /// Returns an error if the host file cannot be read or the transfer fails.
    fn copy_in(&self, vm: &VmHandle, host_path: &Path, guest_path: &str) -> Result<()>;

    /// Copies a guest file at `guest_path` out to `host_path` on the host.
    ///
    /// # Errors
    ///
    /// Returns an error if the guest file is absent or the transfer fails.
    fn copy_out(&self, vm: &VmHandle, guest_path: &str, host_path: &Path) -> Result<()>;

    /// Destroys the VM and deletes its temporary overlay disk and runtime files.
    ///
    /// # Errors
    ///
    /// Returns an error if stopping the VM or removing its overlay disk fails.
    fn destroy(&self, vm: &VmHandle) -> Result<()>;

    /// Captures a screenshot of the guest display for failure diagnostics.
    ///
    /// Returns `Ok(None)` when the backend does not support framebuffer capture.
    ///
    /// # Errors
    ///
    /// Returns an error only if capture was attempted and failed unexpectedly.
    fn screenshot(&self, _vm: &VmHandle) -> Result<Option<Screenshot>> {
        Ok(None)
    }

    /// Provisions a base disk image from an evaluation installation ISO and
    /// unattended answer media (`autounattend.xml` + optional test CA), then
    /// captures the `clean` base snapshot (#26).
    ///
    /// The default implementation supports fast deterministic test backends
    /// (such as [`MockVmBackend`]); real hypervisors override this to allocate
    /// a real virtual disk and boot unattended installation media.
    ///
    /// # Errors
    ///
    /// Returns an error if disk creation, unattended boot, or snapshot capture fails.
    fn provision_base_image(&self, req: &ProvisionRequest<'_>) -> Result<()> {
        if !req.base_disk.exists() {
            std::fs::write(req.base_disk, b"PALISADE-VM-BASE-DISK-V1\n").map_err(|e| {
                crate::error::VmError::io(format!("initialising {}", req.base_disk.display()), e)
            })?;
        }
        let vm = self.create(req.spec)?;
        self.start(&vm)?;
        self.snapshot(&vm, req.base_snapshot)?;
        self.stop(&vm)?;
        self.destroy(&vm)?;
        Ok(())
    }
}

/// Inputs required to provision a disposable base VM image (#26).
#[derive(Debug)]
pub struct ProvisionRequest<'a> {
    /// Target VM specification (architecture, memory, secure boot, work dir).
    pub spec: &'a VmSpec,
    /// Path where the base disk image (for example `base.qcow2`) will be written.
    pub base_disk: &'a Path,
    /// Host path to the user-supplied OS evaluation installation ISO.
    pub iso_path: &'a Path,
    /// Staging directory containing `autounattend.xml` and optional test CA cert.
    pub unattend_seed_dir: &'a Path,
    /// Optional generated unattended ISO or FAT floppy image ready to attach.
    pub unattend_media: Option<&'a Path>,
    /// Name of the clean snapshot to capture once provisioning completes.
    pub base_snapshot: &'a str,
}

/// Checks whether an executable exists on `PATH` (or as a direct path).
pub(crate) fn find_executable(name: &str) -> Option<PathBuf> {
    let candidate = Path::new(name);
    if candidate.components().count() > 1 {
        return candidate.is_file().then(|| candidate.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(name);
        if full.is_file() {
            return Some(full);
        }
        #[cfg(windows)]
        {
            let with_exe = dir.join(format!("{name}.exe"));
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
    }
    None
}
