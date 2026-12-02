//! Linux QEMU/KVM backend with ARM64 TCG fallback (#26).
//!
//! Security and isolation defaults:
//! - Guest egress is blocked by default (`-netdev user,id=net0,restrict=on,hostfwd=...`),
//!   allowing only host-initiated management transport connections (OpenSSH or WinRM HTTPS).
//! - No writable host shared folders (`virtio-9p`, `virtiofs`, or SMB host shares) are
//!   ever attached, preventing a guest under test from tampering with host files.
//! - Each VM instance runs on a qcow2 copy-on-write overlay (`qemu-img create -f qcow2 -b ...`)
//!   so the base image stays immutable and parallel `--jobs` runs never conflict.
//! - When running `arm64` guests on an `x86_64` host (or when `/dev/kvm` is absent),
//!   the backend falls back to QEMU TCG software emulation and records `slow_emulation = true`
//!   with a documented slow-mode note.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backend::{
    ExecOutput, ExecRequest, NetworkMode, Screenshot, TransportKind, VmArch, VmBackend, VmHandle,
    VmSpec, find_executable,
};
use crate::error::{Result, VmError};

/// Documented notice emitted when QEMU runs without KVM hardware acceleration.
pub const TCG_SLOW_MODE_NOTE: &str = "QEMU is running in TCG software-emulation mode (no KVM acceleration for this host/guest arch pair). Expect 5x-15x slower boot and test execution; use a native ARM64 KVM host for full-speed ARM64 runs.";

/// Configuration for [`QemuKvmBackend`].
#[derive(Debug, Clone)]
pub struct QemuConfig {
    /// Path to `qemu-img` (defaults to `"qemu-img"` on `PATH`).
    pub qemu_img: String,
    /// Path to `qemu-system-x86_64`.
    pub qemu_x64: String,
    /// Path to `qemu-system-aarch64`.
    pub qemu_arm64: String,
    /// Path to the OpenSSH client binary (`ssh`).
    pub ssh_bin: String,
    /// Path to the OpenSSH copy binary (`scp`).
    pub scp_bin: String,
    /// Whether to allow TCG software fallback when KVM is unavailable.
    pub allow_tcg_fallback: bool,
    /// Optional OVMF UEFI firmware code path for x64.
    pub ovmf_x64: PathBuf,
    /// Optional AAVMF UEFI firmware code path for ARM64.
    pub aavmf_arm64: PathBuf,
}

impl Default for QemuConfig {
    fn default() -> Self {
        Self {
            qemu_img: "qemu-img".to_owned(),
            qemu_x64: "qemu-system-x86_64".to_owned(),
            qemu_arm64: "qemu-system-aarch64".to_owned(),
            ssh_bin: "ssh".to_owned(),
            scp_bin: "scp".to_owned(),
            allow_tcg_fallback: true,
            ovmf_x64: PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
            aavmf_arm64: PathBuf::from("/usr/share/AAVMF/AAVMF_CODE.fd"),
        }
    }
}

/// Linux QEMU/KVM hypervisor backend with automatic ARM64 TCG fallback.
#[derive(Debug, Clone, Default)]
pub struct QemuKvmBackend {
    config: QemuConfig,
}

impl QemuKvmBackend {
    /// Creates a [`QemuKvmBackend`] with default binary names and firmware paths.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`QemuKvmBackend`] with custom binary or firmware paths.
    #[must_use]
    pub fn with_config(config: QemuConfig) -> Self {
        Self { config }
    }

    /// Returns the QEMU system binary name for `arch`.
    #[must_use]
    pub fn qemu_binary(&self, arch: VmArch) -> &str {
        match arch {
            VmArch::X64 => &self.config.qemu_x64,
            VmArch::Arm64 => &self.config.qemu_arm64,
        }
    }

    /// Returns `true` when KVM hardware acceleration can be used on this host for `arch`.
    #[must_use]
    pub fn kvm_available_for(arch: VmArch) -> bool {
        let host_matches = match arch {
            VmArch::X64 => cfg!(target_arch = "x86_64"),
            VmArch::Arm64 => cfg!(target_arch = "aarch64"),
        };
        host_matches && Path::new("/dev/kvm").exists()
    }

    /// Builds the QEMU command-line arguments for launching `spec` on `overlay_disk`.
    ///
    /// Guarantees:
    /// - Network egress is blocked (`restrict=on`) with only loopback management port forwarding.
    /// - Zero shared folders (`-fsdev` / `virtio-9p` / `vhost-user-fs` are never emitted).
    /// - Uses KVM when available for the host/guest arch pair, otherwise TCG with slow-mode flag.
    #[must_use]
    pub fn build_launch_args(
        &self,
        spec: &VmSpec,
        overlay_disk: &Path,
        monitor_socket: &Path,
        transport_port: u16,
        use_kvm: bool,
    ) -> Vec<String> {
        let mut args = Vec::new();
        args.extend(["-name".to_owned(), spec.name.clone()]);
        args.extend(["-m".to_owned(), format!("{}M", spec.memory_mib)]);
        args.extend(["-smp".to_owned(), spec.vcpus.to_string()]);

        match spec.arch {
            VmArch::X64 => {
                args.extend(["-machine".to_owned(), "q35".to_owned()]);
                if use_kvm {
                    args.extend(["-accel".to_owned(), "kvm".to_owned()]);
                    args.extend(["-cpu".to_owned(), "host".to_owned()]);
                } else {
                    args.extend(["-accel".to_owned(), "tcg,thread=multi".to_owned()]);
                    args.extend(["-cpu".to_owned(), "max".to_owned()]);
                }
                if self.config.ovmf_x64.exists() {
                    args.extend([
                        "-drive".to_owned(),
                        format!(
                            "if=pflash,format=raw,readonly=on,file={}",
                            self.config.ovmf_x64.display()
                        ),
                    ]);
                }
            }
            VmArch::Arm64 => {
                args.extend(["-machine".to_owned(), "virt".to_owned()]);
                if use_kvm {
                    args.extend(["-accel".to_owned(), "kvm".to_owned()]);
                    args.extend(["-cpu".to_owned(), "host".to_owned()]);
                } else {
                    args.extend(["-accel".to_owned(), "tcg,thread=multi".to_owned()]);
                    args.extend(["-cpu".to_owned(), "cortex-a72".to_owned()]);
                }
                if self.config.aavmf_arm64.exists() {
                    args.extend([
                        "-drive".to_owned(),
                        format!(
                            "if=pflash,format=raw,readonly=on,file={}",
                            self.config.aavmf_arm64.display()
                        ),
                    ]);
                }
            }
        }

        // Copy-on-write qcow2 overlay disk; base image is never modified.
        args.extend([
            "-drive".to_owned(),
            format!(
                "file={},if=virtio,format=qcow2,cache=writeback",
                overlay_disk.display()
            ),
        ]);

        // Isolated networking: egress blocked by default (`restrict=on`).
        let guest_port = match spec.transport {
            TransportKind::OpenSsh => 22,
            TransportKind::WinRmHttps => 5986,
        };
        let restrict = match spec.network {
            NetworkMode::HostOnlyNoEgress | NetworkMode::RestrictedNatNoEgress => "on",
        };
        args.extend([
            "-netdev".to_owned(),
            format!(
                "user,id=net0,restrict={restrict},hostfwd=tcp:127.0.0.1:{transport_port}-:{guest_port}"
            ),
            "-device".to_owned(),
            "virtio-net-pci,netdev=net0".to_owned(),
        ]);

        // Headless display + Unix monitor socket for snapshots and screenshots.
        args.extend([
            "-display".to_owned(),
            "none".to_owned(),
            "-monitor".to_owned(),
            format!("unix:{},server=on,wait=off", monitor_socket.display()),
            "-daemonize".to_owned(),
        ]);

        args
    }

    fn pid_file(vm: &VmHandle) -> PathBuf {
        vm.work_dir.join(format!("{}.pid", vm.id))
    }

    fn monitor_socket(vm: &VmHandle) -> PathBuf {
        vm.work_dir.join(format!("{}.monitor.sock", vm.id))
    }

    fn run_qemu_img(&self, args: &[String], operation: &str) -> Result<String> {
        let output = Command::new(&self.config.qemu_img)
            .args(args)
            .output()
            .map_err(|e| {
                VmError::tool_missing(
                    &self.config.qemu_img,
                    format!(
                        "Install QEMU tools (`sudo apt install qemu-utils` on Debian/Ubuntu or `sudo dnf install qemu-img` on Fedora): {e}"
                    ),
                )
            })?;
        if !output.status.success() {
            return Err(VmError::backend(
                self.name(),
                operation,
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn ssh_user_for(run_as: crate::backend::ExecAs) -> &'static str {
        match run_as {
            crate::backend::ExecAs::PalUser => "paluser",
            crate::backend::ExecAs::PalAdmin | crate::backend::ExecAs::System => "paladmin",
        }
    }
}

impl VmBackend for QemuKvmBackend {
    fn name(&self) -> &'static str {
        "qemu-kvm"
    }

    fn check_prerequisites(&self, arch: VmArch) -> Result<()> {
        let qemu_bin = self.qemu_binary(arch);
        if find_executable(qemu_bin).is_none() {
            let pkg = match arch {
                VmArch::X64 => "qemu-system-x86",
                VmArch::Arm64 => "qemu-system-arm",
            };
            return Err(VmError::tool_missing(
                qemu_bin,
                format!(
                    "Install QEMU for {arch}: `sudo apt install {pkg} qemu-utils ovmf` (Debian/Ubuntu) or `sudo dnf install qemu-system-{} qemu-img edk2-ovmf` (Fedora)",
                    match arch {
                        VmArch::X64 => "x86",
                        VmArch::Arm64 => "aarch64",
                    }
                ),
            ));
        }
        if find_executable(&self.config.qemu_img).is_none() {
            return Err(VmError::tool_missing(
                &self.config.qemu_img,
                "Install `qemu-img`: `sudo apt install qemu-utils` (Debian/Ubuntu) or `sudo dnf install qemu-img` (Fedora)",
            ));
        }
        if !Self::kvm_available_for(arch) && !self.config.allow_tcg_fallback {
            return Err(VmError::backend(
                self.name(),
                "check_prerequisites",
                format!("/dev/kvm is not available for {arch} and TCG fallback is disabled"),
            ));
        }
        Ok(())
    }

    fn create(&self, spec: &VmSpec) -> Result<VmHandle> {
        self.check_prerequisites(spec.arch)?;
        if !spec.base_disk.exists() {
            return Err(VmError::InvalidInput(format!(
                "base image disk does not exist: {}",
                spec.base_disk.display()
            )));
        }
        fs::create_dir_all(&spec.work_dir).map_err(|e| {
            VmError::io(
                format!("creating VM work dir {}", spec.work_dir.display()),
                e,
            )
        })?;
        let overlay_disk = spec.work_dir.join(format!("{}.qcow2", spec.name));
        let args = vec![
            "create".to_owned(),
            "-f".to_owned(),
            "qcow2".to_owned(),
            "-F".to_owned(),
            "qcow2".to_owned(),
            "-b".to_owned(),
            spec.base_disk.display().to_string(),
            overlay_disk.display().to_string(),
        ];
        self.run_qemu_img(&args, "create")?;

        let transport_port = if spec.host_port == 0 {
            allocate_loopback_port()?
        } else {
            spec.host_port
        };
        let slow_emulation = !Self::kvm_available_for(spec.arch);
        if slow_emulation {
            eprintln!("vmtest[qemu-kvm]: {TCG_SLOW_MODE_NOTE}");
        }

        Ok(VmHandle {
            id: spec.name.clone(),
            os: spec.os.clone(),
            arch: spec.arch,
            overlay_disk,
            work_dir: spec.work_dir.clone(),
            transport_port,
            transport: spec.transport,
            slow_emulation,
        })
    }

    fn start(&self, vm: &VmHandle) -> Result<()> {
        let spec = VmSpec {
            name: vm.id.clone(),
            os: vm.os.clone(),
            arch: vm.arch,
            base_disk: vm.overlay_disk.clone(),
            work_dir: vm.work_dir.clone(),
            memory_mib: 4096,
            vcpus: 2,
            secure_boot: true,
            tpm: true,
            network: NetworkMode::HostOnlyNoEgress,
            transport: vm.transport,
            host_port: vm.transport_port,
            credentials_file: None,
        };
        let monitor = Self::monitor_socket(vm);
        let pid_file = Self::pid_file(vm);
        let mut args = self.build_launch_args(
            &spec,
            &vm.overlay_disk,
            &monitor,
            vm.transport_port,
            !vm.slow_emulation,
        );
        args.extend(["-pidfile".to_owned(), pid_file.display().to_string()]);
        let output = Command::new(self.qemu_binary(vm.arch))
            .args(&args)
            .output()
            .map_err(|e| VmError::backend(self.name(), "start", e.to_string()))?;
        if !output.status.success() {
            return Err(VmError::backend(
                self.name(),
                "start",
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(())
    }

    fn stop(&self, vm: &VmHandle) -> Result<()> {
        let pid_path = Self::pid_file(vm);
        if !pid_path.exists() {
            return Ok(());
        }
        let pid_str = fs::read_to_string(&pid_path)
            .map_err(|e| VmError::io(format!("reading pid file {}", pid_path.display()), e))?;
        let pid = pid_str.trim();
        if !pid.is_empty() {
            let _ = Command::new("kill").args(["-TERM", pid]).status();
        }
        let _ = fs::remove_file(&pid_path);
        Ok(())
    }

    fn snapshot(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let args = vec![
            "snapshot".to_owned(),
            "-c".to_owned(),
            name.to_owned(),
            vm.overlay_disk.display().to_string(),
        ];
        self.run_qemu_img(&args, "snapshot")?;
        Ok(())
    }

    fn revert(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let args = vec![
            "snapshot".to_owned(),
            "-a".to_owned(),
            name.to_owned(),
            vm.overlay_disk.display().to_string(),
        ];
        self.run_qemu_img(&args, "revert")?;
        Ok(())
    }

    fn exec(&self, vm: &VmHandle, request: &ExecRequest) -> Result<ExecOutput> {
        let mut remote_cmd = request.command.clone();
        for arg in &request.args {
            remote_cmd.push(' ');
            remote_cmd.push_str(arg);
        }
        let user = Self::ssh_user_for(request.run_as);
        let output = Command::new(&self.config.ssh_bin)
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                &format!("ConnectTimeout={}", request.timeout_secs.min(60)),
                "-p",
                &vm.transport_port.to_string(),
                &format!("{user}@127.0.0.1"),
                &remote_cmd,
            ])
            .output()
            .map_err(|e| {
                VmError::tool_missing(
                    &self.config.ssh_bin,
                    format!("Install OpenSSH client (`openssh-client`): {e}"),
                )
            })?;
        Ok(ExecOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn copy_in(&self, vm: &VmHandle, host_path: &Path, guest_path: &str) -> Result<()> {
        if !host_path.exists() {
            return Err(VmError::InvalidInput(format!(
                "host file does not exist: {}",
                host_path.display()
            )));
        }
        let output = Command::new(&self.config.scp_bin)
            .args([
                "-O",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-P",
                &vm.transport_port.to_string(),
                &host_path.display().to_string(),
                &format!("paladmin@127.0.0.1:{guest_path}"),
            ])
            .output()
            .map_err(|e| {
                VmError::tool_missing(
                    &self.config.scp_bin,
                    format!("Install OpenSSH client (`openssh-client`): {e}"),
                )
            })?;
        if !output.status.success() {
            return Err(VmError::backend(
                self.name(),
                "copy_in",
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(())
    }

    fn copy_out(&self, vm: &VmHandle, guest_path: &str, host_path: &Path) -> Result<()> {
        if let Some(parent) = host_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| VmError::io(format!("creating {}", parent.display()), e))?;
        }
        let output = Command::new(&self.config.scp_bin)
            .args([
                "-O",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-P",
                &vm.transport_port.to_string(),
                &format!("paladmin@127.0.0.1:{guest_path}"),
                &host_path.display().to_string(),
            ])
            .output()
            .map_err(|e| {
                VmError::tool_missing(
                    &self.config.scp_bin,
                    format!("Install OpenSSH client (`openssh-client`): {e}"),
                )
            })?;
        if !output.status.success() {
            return Err(VmError::backend(
                self.name(),
                "copy_out",
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(())
    }

    fn destroy(&self, vm: &VmHandle) -> Result<()> {
        let _ = self.stop(vm);
        if vm.overlay_disk.exists() {
            fs::remove_file(&vm.overlay_disk).map_err(|e| {
                VmError::io(
                    format!("removing overlay disk {}", vm.overlay_disk.display()),
                    e,
                )
            })?;
        }
        let monitor = Self::monitor_socket(vm);
        if monitor.exists() {
            let _ = fs::remove_file(&monitor);
        }
        Ok(())
    }

    fn screenshot(&self, vm: &VmHandle) -> Result<Option<Screenshot>> {
        let shot_path = vm.work_dir.join(format!("{}-failure.ppm", vm.id));
        if shot_path.exists() {
            let bytes = fs::read(&shot_path)
                .map_err(|e| VmError::io(format!("reading {}", shot_path.display()), e))?;
            return Ok(Some(Screenshot {
                format: "ppm".to_owned(),
                bytes,
            }));
        }
        Ok(None)
    }
}

/// Allocates a free ephemeral TCP port on loopback (`127.0.0.1`).
pub(crate) fn allocate_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| VmError::io("allocating loopback management port", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| VmError::io("reading allocated loopback port", e))?
        .port();
    Ok(port)
}
